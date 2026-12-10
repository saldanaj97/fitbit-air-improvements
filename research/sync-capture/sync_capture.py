#!/usr/bin/env python3
"""Offline, structure-only decoder for a PacketLogger trace of Google Health syncing a Fitbit Air.

Reads an Apple PacketLogger .pklg file, rebuilds the band's Gattlink / IPv4 / UDP / DTLS 1.2 PSK
session, decrypts it with the band keys (read from stdin, never argv, never written), and prints a
Markdown report of the CoAP traffic: paths, options, Block2 transfers, protobuf wire structure,
and relations between messages. It never prints a payload byte, a key, a key ID, an identity, a
device address or an absolute time. A leak scan over the finished report aborts with no output if
any of those would appear.

Parts of this file are derived from medpar/pebble `scripts/summarize_trace.py` (MIT, Copyright (c)
2026 Mario (medpar)): the Gattlink stream handling (control packets reset the stream, ack-only
packets, the 5-bit sequence number), the IPv4 header checks and the DTLS record reassembly. The
rest is original code under the Ferry project's MIT license. See THIRD_PARTY.md.

MIT License

Copyright (c) 2026 Mario (medpar)

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and
associated documentation files (the "Software"), to deal in the Software without restriction,
including without limitation the rights to use, copy, modify, merge, publish, distribute,
sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or
substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT
NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT
OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

Run with `python -I` (see ./decode). Needs only the standard library and `cryptography`.
"""
import argparse
import base64
import hashlib
import hmac
import json
import math
import os
import re
import struct
import subprocess
import sys
import zlib
from collections import Counter, defaultdict

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESCCM
except ImportError:  # pragma: no cover
    sys.exit("error: the `cryptography` package is required (run through ./decode)")

UDP_PORT = 5684
MAX_PKLG_RECORD = 1 << 20          # a larger record is treated as corruption
MAX_L2CAP = 1 << 16
MAX_ATT_ENTRIES = 6_000_000        # bounds memory on a huge trace
MAX_BODY = 8 << 20
PB_MAX_DEPTH = 4
TWO_YEARS = 2 * 365 * 86400
BAND, PHONE = "band", "phone"      # who sent a record
ARROW = {BAND: "band→phone", PHONE: "phone→band"}
OTHER = {BAND: PHONE, PHONE: BAND}


class DecodeError(Exception):
    pass


# ----------------------------------------------------------------------------- PacketLogger

def read_pklg(path):
    """Yields (t_us, type, payload) for every record. Handles big- and little-endian files."""
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 13:
        raise DecodeError("the file is too small to be a PacketLogger trace")

    def chain_ok(order, limit=40):
        pos, n = 0, 0
        while pos + 4 <= len(data) and n < limit:
            length = int.from_bytes(data[pos:pos + 4], order)
            if length < 9 or length > MAX_PKLG_RECORD or pos + 4 + length > len(data):
                return n > 0 and pos + 4 + length > len(data) and length <= MAX_PKLG_RECORD
            pos += 4 + length
            n += 1
        return n > 0

    order = "big" if chain_ok("big") else "little" if chain_ok("little") else None
    if order is None:
        raise DecodeError("the file does not parse as a PacketLogger (.pklg) trace")
    pos, truncated = 0, False
    while pos + 4 <= len(data):
        length = int.from_bytes(data[pos:pos + 4], order)
        if length < 9 or length > MAX_PKLG_RECORD:
            raise DecodeError(f"corrupt record length at offset {pos}")
        if pos + 4 + length > len(data):
            truncated = True
            break
        secs = int.from_bytes(data[pos + 4:pos + 8], order)
        usecs = int.from_bytes(data[pos + 8:pos + 12], order)
        yield secs * 1_000_000 + usecs, data[pos + 12], data[pos + 13:pos + 4 + length]
        pos += 4 + length
    if truncated:
        yield None, None, None   # sentinel: the last record is cut off


class AttEvents:
    """HCI -> L2CAP -> ATT. Collects ATT writes and notifications per (connection, attribute handle)."""

    def __init__(self):
        self.stats = Counter()
        self.frag = {}                       # (direction, conn) -> [bytearray, expected total]
        self.gen = Counter()                 # connection handle -> disconnection count
        self.streams = defaultdict(list)     # (conn, attr handle, 'w'|'n') -> [(t, value)]
        self.discovery = {}                  # conn -> {'tx': handle, 'rx': handle}
        self.addresses = set()               # 6-byte addresses seen in connection events (peer, local and peer RPAs)
        self.first_t = None
        self.last_t = None
        self.entries = 0

    def conn_key(self, handle):
        return (handle, self.gen[handle])

    def feed(self, t, rtype, payload):
        if self.first_t is None:
            self.first_t = t
        self.last_t = t
        self.stats["records"] += 1
        if rtype == 0x01:
            self.hci_event(payload)
        elif rtype in (0x02, 0x03):
            self.acl(t, rtype == 0x02, payload)
        else:
            self.stats["other_record_types"] += 1

    def hci_event(self, p):
        self.stats["hci_events"] += 1
        if len(p) < 2:
            return
        code, plen = p[0], p[1]
        params = p[2:2 + plen]
        if code == 0x3E and params:                                              # LE meta event
            sub = params[0]
            if sub in (0x01, 0x0A, 0x29) and len(params) >= 12:                 # connection complete, enhanced v1, enhanced v2
                handle = int.from_bytes(params[2:4], "little") & 0x0FFF
                self.remember(handle, params[6:12])                              # peer address
                if sub in (0x0A, 0x29) and len(params) >= 24:
                    self.remember(handle, params[12:18])                         # local resolvable private address
                    self.remember(handle, params[18:24])                         # peer resolvable private address
        elif code == 0x03 and len(params) >= 9:                                  # connection complete (BR/EDR)
            self.remember(int.from_bytes(params[1:3], "little") & 0x0FFF, params[3:9])
        elif code == 0x05 and len(params) >= 3:                                  # disconnection complete
            handle = int.from_bytes(params[1:3], "little") & 0x0FFF
            self.gen[handle] += 1

    def remember(self, handle, addr):   # every address from every connection event is scanned, whatever the handle
        addr = bytes(addr)
        if len(addr) == 6 and addr != b"\x00" * 6:
            self.addresses.add(addr)

    def acl(self, t, sent, p):
        self.stats["acl_sent" if sent else "acl_received"] += 1
        if len(p) < 4:
            self.stats["malformed_acl"] += 1
            return
        hf = int.from_bytes(p[0:2], "little")
        handle, pb = hf & 0x0FFF, (hf >> 12) & 0x3
        length = int.from_bytes(p[2:4], "little")
        body = p[4:]
        if length != len(body):
            self.stats["malformed_acl"] += 1
            return
        key = (sent, self.conn_key(handle))
        if pb in (0, 2):     # start of an L2CAP PDU
            if len(body) < 4:
                self.stats["malformed_acl"] += 1
                self.frag.pop(key, None)
                return
            total = int.from_bytes(body[0:2], "little") + 4
            if total > MAX_L2CAP:
                self.stats["malformed_acl"] += 1
                self.frag.pop(key, None)
                return
            self.frag[key] = [bytearray(body), total]
        elif pb == 1:
            state = self.frag.get(key)
            if state is None:
                self.stats["orphan_continuation_fragments"] += 1
                return
            state[0].extend(body)
        else:
            self.stats["malformed_acl"] += 1
            return
        buf, total = self.frag[key]
        if len(buf) < total:
            return
        del self.frag[key]
        if len(buf) > total:
            self.stats["l2cap_length_mismatch"] += 1
            return
        if int.from_bytes(buf[2:4], "little") == 0x0004:
            self.att(t, sent, handle, bytes(buf[4:]))

    def att(self, t, sent, handle, pdu):
        if not pdu:
            return
        op = pdu[0]
        conn = self.conn_key(handle)
        if sent and op in (0x52, 0x12) and len(pdu) >= 3:
            self.stats["att_writes"] += 1
            self.store(conn, int.from_bytes(pdu[1:3], "little"), "w", t, pdu[3:])
        elif (not sent) and op in (0x1B, 0x1D) and len(pdu) >= 3:
            self.stats["att_notifications"] += 1
            self.store(conn, int.from_bytes(pdu[1:3], "little"), "n", t, pdu[3:])
        elif (not sent) and op == 0x09 and len(pdu) >= 2:        # Read By Type Response
            size = pdu[1]
            if size == 21:                                       # characteristic declarations, 128-bit UUID
                for off in range(2, len(pdu) - 20, 21):
                    value_handle = int.from_bytes(pdu[off + 3:off + 5], "little")
                    uuid = pdu[off + 5:off + 21][::-1].hex()
                    slot = {"abbaff01": "tx", "abbaff02": "rx"}.get(uuid[:8])
                    if slot:
                        self.discovery.setdefault(conn, {})[slot] = value_handle

    def store(self, conn, attr, kind, t, value):
        self.entries += 1
        if self.entries > MAX_ATT_ENTRIES:
            raise DecodeError("too many ATT packets in the trace")
        self.streams[(conn, attr, kind)].append((t, bytes(value)))


# ----------------------------------------------------------------------------- Gattlink / IP

def ipv4_checksum_ok(header):
    if len(header) % 2:
        return False
    total = sum(struct.unpack("!" + "H" * (len(header) // 2), header))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total == 0xFFFF


class Gattlink:
    """One direction of a Gattlink stream. Yields UDP datagrams (port 5684 only) with timestamps."""

    WINDOW = 16

    def __init__(self):
        self.buf = bytearray()
        self.expected = None
        self.gen = 0
        self.c = Counter()
        self.gaps = []                 # (t, lost packets)
        self.resets = []               # (t, 'request' | 'complete')
        self.datagrams = []            # (t, gen, data)
        self.recent = {}               # psn -> payload of the last accepted packet with that psn

    def feed(self, t, pkt):
        self.c["packets"] += 1
        if not pkt:
            self.c["empty"] += 1
            return
        b0 = pkt[0]
        if b0 & 0x80:
            kind = "request" if (b0 & 0x7F) == 0 else "complete" if (b0 & 0x7F) == 1 else "unknown"
            self.c["control_" + kind] += 1
            self.resets.append((t, kind))
            self.buf.clear()
            self.expected = None
            self.recent.clear()
            self.gen += 1
            return
        off = 1 if b0 & 0x40 else 0
        if len(pkt) == off:
            self.c["ack_only"] += 1
            return
        if len(pkt) < off + 1:
            self.c["malformed"] += 1
            return
        psn = pkt[off] & 0x1F
        payload = pkt[off + 1:]
        if self.expected is not None and psn != self.expected:
            back = (self.expected - psn) & 0x1F
            if 1 <= back <= self.WINDOW:
                self.c["retransmissions_dropped"] += 1
                if self.recent.get(psn, payload) != payload:
                    self.c["retransmission_payload_mismatch"] += 1   # Golden Gate resends identical bytes; a mismatch means lost data
                return
            lost = (psn - self.expected) & 0x1F
            self.c["gaps"] += 1
            self.c["lost_packets"] += lost
            self.gaps.append((t, lost))
            self.buf.clear()
        self.expected = (psn + 1) & 0x1F
        self.recent[psn] = payload
        self.c["data_packets"] += 1
        self.buf.extend(payload)
        self.drain(t)

    def drain(self, t):
        b = self.buf
        while len(b) >= 20:
            ihl = (b[0] & 15) * 4
            if b[0] >> 4 != 4 or ihl < 20 or ihl > 60:
                self.c["discarded_bytes"] += 1
                del b[0]
                continue
            if len(b) < ihl:
                return
            total = int.from_bytes(b[2:4], "big")
            if total < ihl or not ipv4_checksum_ok(bytes(b[:ihl])):
                self.c["discarded_bytes"] += 1
                del b[0]
                continue
            if len(b) < total:
                return
            frame = bytes(b[:total])
            del b[:total]
            self.c["ipv4_datagrams"] += 1
            if frame[9] != 17 or int.from_bytes(frame[6:8], "big") & 0x3FFF:
                self.c["unsupported_ip_protocol_or_fragment"] += 1
                continue
            udp = frame[ihl:]
            if len(udp) < 8 or int.from_bytes(udp[4:6], "big") != len(udp):
                self.c["invalid_udp_length"] += 1
                continue
            src, dst = struct.unpack("!HH", udp[:4])
            if UDP_PORT not in (src, dst):
                self.c["udp_other_port"] += 1
                continue
            self.c["udp_5684"] += 1
            self.datagrams.append((t, self.gen, udp[8:]))


def run_gattlink(packets):
    g = Gattlink()
    for t, pkt in packets:
        g.feed(t, pkt)
    return g


def find_links(att, args):
    """Finds every (connection, tx handle, rx handle) whose streams carry port-5684 datagrams, in time order."""
    cache = {}

    def decode(key):
        if key not in cache:
            cache[key] = run_gattlink(att.streams[key])
        return cache[key]

    conns = {k[0] for k in att.streams}
    if args.conn is not None:
        conns = {c for c in conns if c[0] == args.conn}
    links, notes = [], []
    for conn in sorted(conns):
        writes = [k for k in att.streams if k[0] == conn and k[2] == "w"]
        notifs = [k for k in att.streams if k[0] == conn and k[2] == "n"]
        if args.tx_handle is not None:
            writes = [k for k in writes if k[1] == args.tx_handle]
        if args.rx_handle is not None:
            notifs = [k for k in notifs if k[1] == args.rx_handle]
        if (args.tx_handle is not None and not writes) or (args.rx_handle is not None and not notifs):
            continue
        disc = att.discovery.get(conn, {})
        source = "auto-detected"
        pick_w = max(writes, key=lambda k: (len(decode(k).datagrams), len(att.streams[k])), default=None)
        pick_n = max(notifs, key=lambda k: (len(decode(k).datagrams), len(att.streams[k])), default=None)
        if disc.get("tx") and disc.get("rx") and (conn, disc["tx"], "w") in att.streams and (conn, disc["rx"], "n") in att.streams:
            dw, dn = (conn, disc["tx"], "w"), (conn, disc["rx"], "n")
            if len(decode(dw).datagrams) + len(decode(dn).datagrams) > 0:
                pick_w, pick_n, source = dw, dn, "discovery (ABBAFF01/ABBAFF02)"
            else:
                notes.append("ATT discovery named the Gattlink characteristics but they carried no datagrams; fell back to auto-detection")
        if source == "auto-detected" and (args.tx_handle is not None or args.rx_handle is not None or args.conn is not None):
            source = "command-line override"
        gw = decode(pick_w) if pick_w else Gattlink()
        gn = decode(pick_n) if pick_n else Gattlink()
        if gw.datagrams or gn.datagrams:
            first = min(d[0] for d in gw.datagrams + gn.datagrams)
            links.append({"conn": conn, "tx": pick_w[1] if pick_w else None, "rx": pick_n[1] if pick_n else None,
                          "source": source, "phone_to_band": gw, "band_to_phone": gn, "first": first})
    if not links:
        raise DecodeError("no connection carries Gattlink streams with IPv4/UDP port 5684 datagrams "
                          "(try --conn/--tx-handle/--rx-handle, or this is not a Fitbit Air trace)")
    links.sort(key=lambda l: l["first"])
    return links, notes, len(conns) - len(links)


# ----------------------------------------------------------------------------- DTLS

def prf(secret, label, seed, n):
    seed = label + seed
    a, out = seed, b""
    while len(out) < n:
        a = hmac.new(secret, a, hashlib.sha256).digest()
        out += hmac.new(secret, a + seed, hashlib.sha256).digest()
    return out[:n]


def split_records(datagram):
    """Yields (type, version, epoch, seq, fragment) for each DTLS record in a datagram; (None,...) on garbage."""
    pos = 0
    while pos < len(datagram):
        if len(datagram) - pos < 13:
            yield None, None, None, None, None
            return
        h = datagram[pos:pos + 13]
        size = int.from_bytes(h[11:13], "big")
        if h[0] not in (20, 21, 22, 23) or h[1:3] not in (b"\xfe\xfd", b"\xfe\xff") or pos + 13 + size > len(datagram):
            yield None, None, None, None, None
            return
        yield h[0], h[1:3], int.from_bytes(h[3:5], "big"), int.from_bytes(h[5:11], "big"), datagram[pos + 13:pos + 13 + size]
        pos += 13 + size


TLS_PSK_AES128_CCM = 0xC0A4
HS_NAMES = {1: "ClientHello", 2: "ServerHello", 3: "HelloVerifyRequest", 11: "Certificate", 12: "ServerKeyExchange",
            13: "CertificateRequest", 14: "ServerHelloDone", 16: "ClientKeyExchange", 20: "Finished"}


class Session:
    def __init__(self, index, t0, orphan=False):
        self.index = index
        self.t0 = t0
        self.t_end = t0
        self.orphan = orphan
        self.frags = {}                  # (dir, seq) -> {type, length, parts, t}
        self.done_seqs = set()
        self.msgs = {}                   # type -> {seq, body, t, dir}   (latest complete, plaintext epoch 0)
        self.hvr = False
        self.client_random = None
        self.records = Counter()         # (dir, ctype, epoch) -> n
        self.undecryptable = Counter()   # reason -> n
        self.decrypt_fail = Counter()    # dir -> n
        self.dup_records = 0
        self.keys = None                 # (client_key, server_key, client_iv, server_iv)
        self.master = None
        self.transcript_cke = None
        self.ems = None
        self.suite = None
        self.identity_kind = None        # 'MD' | 'BOOTSTRAP' | 'other'
        self.slot = None                 # 'primary' | 'secondary' | None
        self.identity_text = None        # kept only for the leak scan
        self.finished = {BAND: None, PHONE: None}
        self.client_finished_msg = None
        self.t_ch = None
        self.t_done = None
        self.seen = set()
        self.alerts = []
        self.notes = []
        self.coap = []                   # (t, dir, parsed message)
        self.plain = []                  # (t, dir, bytes) application data
        self.gl_gens = set()

    # -- handshake message reassembly (epoch 0 plaintext, RFC 6347 section 4.2.3)
    def handshake_fragment(self, t, direction, frag):
        pos = 0
        while pos < len(frag):
            if len(frag) - pos < 12:
                self.notes.append("truncated handshake header")
                return
            mtype = frag[pos]
            length = int.from_bytes(frag[pos + 1:pos + 4], "big")
            seq = int.from_bytes(frag[pos + 4:pos + 6], "big")
            off = int.from_bytes(frag[pos + 6:pos + 9], "big")
            flen = int.from_bytes(frag[pos + 9:pos + 12], "big")
            part = frag[pos + 12:pos + 12 + flen]
            pos += 12 + flen
            if len(part) != flen or off + flen > length or length > 1 << 16:
                self.notes.append("malformed handshake fragment")
                continue
            key = (direction, seq)
            if key in self.done_seqs:
                continue
            e = self.frags.setdefault(key, {"type": mtype, "length": length, "parts": {}, "t": t, "have": 0})
            e["have"] += len(part) - len(e["parts"].get(off, b""))
            e["parts"][off] = part
            if e["have"] < length:           # not enough bytes yet: no need to check coverage
                continue
            expect = 0
            for o in sorted(e["parts"]):
                if o > expect:
                    break
                expect = max(expect, o + len(e["parts"][o]))
            if expect >= length:
                body = bytearray(length)
                for o, p in e["parts"].items():
                    body[o:o + len(p)] = p
                self.done_seqs.add(key)
                del self.frags[key]
                self.message_complete(t, direction, mtype, seq, bytes(body))

    def message_complete(self, t, direction, mtype, seq, body):
        if mtype == 3:                      # HelloVerifyRequest: the cookie-less ClientHello leaves the transcript
            self.hvr = True
            self.msgs.pop(1, None)
            return
        self.msgs[mtype] = {"seq": seq, "body": body, "t": t, "dir": direction}
        if mtype == 1 and self.t_ch is None:
            self.t_ch = t
        if mtype == 16:
            self.derive(t)

    def transcript(self, upto_cke=True):
        out = b""
        for mtype in sorted(k for k in self.msgs if k not in (4, 20)):
            m = self.msgs[mtype]
            out += bytes([mtype]) + len(m["body"]).to_bytes(3, "big") + m["seq"].to_bytes(2, "big") + \
                b"\x00\x00\x00" + len(m["body"]).to_bytes(3, "big") + m["body"]
        return out

    def derive(self, t):
        ch, sh, cke = self.msgs.get(1), self.msgs.get(2), self.msgs.get(16)
        if not (ch and sh and cke):
            self.notes.append("handshake incomplete: key derivation needs ClientHello, ServerHello and ClientKeyExchange")
            return
        try:
            cb, sb = ch["body"], sh["body"]
            client_random = cb[2:34]
            sid = cb[34]
            p = 35 + sid
            cookie = cb[p]
            p += 1 + cookie
            cs = int.from_bytes(cb[p:p + 2], "big")
            p += 2 + cs
            comp = cb[p]
            p += 1 + comp
            ch_ext = self.extensions(cb[p:])
            server_random = sb[2:34]
            sid2 = sb[34]
            p = 35 + sid2
            self.suite = int.from_bytes(sb[p:p + 2], "big")
            sh_ext = self.extensions(sb[p + 3:])
            ident_len = int.from_bytes(cke["body"][0:2], "big")
            identity = cke["body"][2:2 + ident_len]
        except (IndexError, ValueError):
            self.notes.append("could not parse the hello messages")
            return
        self.ems = 23 in ch_ext and 23 in sh_ext
        self.client_random, self.server_random = client_random, server_random
        text = identity.decode("latin-1")
        self.identity_text = text
        m = re.fullmatch(r"MD-([0-9A-Fa-f]{8})-([0-9A-Fa-f]{8})", text)
        if text == "BOOTSTRAP":
            self.identity_kind = "BOOTSTRAP"
            self.notes.append("BOOTSTRAP identity: reported and skipped (not decrypted)")
            return
        if not m:
            self.identity_kind = "other"
            self.notes.append(f"unrecognized PSK identity ({len(identity)} bytes): skipped")
            return
        self.identity_kind = "MD"
        if self.suite != TLS_PSK_AES128_CCM:
            self.notes.append(f"cipher suite 0x{self.suite:04X} is not TLS_PSK_WITH_AES_128_CCM: not decrypted")
            return
        key_id = int(m.group(1), 16)
        for slot in ("primary", "secondary"):
            if KEYS[slot + "Id"] == key_id:
                self.slot = slot
        if self.slot is None:
            self.notes.append("the identity's key ID matches neither supplied key: not decrypted")
            return
        psk = KEYS[self.slot]
        pms = struct.pack(">H", len(psk)) + bytes(len(psk)) + struct.pack(">H", len(psk)) + psk
        transcript = self.transcript()
        self.transcript_cke = transcript
        if self.ems:
            self.master = prf(pms, b"extended master secret", hashlib.sha256(transcript).digest(), 48)
        else:
            self.master = prf(pms, b"master secret", client_random + server_random, 48)
        block = prf(self.master, b"key expansion", server_random + client_random, 40)
        self.keys = (block[0:16], block[16:32], block[32:36], block[36:40])
        self.t_keys = t

    @staticmethod
    def extensions(buf):
        out = set()
        if len(buf) < 2:
            return out
        end = 2 + int.from_bytes(buf[0:2], "big")
        p = 2
        while p + 4 <= min(end, len(buf)):
            out.add(int.from_bytes(buf[p:p + 2], "big"))
            p += 4 + int.from_bytes(buf[p + 2:p + 4], "big")
        return out

    # -- records
    def record(self, t, direction, ctype, version, epoch, seq, frag, gen):
        self.t_end = max(self.t_end, t)
        self.gl_gens.add(gen)
        self.records[(direction, ctype, epoch)] += 1
        if epoch == 0:
            if ctype == 22:
                self.handshake_fragment(t, direction, frag)
            elif ctype == 21 and len(frag) >= 2:
                self.alerts.append((t, direction, frag[0], frag[1], False))
            return
        key = (direction, epoch, seq)
        if key in self.seen:
            self.dup_records += 1
            return
        self.seen.add(key)
        if self.keys is None:
            self.undecryptable["no keys (handshake not seen, BOOTSTRAP, or unknown key)"] += 1
            return
        if epoch != 1:
            self.undecryptable[f"epoch {epoch}"] += 1
            return
        if len(frag) < 8 + 16:
            self.decrypt_fail[direction] += 1
            return
        ck, sk, civ, siv = self.keys
        key_, iv = (ck, civ) if direction == BAND else (sk, siv)
        plen = len(frag) - 8 - 16
        aad = struct.pack(">H", epoch) + seq.to_bytes(6, "big") + bytes([ctype]) + version + struct.pack(">H", plen)
        try:
            plain = AESCCM(key_, tag_length=16).decrypt(iv + frag[:8], frag[8:], aad)
        except InvalidTag:
            self.decrypt_fail[direction] += 1
            if ctype == 22:        # the encrypted Finished did not authenticate: wrong key or a different handshake
                self.finished[direction] = False
            return
        if ctype == 22:
            self.encrypted_handshake(t, direction, plain)
        elif ctype == 23:
            self.plain.append((t, direction, plain))
        elif ctype == 21 and len(plain) >= 2:
            self.alerts.append((t, direction, plain[0], plain[1], True))

    def encrypted_handshake(self, t, direction, plain):
        if len(plain) < 12 or plain[0] != 20:
            return
        body = plain[12:12 + int.from_bytes(plain[1:4], "big")]
        if len(body) != 12:
            self.finished[direction] = False
            return
        if direction == BAND:
            expect = prf(self.master, b"client finished", hashlib.sha256(self.transcript_cke).digest(), 12)
            self.finished[BAND] = hmac.compare_digest(expect, body)
            self.client_finished_msg = plain[:12] + body
            self.t_done = t
        else:
            if self.client_finished_msg is None:
                self.finished[PHONE] = None
                self.notes.append("server Finished seen without a verified client Finished: not checked")
                return
            ticket = self.msgs.get(4)       # a NewSessionTicket goes between the client Finished and the server's
            extra = (bytes([4]) + len(ticket["body"]).to_bytes(3, "big") + ticket["seq"].to_bytes(2, "big") + b"\x00\x00\x00"
                     + len(ticket["body"]).to_bytes(3, "big") + ticket["body"]) if ticket else b""
            transcript = self.transcript_cke + self.client_finished_msg + extra
            expect = prf(self.master, b"server finished", hashlib.sha256(transcript).digest(), 12)
            self.finished[PHONE] = hmac.compare_digest(expect, body)


KEYS = {}
SHOW_HASHES = False


def build_sessions(links):
    sessions, garbage = [], 0
    for n, link in enumerate(links, 1):
        found, bad = build_link_sessions(link)
        for sess in found:
            sess.link_no = n
        sessions += found
        garbage += bad
    sessions.sort(key=lambda x: x.t0)
    for i, sess in enumerate(sessions, 1):
        sess.index = i
    return sessions, garbage


def build_link_sessions(link):
    items = [(t, PHONE, gen, d) for t, gen, d in link["phone_to_band"].datagrams] + \
            [(t, BAND, gen, d) for t, gen, d in link["band_to_phone"].datagrams]
    items.sort(key=lambda x: x[0])
    sessions, cur = [], None
    garbage = 0
    for t, direction, gen, data in items:
        for ctype, version, epoch, seq, frag in split_records(data):
            if ctype is None:
                garbage += 1
                break
            if direction == BAND and ctype == 22 and epoch == 0 and len(frag) >= 12 + 34 and frag[0] == 1 \
                    and int.from_bytes(frag[6:9], "big") == 0:
                random = bytes(frag[14:46])
                if cur is None or cur.client_random_seen != random or cur.epoch1:
                    cur = Session(len(sessions) + 1, t)
                    cur.client_random_seen = random
                    cur.epoch1 = False
                    sessions.append(cur)
            if cur is None:
                cur = Session(len(sessions) + 1, t, orphan=True)
                cur.client_random_seen = None
                cur.epoch1 = False
                sessions.append(cur)
            if epoch >= 1:
                cur.epoch1 = True
            cur.record(t, direction, ctype, version, epoch, seq, frag, gen)
    for sess in sessions:
        for t, direction, plain in sess.plain:
            m = parse_coap(plain)
            if m is not None:
                sess.coap.append((t, direction, m))
    return sessions, garbage


# ----------------------------------------------------------------------------- CoAP

COAP_OPTIONS = {1: "If-Match", 3: "Uri-Host", 4: "ETag", 5: "If-None-Match", 6: "Observe", 7: "Uri-Port", 8: "Location-Path",
                11: "Uri-Path", 12: "Content-Format", 14: "Max-Age", 15: "Uri-Query", 17: "Accept", 20: "Location-Query",
                23: "Block2", 27: "Block1", 28: "Size2", 35: "Proxy-Uri", 39: "Proxy-Scheme", 60: "Size1"}
UINT_OPTIONS = {6, 7, 12, 14, 17, 23, 27, 28, 60}
METHODS = {1: "GET", 2: "POST", 3: "PUT", 4: "DELETE", 5: "FETCH", 6: "PATCH", 7: "iPATCH"}
RESPONSES = {65: "2.01 Created", 66: "2.02 Deleted", 67: "2.03 Valid", 68: "2.04 Changed", 69: "2.05 Content", 95: "2.31 Continue",
             128: "4.00 Bad Request", 129: "4.01 Unauthorized", 130: "4.02 Bad Option", 131: "4.03 Forbidden", 132: "4.04 Not Found",
             133: "4.05 Method Not Allowed", 136: "4.08 Request Entity Incomplete", 140: "4.12 Precondition Failed",
             141: "4.13 Request Entity Too Large", 160: "5.00 Internal Server Error", 161: "5.01 Not Implemented",
             163: "5.03 Service Unavailable", 164: "5.04 Gateway Timeout"}
TYPES = {0: "CON", 1: "NON", 2: "ACK", 3: "RST"}


def code_name(code):
    if code in METHODS:
        return METHODS[code]
    if code == 0:
        return "empty"
    return RESPONSES.get(code, f"{code >> 5}.{code & 31:02d}")


def parse_coap(b):
    if len(b) < 4 or b[0] >> 6 != 1:
        return None
    tkl = b[0] & 15
    if tkl > 8 or len(b) < 4 + tkl:
        return None
    m = {"type": (b[0] >> 4) & 3, "code": b[1], "mid": int.from_bytes(b[2:4], "big"), "token": bytes(b[4:4 + tkl]), "opts": [], "payload": b""}
    pos, num = 4 + tkl, 0
    while pos < len(b):
        if b[pos] == 0xFF:
            if pos + 1 >= len(b):
                return None
            m["payload"] = bytes(b[pos + 1:])
            return m
        delta, length = b[pos] >> 4, b[pos] & 15
        pos += 1
        for which in (0, 1):
            nib = delta if which == 0 else length
            if nib == 13:
                if pos >= len(b):
                    return None
                ext = b[pos] + 13
                pos += 1
            elif nib == 14:
                if pos + 2 > len(b):
                    return None
                ext = int.from_bytes(b[pos:pos + 2], "big") + 269
                pos += 2
            elif nib == 15:
                return None
            else:
                ext = nib
            if which == 0:
                delta = ext
            else:
                length = ext
        num += delta
        if pos + length > len(b):
            return None
        m["opts"].append((num, bytes(b[pos:pos + length])))
        pos += length
    return m


def opt_uint(v):
    return int.from_bytes(v, "big")


def is_num(v):
    """Short ASCII decimal only: str.isdigit() accepts Unicode digits, and int() refuses very long strings."""
    return re.fullmatch(r"[0-9]{1,18}", v) is not None


SAFE_WORD = re.compile(r"[a-z\-]{1,16}")


def value_shape(val):
    if val == "":
        return "<empty>"
    if is_num(val):
        return f"<uint, {len(val)} digits>"
    if re.fullmatch(r"[0-9a-fA-F]+", val):
        return f"<hex, {len(val)} chars>"
    if re.fullmatch(r"-?[0-9]+(\.[0-9]+)?", val):
        return f"<number, {len(val)} chars>"
    if re.fullmatch(r"[A-Za-z0-9_\-]+", val):
        return f"<token, {len(val)} chars>"
    return f"<text, {len(val)} chars>"


def safe_word(w):
    """Printed verbatim only when it is short lowercase letters or '-' (no digits); otherwise as a shape."""
    return w if SAFE_WORD.fullmatch(w) else value_shape(w)


def safe_path(segments):
    out = []
    for i, seg in enumerate(segments):
        if i == 1 and segments[0] == "md" and re.fullmatch(r"[0-9a-f]{4}", seg):
            out.append(seg)
        else:
            out.append(safe_word(seg))
    return "/" + "/".join(out)


def msg_path(m):
    return safe_path([v.decode("utf-8", "replace") for n, v in m["opts"] if n == 11])


def msg_queries(m):
    out = []
    for n, v in m["opts"]:
        if n == 15:
            s = v.decode("utf-8", "replace")
            k, _, val = s.partition("=")
            out.append((k, val, "=" in s))
    return out


def query_text(k, v, has_equals):
    """Query key (verbatim only if safe) with the value's shape only. A bare word follows the same rule."""
    if has_equals:
        return f"{safe_word(k)}={value_shape(v)}"
    return safe_word(k)


def block_info(v):
    n = opt_uint(v)
    return n >> 4, bool(n & 8), n & 7


def option_summary(m, skip=(11, 15)):
    parts = []
    for n, v in m["opts"]:
        if n in skip:
            continue
        name = COAP_OPTIONS.get(n, f"opt{n}")
        if n in (23, 27):
            num, more, szx = block_info(v)
            parts.append(f"{name} num={num} M={int(more)} size={16 << szx}")
        elif n == 4:
            parts.append(f"ETag({len(v)} B)")
        elif n in UINT_OPTIONS:
            parts.append(f"{name}={opt_uint(v)}")
        else:
            parts.append(f"{name}({len(v)} B)")
    return ", ".join(parts)


# ----------------------------------------------------------------------------- protobuf

WT_NAME = {0: "varint", 1: "fixed64", 2: "len", 5: "fixed32"}


def pb_parse(buf):
    """Strict parse into [(field, wiretype, value, varint_len)]; returns None unless it consumes everything."""
    out, pos, n = [], 0, len(buf)
    while pos < n:
        key, pos2, ok = read_varint(buf, pos)
        if not ok:
            return None
        fn, wt = key >> 3, key & 7
        if fn < 1 or fn > 536870911 or wt not in (0, 1, 2, 5):
            return None
        pos = pos2
        if wt == 0:
            v, pos2, ok = read_varint(buf, pos)
            if not ok:
                return None
            out.append((fn, 0, v, pos2 - pos))
            pos = pos2
        elif wt == 1:
            if pos + 8 > n:
                return None
            out.append((fn, 1, int.from_bytes(buf[pos:pos + 8], "little"), 8))
            pos += 8
        elif wt == 5:
            if pos + 4 > n:
                return None
            out.append((fn, 5, int.from_bytes(buf[pos:pos + 4], "little"), 4))
            pos += 4
        else:
            ln, pos2, ok = read_varint(buf, pos)
            if not ok or pos2 + ln > n:
                return None
            out.append((fn, 2, bytes(buf[pos2:pos2 + ln]), 0))
            pos = pos2 + ln
    return out


def read_varint(buf, pos):
    v, shift = 0, 0
    for i in range(10):
        if pos + i >= len(buf):
            return 0, pos, False
        b = buf[pos + i]
        v |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            return v, pos + i + 1, True
    return 0, pos, False


def looks_like_message(val):
    if not val:
        return None
    if len(val) >= 4 and all(32 <= c < 127 for c in val):
        return None
    fields = pb_parse(val)
    if not fields or any(f[0] > 5000 for f in fields):
        return None
    return fields


class Node:
    def __init__(self):
        self.fields = {}


class Field:
    def __init__(self):
        self.count = 0
        self.wts = set()
        self.lmin = None
        self.lmax = None
        self.msgs = 0
        self.opaque = 0
        self.vmin = None
        self.vmax = None
        self.child = None


def build_tree(buf, node, depth=1):
    fields = pb_parse(buf)
    if fields is None:
        return False
    for fn, wt, val, vlen in fields:
        f = node.fields.setdefault(fn, Field())
        f.count += 1
        f.wts.add(wt)
        if wt == 2:
            f.lmin = len(val) if f.lmin is None else min(f.lmin, len(val))
            f.lmax = len(val) if f.lmax is None else max(f.lmax, len(val))
            if depth < PB_MAX_DEPTH and looks_like_message(val):
                f.msgs += 1
                f.child = f.child or Node()
                build_tree(val, f.child, depth + 1)
            else:
                f.opaque += 1
        elif wt == 0:
            f.vmin = vlen if f.vmin is None else min(f.vmin, vlen)
            f.vmax = vlen if f.vmax is None else max(f.vmax, vlen)
    return True


def render_tree(node, indent=0, out=None):
    out = [] if out is None else out
    for fn in sorted(node.fields):
        f = node.fields[fn]
        wts = "/".join(WT_NAME[w] for w in sorted(f.wts))
        line = f"{'  ' * indent}f{fn} {wts} x{f.count}"
        if 0 in f.wts:
            line += f" ({f.vmin}..{f.vmax} B)" if f.vmin != f.vmax else f" ({f.vmin} B)"
        if 2 in f.wts:
            line += f" len {f.lmin}..{f.lmax}" if f.lmin != f.lmax else f" len {f.lmin}"
            if f.msgs:
                line += f", message x{f.msgs}"
            if f.opaque:
                line += f", bytes x{f.opaque}"
        out.append(line)
        if f.child:
            render_tree(f.child, indent + 1, out)
    return out


def structure(payload):
    """Returns indented structure lines for a payload, or a one-line description."""
    if not payload:
        return ["(empty)"]
    root = Node()
    if not build_tree(payload, root):
        return [f"(not protobuf, {len(payload)} bytes)"]
    return render_tree(root)


def walk(buf, depth, prefix, leaves, subs):
    fields = pb_parse(buf)
    if fields is None:
        return
    counts = Counter(f[0] for f in fields)
    seen = Counter()
    for fn, wt, val, _ in fields:
        idx = seen[fn]
        seen[fn] += 1
        pe = prefix + ((fn, idx, counts[fn]),)
        if wt == 2 and depth < PB_MAX_DEPTH and looks_like_message(val):
            subs.append((pe, val))
            walk(val, depth + 1, pe, leaves, subs)
        else:
            leaves.append((pe, wt, val))


def render_path(pe, general=False):
    out = []
    for fn, idx, count in pe:
        s = f"f{fn}"
        if count > 1:
            s += "[*]" if general else "[last]" if idx == count - 1 else "[first]" if idx == 0 else f"[{idx}]"
        out.append(s)
    return ".".join(out)


# ----------------------------------------------------------------------------- exchanges

class Exchange:
    def __init__(self, t, direction, msg):
        self.t = t
        self.dir = direction
        self.req = msg
        self.path = msg_path(msg)
        self.queries = msg_queries(msg)
        self.resp = None
        self.t_resp = None
        self.t_ack = None
        self.resp_dir = None

    @property
    def method(self):
        return code_name(self.req["code"])

    @property
    def block2_req(self):
        for n, v in self.req["opts"]:
            if n == 23:
                return block_info(v)
        return None

    @property
    def block1_req(self):
        for n, v in self.req["opts"]:
            if n == 27:
                return block_info(v)
        return None


def pair_exchanges(session):
    exchanges, orphans = [], []
    pending = {}       # (requester dir, token) -> Exchange
    by_mid = {}        # (requester dir, mid) -> Exchange
    seen_mid = {}
    dups = 0
    for t, direction, m in session.coap:
        code = m["code"]
        sig = (direction, m["mid"], m["type"], code, m["token"])
        if sig in seen_mid and t - seen_mid[sig] < 90_000_000:
            dups += 1
            continue
        seen_mid[sig] = t
        cls = code >> 5
        if 1 <= code <= 31:     # request
            ex = Exchange(t, direction, m)
            exchanges.append(ex)
            by_mid[(direction, m["mid"])] = ex
            pending[(direction, m["token"])] = ex
        elif code == 0:         # empty message: ACK (separate response coming) or RST
            ex = by_mid.get((OTHER[direction], m["mid"]))
            if ex and m["type"] == 2 and ex.t_ack is None:
                ex.t_ack = t
            elif m["type"] != 2:
                orphans.append((t, direction, m))
        else:                   # response
            ex = None
            if m["type"] == 2:
                ex = by_mid.get((OTHER[direction], m["mid"]))
            if ex is None or ex.resp is not None:
                ex = pending.get((OTHER[direction], m["token"]))
            if ex is not None and ex.resp is None:
                ex.resp, ex.t_resp, ex.resp_dir = m, t, direction
            else:
                orphans.append((t, direction, m))
    return exchanges, orphans, dups


class Body:
    """A logical message body: a single payload, or blocks reassembled across Block1/Block2 exchanges."""

    def __init__(self, role, ex, exchanges):
        self.role = role                # 'response' | 'request'
        self.ex = ex                    # first exchange
        self.exchanges = exchanges
        self.data = b""                 # bytearray while blocks are appended, bytes once reassemble() returns
        self.complete = True
        self.blocks = []                # (t, size, num, more, szx)
        self.t_start = ex.t
        self.t_end = ex.t_resp or ex.t


def reassemble(exchanges):
    bodies = []
    open_resp, open_req = {}, {}
    for ex in exchanges:
        key = (ex.dir, ex.path, ex.req["code"])
        if ex.resp is not None:
            blk = None
            for n, v in ex.resp["opts"]:
                if n == 23:
                    blk = block_info(v)
            if blk is None:
                b = Body("response", ex, [ex])
                b.data = ex.resp["payload"]
                b.t_end = ex.t_resp
                bodies.append(b)
                open_resp.pop(key, None)
            else:
                num, more, szx = blk
                cur = open_resp.get(key)
                if num == 0:
                    if cur is not None:
                        cur.complete = False
                    cur = Body("response", ex, [])
                    cur.data = bytearray()
                    open_resp[key] = cur
                    bodies.append(cur)
                elif cur is None or cur.blocks[-1][2] + 1 != num:
                    if cur is not None and cur.blocks and cur.blocks[-1][2] == num:
                        continue    # a duplicate block
                    if cur is not None:
                        cur.complete = False
                    cur = None
                    open_resp.pop(key, None)
                    continue
                cur.exchanges.append(ex)
                cur.data.extend(ex.resp["payload"])
                cur.blocks.append((ex.t_resp, len(ex.resp["payload"]), num, more, szx))
                cur.t_end = ex.t_resp
                if not more:
                    open_resp.pop(key, None)
                elif len(cur.data) > MAX_BODY:
                    cur.complete = False
                    open_resp.pop(key, None)
        # request bodies
        if ex.req["payload"]:
            blk = ex.block1_req
            if blk is None:
                b = Body("request", ex, [ex])
                b.data = ex.req["payload"]
                b.t_end = ex.t
                bodies.append(b)
                open_req.pop(key, None)
            else:
                num, more, szx = blk
                cur = open_req.get(key)
                if num == 0:
                    cur = Body("request", ex, [])
                    cur.data = bytearray()
                    open_req[key] = cur
                    bodies.append(cur)
                elif cur is None or cur.blocks[-1][2] + 1 != num:
                    if cur is not None:
                        cur.complete = False
                    open_req.pop(key, None)
                    continue
                cur.exchanges.append(ex)
                cur.data.extend(ex.req["payload"])
                cur.blocks.append((ex.t, len(ex.req["payload"]), num, more, szx))
                cur.t_end = ex.t
                if not more:
                    open_req.pop(key, None)
    for cur in list(open_resp.values()) + list(open_req.values()):
        if cur.blocks and cur.blocks[-1][3]:
            cur.complete = False
    for b in bodies:
        b.data = bytes(b.data)
    return bodies


# ----------------------------------------------------------------------------- report

def fmt_s(us):
    return f"{us / 1e6:.2f}"


def cmp_word(a, b):
    return "equal" if a == b else "greater" if a > b else "less"


def length_delimited(fields):
    by_fn = defaultdict(list)
    for fn, wt, val, _ in fields:
        if wt == 2:
            by_fn[fn].append(val)
    return by_fn


def wrapper_levels(data, max_depth=4):
    """{path: {field: [length-delimited values]}} for the top level and every level reached through fields that occur
    exactly once and hold a message (single-message wrappers), to a bounded depth. None if data is not protobuf."""
    fields = pb_parse(data)
    if fields is None:
        return None
    levels = {(): length_delimited(fields)}
    frontier = [((), levels[()])]
    for _ in range(max_depth):
        nxt = []
        for path, by_fn in frontier:
            for fn, vals in by_fn.items():
                if len(vals) != 1:
                    continue
                sub = looks_like_message(vals[0])
                if sub:
                    lvl = length_delimited(sub)
                    levels[path + (fn,)] = lvl
                    nxt.append((path + (fn,), lvl))
        frontier = nxt
    return levels


def path_name(path):
    return ".".join(f"f{n}" for n in path)


def longest_common_run(ha, hb, cap=25_000_000):
    """Longest common contiguous run of two hash lists: (length, start in a, start in b), or None above the size cap."""
    if len(ha) * len(hb) > cap:
        return None
    pos = defaultdict(list)
    for j, h in enumerate(hb):
        pos[h].append(j)
    best, prev = (0, 0, 0), {}
    for i, h in enumerate(ha):
        cur = {}
        for j in pos.get(h, ()):
            n = prev.get(j - 1, 0) + 1
            cur[j] = n
            if n > best[0]:
                best = (n, i - n + 1, j - n + 1)
        prev = cur
    return best


def entropy(data):
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values()) if n else 0.0


def opaque_stats(data):
    return len(data), entropy(data), len(zlib.compress(data, 9)) / max(1, len(data))


def is_opaque(b):
    return bool(b.data) and b.complete and pb_parse(b.data) is None


def charset_class(v):
    if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", v):
        return "UUID"
    if is_num(v):
        return "decimal"
    if re.fullmatch(r"[0-9a-fA-F]+", v):
        return "hex"
    if re.fullmatch(r"[A-Za-z0-9_\-]+={0,2}", v):
        return "base64url"
    if re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", v):
        return "base64"
    return "other text"


def shape(v):
    return f"{charset_class(v)}, {len(v)} chars"


def counter_candidates(datas):
    """Header fields (1/2/4 bytes, BE/LE, offsets 0..31) that grow by the same small step (1..16) from each body to the next.
    A field is kept only when its first and last byte both vary across the samples, so a counter whose upper bytes
    happen to be constant is reported at its real width (the bytes that change), and one that carries into an upper
    byte is reported with that byte included."""
    found = []
    if len(datas) < 2:
        return found
    for width in (1, 2, 4):
        for order in ("big", "little"):
            if width == 1 and order == "little":
                continue
            for off in range(0, 32 - width + 1):
                if any(len(d) < off + width for d in datas):
                    continue
                vals = [int.from_bytes(d[off:off + width], order) for d in datas]
                steps = {b - a for a, b in zip(vals, vals[1:])}
                if len(steps) != 1 or not 1 <= min(steps) <= 16:
                    continue
                edges = (off, off + width - 1)
                if all(len({d[pos] for d in datas}) > 1 for pos in edges):
                    found.append((off, width, order, min(steps)))
    return found


def constant_neighbours(datas, off, width):
    """Positions of the constant bytes directly before and after a field (contiguous runs, no values)."""
    def const(pos):
        return all(len(d) > pos for d in datas) and len({d[pos] for d in datas}) == 1
    before, pos = [], off - 1
    while pos >= 0 and const(pos):
        before.append(pos)
        pos -= 1
    after, pos = [], off + width
    while pos < 32 and const(pos):
        after.append(pos)
        pos += 1
    def span(ps):
        ps = sorted(ps)
        return f"{ps[0]}" if len(ps) == 1 else f"{ps[0]}..{ps[-1]}"
    bits = []
    if before:
        bits.append(f"before: {span(before)}")
    if after:
        bits.append(f"after: {span(after)}")
    return "; ".join(bits) or "none"


def header_map(datas):
    """One character per byte position 0..31: C constant, v varies, # counter (+1 per body), . absent."""
    if not datas:
        return []
    chars = []
    for pos in range(32):
        col = [d[pos] for d in datas if len(d) > pos]
        if len(col) < len(datas):
            chars.append(".")
        elif len(datas) > 1 and all(b - a == 1 for a, b in zip(col, col[1:])):
            chars.append("#")
        elif len(set(col)) == 1:
            chars.append("C" if len(datas) > 1 else "?")
        else:
            chars.append("v")
    return chars


def render_map(chars):
    out, i = [], 0
    names = {"C": "constant", "v": "varies", "#": "counter +1", ".": "absent in some body", "?": "(one body: unknown)"}
    while i < len(chars):
        j = i
        while j + 1 < len(chars) and chars[j + 1] == chars[i]:
            j += 1
        out.append((f"{i}" if i == j else f"{i}-{j}") + f" {names[chars[i]]}")
        i = j + 1
    return "; ".join(out)


def length_fields(datas):
    """Header fields equal to the body length minus one small constant shared by every body of the kind."""
    out = []
    for width in (2, 4):
        for order in ("big", "little"):
            for off in range(0, 32 - width + 1):
                consts = set()
                for d in datas:
                    if len(d) < off + width:
                        consts.add(None)
                        break
                    c = len(d) - int.from_bytes(d[off:off + width], order)
                    consts.add(c if 0 <= c <= 16 else None)
                if len(consts) == 1 and None not in consts:
                    out.append((off, width, order, consts.pop()))
    return out


def opaque_findings(sessions, analyses):
    items = []                                   # (t, session index, kind, data, counts toward the counter search)
    for sess, an in zip(sessions, analyses):
        for b in an["bodies"]:
            if not is_opaque(b):
                continue
            ex = b.ex
            kind = f"{ex.method} {ex.path} {b.role}"
            counter = (b.role == "response" and ex.path == "/sync/dump" and ex.method == "GET") or \
                      (b.role == "request" and ex.path == "/sync/response" and ex.method in ("PUT", "POST"))
            items.append((b.t_start, sess.index, kind, b.data, counter))
    items.sort(key=lambda x: x[0])
    L = []
    if not items:
        return ["- No opaque (non-protobuf) bodies."]
    kinds = defaultdict(list)
    for it in items:
        kinds[it[2]].append(it)
    L.append(f"- {len(items)} opaque (non-protobuf) bodies in {len(kinds)} kind(s). Entropy is Shannon bits per byte; zlib ratio is compressed/original size at level 9 (above 1.0 means incompressible).")
    for kind, its in sorted(kinds.items()):
        st = [opaque_stats(i[3]) for i in its]
        L.append(f"  - {kind}: {len(its)} bodies, {min(x[0] for x in st)}..{max(x[0] for x in st)} B, entropy {min(x[1] for x in st):.2f}..{max(x[1] for x in st):.2f}, "
                 f"zlib ratio {min(x[2] for x in st):.2f}..{max(x[2] for x in st):.2f}")
        L.append(f"    - header map (bytes 0..31): {render_map(header_map([i[3] for i in its]))}")
        lf = length_fields([i[3] for i in its])
        L.append("    - header field equal to the body length minus a constant: " +
                 (", ".join(f"bytes {o}..{o + w - 1} {order[0].upper()}E{' (1 body only)' if len(its) == 1 else ''}, length - {c}" for o, w, order, c in lf[:6]) or "none"))
    if len(kinds) > 1:
        L.append(f"  - header map across all kinds (bytes 0..31): {render_map(header_map([i[3] for i in items]))}")
    cnt = [i for i in items if i[4]]
    groups = [("dump responses and PUT /sync/response bodies combined, in trace order", cnt)]
    by_kind = defaultdict(list)
    for it in cnt:
        by_kind[it[2]].append(it)
    if len(by_kind) > 1:
        groups += [(kind, its) for kind, its in sorted(by_kind.items())]
    if not cnt:
        L.append("- Counter search: no opaque /sync/dump response or /sync/response request bodies.")
    for label, its in groups:
        n = len(its)
        datas = [i[3] for i in its]
        if n < 2:
            L.append(f"- Counter search ({label}): needs at least 2 bodies; found {n}.")
            continue
        weak = n < 4
        spans = len({i[1] for i in its}) > 1
        cands = [c for c in counter_candidates(datas) if c[3] == 1 or n >= 4][:6]    # a larger step needs 4+ samples: two bodies always have a constant step
        if cands:
            for off, width, order, step in cands:
                L.append(f"- Counter ({label}): header {'byte ' + str(off) if width == 1 else 'bytes ' + str(off) + '..' + str(off + width - 1)} ({width} byte{'s' if width > 1 else ''}"
                         f"{', ' + order + '-endian' if width > 1 else ''}) increments by {step} per body across {n} bodies"
                         + (", continuing across DTLS sessions" if spans else "")
                         + f"; constant bytes next to it ({constant_neighbours(datas, off, width)})"
                         + ("; WEAK EVIDENCE: only %d samples, a coincidence is plausible" % n if weak else "") + ".")
        else:
            L.append(f"- Counter ({label}): none. No header field in bytes 0..31 increases by a constant step across {n} bodies"
                     + ("; with so few samples this is weak evidence either way" if weak else "") + ".")
    return L


def field1_bytes(ex):
    fields = pb_parse(ex.req["payload"]) if ex.req["payload"] else None
    if not fields:
        return None
    for fn, wt, val, _ in fields:
        if fn == 1 and wt == 2:
            return val
    return None


def event_matches(field, value):
    forms = []
    vb = value.encode("utf-8", "replace")
    if field == vb:
        forms.append("raw bytes")
    try:
        if field.decode("ascii").lower() == value.lower():
            forms.append("ASCII text")
    except UnicodeDecodeError:
        pass
    if field.hex() == value.lower():
        forms.append("hex text")
    for name, fn in (("base64 text", base64.b64decode), ("base64url text", base64.urlsafe_b64decode)):
        try:
            if fn(value + "=" * (-len(value) % 4)) == field:
                forms.append(name)
        except Exception:
            pass
    try:
        if bytes.fromhex(value) == field:
            forms.append("hex-decoded bytes")
    except ValueError:
        pass
    return forms


def cross_path_findings(sessions, analyses):
    ex_all = []
    for sess, an in zip(sessions, analyses):
        for ex in logical(an["exchanges"]):
            ex_all.append((ex.t, sess.index, ex))
    ex_all.sort(key=lambda x: x[0])
    L = []
    dumps, requests = [], []
    n_put = n_dump = 0
    for t, si, ex in ex_all:
        qs = {k: v for k, v, _ in ex.queries}
        if ex.path == "/sync/request" and ex.dir == BAND and ex.method == "POST":
            requests.append(ex)
        elif ex.path == "/sync/dump" and ex.method == "GET":
            n_dump += 1
            label = f"GET /sync/dump #{n_dump} (session {si})"
            parts = [f"{safe_word(k)}: {shape(v)}" for k, v in qs.items()]
            L.append(f"- {label}: query " + (", ".join(parts) or "none"))
            if "event" in qs:
                prior = [r for r in requests if r.t < ex.t]
                if not prior:
                    L.append("  - event vs band POST /sync/request field 1: no earlier request")
                else:
                    f1 = field1_bytes(prior[-1])
                    if f1 is None:
                        L.append("  - event vs band POST /sync/request field 1: the request has no field 1 length-delimited value")
                    else:
                        forms = event_matches(f1, qs["event"])
                        L.append(f"  - event vs most recent band POST /sync/request field 1 ({len(f1)} bytes): " +
                                 (("equal as " + ", ".join(forms)) if forms else "differs (raw bytes, ASCII, hex text and base64 text all checked)"))
            if "t" in qs:
                L.append(f"  - t looks {'numeric' if is_num(qs['t']) else 'non-numeric'} ({shape(qs['t'])})")
            if ex.resp is not None and ex.resp["code"] == 69:       # only dumps the phone actually answered 2.05
                dumps.append((ex, qs))
        elif ex.path == "/sync/response" and ex.method in ("PUT", "POST"):
            n_put += 1
            label = f"{ex.method} /sync/response #{n_put} (session {si})"
            L.append(f"- {label}: query " + (", ".join(f"{safe_word(k)}: {shape(v)}" for k, v in qs.items()) or "none"))
            prior = [d for d in dumps if d[0].t < ex.t]
            if not prior:
                L.append("  - no earlier GET /sync/dump to compare with")
                continue
            last_ex, last_q = prior[-1]
            for k, v in qs.items():
                if k in last_q:
                    rel = "equal" if last_q[k] == v else "differs"
                else:
                    rel = "absent in the dump query"
                earlier = [i for i, (_, q) in enumerate(prior[:-1], 1) if q.get(k) == v]
                cross = [k2 for k2, v2 in last_q.items() if k2 != k and v2 == v]
                L.append(f"  - {safe_word(k)} vs most recent GET /sync/dump: {rel}; equal to the same key in {len(earlier)} of {len(prior) - 1} earlier dump(s)" +
                         (f"; equals the dump's {', '.join(safe_word(c) for c in cross)} value" if cross else ""))
    return L or ["- No /sync/dump, /sync/response or /sync/request exchanges."]


def make_report(att, links, notes, unused, sessions, garbage, args):
    L = []
    w = L.append
    trace_us = (att.last_t - att.first_t) if att.first_t is not None else 0
    w("# sync-capture report")
    w("")
    w("Structure only: no payload bytes, keys, key IDs, identities, device addresses or absolute times. "
      "Times are seconds from the trace start (per trace) or from the session's first handshake record (per session). "
      "Generated by `research/sync-capture/sync_capture.py`.")
    w("")
    w("## Trace")
    w("")
    s = att.stats
    w(f"- Duration: {fmt_s(trace_us)} s; {s['records']} records ({s['hci_events']} HCI events, {s['acl_sent']} ACL sent, "
      f"{s['acl_received']} ACL received, {s['other_record_types']} other).")
    w(f"- ATT: {s['att_writes']} writes, {s['att_notifications']} notifications. Malformed ACL/L2CAP: "
      f"{s['malformed_acl'] + s['orphan_continuation_fragments'] + s['l2cap_length_mismatch']}.")
    for n, link in enumerate(links, 1):
        tag = f" (link {n})" if len(links) > 1 else ""
        w(f"- Gattlink link found by {link['source']}: connection handle 0x{link['conn'][0]:04X}, "
          f"phone writes on attribute handle 0x{link['tx']:04X}, band notifies on 0x{link['rx']:04X}" if link["tx"] is not None and link["rx"] is not None
          else f"- Gattlink link found by {link['source']}: connection handle 0x{link['conn'][0]:04X}, tx {link['tx']}, rx {link['rx']}")
        for name, g in (("phone→band", link["phone_to_band"]), ("band→phone", link["band_to_phone"])):
            c = g.c
            w(f"- Gattlink {name}{tag}: {c['packets']} packets ({c['data_packets']} data, {c['ack_only']} ack-only, "
              f"reset requests {c['control_request']}, reset completes {c['control_complete']}), "
              f"{c['retransmissions_dropped']} retransmissions dropped ({c['retransmission_payload_mismatch']} with a different payload), "
              f"{c['gaps']} gaps ({c['lost_packets']} packets lost), "
              f"{c['discarded_bytes']} unsynchronized bytes discarded, {c['ipv4_datagrams']} IPv4 datagrams "
              f"({c['udp_5684']} UDP/5684, {c['udp_other_port'] + c['unsupported_ip_protocol_or_fragment'] + c['invalid_udp_length']} other).")
            for t, lost in g.gaps[:5]:
                w(f"  - gap at {fmt_s(t - att.first_t)} s: {lost} packet(s) missing")
    if unused:
        w(f"- {unused} other connection(s) with ATT traffic carried no usable datagrams.")
    for n in notes:
        w(f"- Note: {n}")
    if garbage:
        w(f"- {garbage} datagram(s) did not parse as DTLS records.")
    w(f"- DTLS sessions: {len(sessions)}.")
    w("")

    analyses = []
    for sess in sessions:
        analyses.append(analyze_session(sess, att))
    all_dumps = []                       # (Body, session index, number within the session), in time order
    for sess, an in zip(sessions, analyses):
        for k, b in enumerate(dump_bodies(an), 1):
            all_dumps.append((b, sess.index, k))
    all_dumps.sort(key=lambda x: x[0].t_end)

    w("## Gate answers")
    w("")
    gate_answers(w, sessions, analyses, att, all_dumps)
    w("### Opaque bodies")
    w("")
    for line in opaque_findings(sessions, analyses):
        w(line)
    w("")
    w("### Cross-path query relations (equal/differs and value shapes only)")
    w("")
    for line in cross_path_findings(sessions, analyses):
        w(line)
    w("")

    for sess, an in zip(sessions, analyses):
        session_section(w, sess, an, att, all_dumps)
    return "\n".join(L) + "\n", analyses


def analyze_session(sess, att):
    exchanges, orphans, dups = pair_exchanges(sess)
    bodies = reassemble(exchanges)
    return {"exchanges": exchanges, "orphans": orphans, "dups": dups, "bodies": bodies}


def dump_bodies(an):
    return [b for b in an["bodies"] if b.role == "response" and b.ex.path == "/sync/dump" and b.ex.req["code"] == 1 and b.complete
            and b.ex.resp is not None and b.ex.resp["code"] == 69]


def gate_answers(w, sessions, analyses, att, all_dumps):
    any_decrypted = False
    for sess, an in zip(sessions, analyses):
        if not sess.coap:
            continue
        any_decrypted = True
        w(f"### Session {sess.index}")
        w("")
        dumps = dump_bodies(an)
        if not dumps:
            w("- No complete `GET /sync/dump` response in this session.")
        for i, b in enumerate(dumps, 1):
            dur = (b.t_end - b.ex.t) / 1e6
            kind = f"{len(b.blocks)} blocks" if b.blocks else "1 message"
            w(f"- Dump {i}: {len(b.data)} bytes in {kind}, {dur:.2f} s from request to last block"
              f" ({len(b.data) / dur:.0f} B/s)" if dur > 0 else f"- Dump {i}: {len(b.data)} bytes in {kind}")
        exchanges = an["exchanges"]
        # writes by the phone after each dump
        bounds = [b.t_end for b in dumps] + [None]
        for i, b in enumerate(dumps):
            lo = b.t_end
            hi = dumps[i + 1].ex.t if i + 1 < len(dumps) else lo + 60_000_000
            writes = [ex for ex in exchanges if ex.dir == PHONE and ex.req["code"] in (2, 3, 4) and lo <= ex.t < hi]
            if writes:
                w(f"- After dump {i + 1}, phone→band writes: " +
                  "; ".join(f"{ex.method} {ex.path} ({len(ex.req['payload'])} B)" +
                            (f" → {code_name(ex.resp['code'])}" if ex.resp else "") for ex in writes))
            else:
                w(f"- After dump {i + 1}: no phone→band PUT/POST/DELETE" + (" before the next dump" if i + 1 < len(dumps) else " within 60 s"))
        for i in range(1, len(dumps)):
            w(f"- Dump {i + 1} vs dump {i}: " + overlap_summary(dumps[i].data, dumps[i - 1].data))
        for ex in exchanges:
            if ex.dir == BAND and ex.path == "/sync/request":
                nxt = next_requests(exchanges, ex)
                ans = code_name(ex.resp["code"]) if ex.resp else "no response"
                lat = f", latency {(ex.t_resp - ex.t) / 1e6:.2f} s" if ex.resp else ""
                pl = f", payload {len(ex.resp['payload'])} B" if ex.resp and ex.resp["payload"] else ""
                w(f"- Band `{ex.method} /sync/request` at {fmt_s(ex.t - sess.t0)} s: phone answered {ans}{lat}{pl}; "
                  f"phone then asked for: " + (", ".join(f"{e.method} {e.path} (+{(e.t - ex.t) / 1e6:.2f} s)" for e in nxt[:6]) or "nothing within 10 s"))
        w("")
    if not any_decrypted:
        w("No session was decrypted (see the session sections for the reason).")
        w("")
    cross = [(a, b) for a, b in zip(all_dumps, all_dumps[1:]) if a[1] != b[1]]
    if cross:
        w("### Dumps in different sessions")
        w("")
        for (pb_, ps, pk), (cb, cs, ck) in cross:
            w(f"- Dump {cs}.{ck} vs previous dump {ps}.{pk} ({(cb.t_end - pb_.t_end) / 1e6:.0f} s apart): " + overlap_summary(cb.data, pb_.data))
        w("")


def logical(exchanges):
    """Exchanges that are not Block1/Block2 continuation blocks."""
    out = []
    for e in exchanges:
        b1, b2 = e.block1_req, e.block2_req
        if (b1 and b1[0] > 0) or (b2 and b2[0] > 0):
            continue
        out.append(e)
    return out


def next_requests(exchanges, ex, window=10_000_000):
    return [e for e in logical(exchanges) if e.dir == PHONE and ex.t < e.t <= ex.t + window]


def overlap_summary(cur, prev):
    if cur == prev:
        return "bodies are byte-identical"
    la, lb = wrapper_levels(cur), wrapper_levels(prev)
    if not la or not lb:
        return "bodies differ (not comparable: at least one is opaque, not protobuf)"
    # Compare the largest repeated length-delimited field (by total bytes) at the top level or inside single-message wrappers.
    best = None
    for path, by_fn in la.items():
        for fn, vals in by_fn.items():
            if len(vals) >= 2:
                size = sum(len(v) for v in vals)
                if best is None or size > best[0]:
                    best = (size, path, fn)
    if best is None:
        targets = [((), fn) for fn in sorted(la[()])]
        if not targets:
            return "bodies differ (no length-delimited fields to compare)"
    else:
        targets = [(best[1], best[2])]
    parts = []
    for path, fn in targets:
        ea, eb = la[path].get(fn, []), lb.get(path, {}).get(fn, [])
        ha = [hashlib.sha256(x).digest() for x in ea]
        hb = [hashlib.sha256(x).digest() for x in eb]
        shared = len(set(ha) & set(hb))
        where = path_name(path + (fn,))
        text = (f"compared {where}: {shared} of {len(ea)} elements also in the previous dump ({100 * shared / max(1, len(ea)):.0f}%), "
                f"{len(ea) - shared} new, previous had {len(eb)}" + (f" (reached through single-message wrapper field {path_name(path)})" if path else ""))
        if shared:
            run = longest_common_run(ha, hb)
            if run is None:
                text += "; longest aligned run not computed (too many elements)"
            else:
                n, i, j = run
                text += f"; longest aligned run {n} (elements {i}..{i + n - 1} here are {j}..{j + n - 1} before)"
        parts.append(text)
    return "bodies differ; " + " | ".join(parts)


def session_section(w, sess, an, att, all_dumps):
    w(f"## Session {sess.index}")
    w("")
    start = (sess.t0 - att.first_t) / 1e6
    w(f"- Starts at {start:.2f} s into the trace; lasts {(sess.t_end - sess.t0) / 1e6:.2f} s.")
    if sess.orphan:
        w("- No ClientHello was seen: the trace starts inside this session, so it cannot be decrypted.")
    ident = sess.identity_kind or "not seen"
    w(f"- PSK identity: {ident}" + (f" (key slot: {sess.slot})" if sess.slot else "") + ".")
    if sess.suite is not None:
        w(f"- Cipher suite 0x{sess.suite:04X}; extended master secret {'negotiated' if sess.ems else 'not negotiated'}; "
          f"HelloVerifyRequest {'used' if sess.hvr else 'not used'}.")
    def fin(v):
        return "verified" if v is True else "FAILED" if v is False else "not checked"
    w(f"- Finished: band {fin(sess.finished[BAND])}, phone {fin(sess.finished[PHONE])}.")
    if sess.t_ch is not None and sess.t_done is not None:
        w(f"- Handshake took {(sess.t_done - sess.t_ch) / 1e6:.2f} s (first ClientHello to the band's Finished).")
    rec = Counter()
    for (d, c, e), n in sess.records.items():
        rec[(d, {20: "ChangeCipherSpec", 21: "Alert", 22: "Handshake", 23: "ApplicationData"}[c])] += n
    w("- Records: " + ", ".join(f"{ARROW[d]} {c} x{n}" for (d, c), n in sorted(rec.items())) + ".")
    w(f"- Decrypt failures (bad tag, never output): band→phone {sess.decrypt_fail[BAND]}, phone→band {sess.decrypt_fail[PHONE]}; "
      f"duplicate records skipped: {sess.dup_records}; undecryptable: {sum(sess.undecryptable.values())}"
      + (" (" + "; ".join(f"{k}: {v}" for k, v in sess.undecryptable.items()) + ")" if sess.undecryptable else "") + ".")
    if sess.gl_gens and len(sess.gl_gens) > 1:
        w(f"- Spans {len(sess.gl_gens)} Gattlink stream generations (resets inside the session).")
    for t, d, level, desc, enc in sess.alerts:
        w(f"- Alert {ARROW[d]} at {(t - sess.t0) / 1e6:.2f} s: level {level}, description {desc}" + (" (encrypted)" if enc else "") + ".")
    for n in dict.fromkeys(sess.notes):
        w(f"- Note: {n}")
    w(f"- CoAP messages decoded: {len(sess.coap)} ({len(sess.plain)} application-data records; "
      f"{len(sess.plain) - len(sess.coap)} not CoAP). Duplicate CoAP messages skipped: {an['dups']}.")
    w("")
    if not sess.coap:
        return
    exchange_table(w, sess, an)
    structures(w, sess, an, att)
    relations(w, sess, an, att, all_dumps)


def exchange_table(w, sess, an):
    w(f"### Session {sess.index} exchanges")
    w("")
    w("| t (s) | from | request | path | query | request options | req B | response | response options | resp B | latency (s) | blocks |")
    w("|---|---|---|---|---|---|---|---|---|---|---|---|")
    rows = []
    covered = set()
    bodies_by_first = {}
    skip = set()
    for b in an["bodies"]:
        if b.blocks:
            bodies_by_first.setdefault(id(b.ex), b)
            for e in b.exchanges[1:]:
                skip.add(id(e))
    for ex in an["exchanges"]:
        if id(ex) in skip:
            continue
        q = ", ".join(query_text(k, v, has) for k, v, has in ex.queries)
        resp, rb, blocks, lat, ropts = "-", "-", "", "", "-"
        if ex.resp:
            resp = f"{TYPES[ex.resp['type']]} {code_name(ex.resp['code'])}"
            rb = str(len(ex.resp["payload"]))
            ropts = option_summary(ex.resp) or "-"
            lat = f"{(ex.t_resp - ex.t) / 1e6:.2f}"
        elif ex.t_ack:
            resp = "ACK only"
        b = bodies_by_first.get(id(ex))
        if b:
            sizes = f"{len(b.data)} B total"
            gaps = [b.blocks[i + 1][0] - b.blocks[i][0] for i in range(len(b.blocks) - 1)]
            gap = f", gaps {min(gaps) / 1e6:.2f}..{max(gaps) / 1e6:.2f} s" if gaps else ""
            nums = [x[2] for x in b.blocks]
            span = f"num {nums[0]}..{nums[-1]}" if nums == list(range(nums[0], nums[0] + len(nums))) else "num " + ",".join(map(str, nums[:12]))
            blocks = f"{b.role} {len(b.blocks)} blocks ({span}), {sizes}, {(b.t_end - ex.t) / 1e6:.2f} s{gap}" + ("" if b.complete else ", INCOMPLETE")
            lat = f"{(b.t_end - ex.t) / 1e6:.2f}"
        sig = (ex.dir, TYPES[ex.req["type"]], ex.method, ex.path, q, re.sub(r"num=\d+", "num=*", option_summary(ex.req)), resp,
               re.sub(r"num=\d+", "num=*", ropts), blocks if b else "")
        rows.append((ex.t, sig, [fmt_s(ex.t - sess.t0), ARROW[ex.dir], f"{TYPES[ex.req['type']]} {ex.method}", f"`{ex.path}`",
                                 q or "-", option_summary(ex.req) or "-", str(len(ex.req["payload"])), resp, ropts, rb, lat or "-", blocks or "-"]))
    for t, d, m in an["orphans"]:
        rows.append((t, ("orphan", d, m["type"], m["code"]), [fmt_s(t - sess.t0), ARROW[d], f"{TYPES[m['type']]} {code_name(m['code'])}", "-", "-",
                                                                option_summary(m) or "-", str(len(m["payload"])), "(unmatched)", "-", "-", "-", "-"]))
    rows.sort(key=lambda r: r[0])
    i = 0
    while i < len(rows):
        j = i
        while j + 1 < len(rows) and rows[j + 1][1] == rows[i][1]:
            j += 1
        if j - i >= 3:
            first, last = rows[i][2][:], rows[j][2]
            first[0] = f"{rows[i][2][0]}..{rows[j][2][0]}"
            first[3] = first[3] + f" ×{j - i + 1}"
            w("| " + " | ".join(first) + " |")
        else:
            for k in range(i, j + 1):
                w("| " + " | ".join(rows[k][2]) + " |")
        i = j + 1
    w("")


def structures(w, sess, an, att):
    w(f"### Session {sess.index} protobuf structure (field numbers, wire types, counts, lengths; no values)")
    w("")
    seen = {}
    for b in an["bodies"]:
        if not b.data:
            continue
        ex = b.ex
        who = f"{ARROW[ex.dir]} {ex.method} {ex.path} {b.role}"
        lines = structure(b.data)
        if lines and lines[0].startswith("(not protobuf"):
            n_, ent, ratio = opaque_stats(b.data)
            lines = [f"opaque body: {n_} B, entropy {ent:.2f} bits/byte, zlib ratio {ratio:.2f}"]
        e = seen.setdefault((who, tuple(lines)), [0, b, []])
        e[0] += 1
        if SHOW_HASHES and len(b.data) >= 64:
            h = hashlib.sha256(b.data).hexdigest()[:16]
            if h not in e[2] and len(e[2]) < 6:
                e[2].append(h)
    for (who, lines), (n, b, hashes) in seen.items():
        w(f"**{who}**, {len(b.data)} B" + (f" ({len(b.blocks)} blocks)" if b.blocks else "") +
          (f", seen {n}x" if n > 1 else "") + ("" if b.complete else ", INCOMPLETE") +
          (f", sha256 {', '.join(hashes)}" if hashes else ""))
        w("")
        w("```")
        for line in lines:
            w(line)
        w("```")
        w("")


def relations(w, sess, an, att, all_dumps):
    w(f"### Session {sess.index} relations (no values)")
    w("")
    exchanges, bodies = an["exchanges"], an["bodies"]
    # (a) repeated requests to the same path
    groups = defaultdict(list)
    for ex in exchanges:
        blk2, blk1 = ex.block2_req, ex.block1_req
        if (blk2 and blk2[0] > 0) or (blk1 and blk1[0] > 0):
            continue
        groups[(ex.dir, ex.method, ex.path)].append(ex)
    w("**Repeated requests to the same path**")
    w("")
    any_rel = False
    for (d, method, path), exs in groups.items():
        if len(exs) < 2:
            continue
        any_rel = True
        parts = []
        for i in range(1, min(len(exs), 40)):
            a, b = exs[i - 1], exs[i]
            rel = []
            qa, qb = {k: v for k, v, _ in a.queries}, {k: v for k, v, _ in b.queries}
            for k in sorted(set(qa) | set(qb)):
                if k in qa and k in qb:
                    va, vb = qa[k], qb[k]
                    rel.append(f"{safe_word(k)} {cmp_word(int(vb), int(va)) if is_num(va) and is_num(vb) else 'equal' if va == vb else 'differs'}")
                else:
                    rel.append(f"{safe_word(k)} {'added' if k in qb else 'removed'}")
            ea = next((v for n, v in a.req["opts"] if n == 4), None)
            eb = next((v for n, v in b.req["opts"] if n == 4), None)
            if ea is not None or eb is not None:
                if ea is None or eb is None or len(ea) != len(eb) or len(ea) > 8:
                    rel.append("ETag " + ("equal" if ea == eb else "differs"))
                else:
                    rel.append("ETag " + cmp_word(int.from_bytes(eb, "big"), int.from_bytes(ea, "big")))
            ra = next((v for n, v in a.resp["opts"] if n == 4), None) if a.resp else None
            rb_ = next((v for n, v in b.resp["opts"] if n == 4), None) if b.resp else None
            if ra is not None or rb_ is not None:
                if ra is None or rb_ is None or len(ra) != len(rb_) or len(ra) > 8:
                    rel.append("response ETag " + ("equal" if ra == rb_ else "differs"))
                else:
                    rel.append("response ETag " + cmp_word(int.from_bytes(rb_, "big"), int.from_bytes(ra, "big")))
            if a.req["payload"] or b.req["payload"]:
                rel.append("body " + ("equal" if a.req["payload"] == b.req["payload"] else f"differs ({len(a.req['payload'])}->{len(b.req['payload'])} B)"))
            parts.append(f"#{i + 1} vs #{i}: " + (", ".join(rel) or "no query/ETag/body"))
        collapsed = Counter(parts[i].split(": ", 1)[1] for i in range(len(parts)))
        w(f"- {ARROW[d]} {method} `{path}` ×{len(exs)}:")
        if len(collapsed) <= 3:
            for text, n in collapsed.items():
                w(f"  - {n} consecutive pair(s): {text}")
        else:
            for p in parts[:8]:
                w(f"  - {p}")
            if len(parts) > 8:
                w(f"  - ... {len(parts) - 8} more pairs")
    if not any_rel:
        w("- No path was requested more than once.")
    w("")

    # (b) PUT/POST bodies against the most recent dump
    w("**Write bodies vs the most recent `/sync/dump` response**")
    w("")
    dumps = dump_bodies(an)
    wrote = False
    for b in bodies:
        if b.role != "request" or b.ex.req["code"] not in (2, 3) or not b.data:
            continue
        prev = [(d, ds_, dk) for d, ds_, dk in all_dumps if d.t_end <= b.t_start]
        wrote = True
        label = f"{ARROW[b.ex.dir]} {b.ex.method} `{b.ex.path}` at {fmt_s(b.t_start - sess.t0)} s ({len(b.data)} B)"
        if not prev:
            w(f"- {label}: no earlier dump to compare with")
            continue
        dump, dsess, dk = prev[-1]
        k = f"{dk}" if dsess == sess.index else f"{dsess}.{dk}"
        dl, ds, rl, rs = [], [], [], []
        walk(dump.data, 1, (), dl, ds)
        walk(b.data, 1, (), rl, rs)
        index = defaultdict(list)
        for pe, wt, val in dl:
            index[("b", val) if wt == 2 else ("n", val)].append((pe, wt))
        sub_index = defaultdict(list)
        for pe, val in ds:
            if len(val) >= 4:
                sub_index[hashlib.sha256(val).digest()].append(pe)
        hits = []
        for pe, wt, val in rl:
            if wt == 2:
                if len(val) < 4:
                    continue
                key = ("b", val)
            else:
                if wt == 0 and val < 65536:
                    continue
                key = ("n", val)
            for dpe, dwt in index.get(key, [])[:6]:
                hits.append(f"{render_path(pe)} == dump {k} {render_path(dpe)} ({WT_NAME[wt]})")
        for pe, val in rs:
            if len(val) >= 4:
                for dpe in sub_index.get(hashlib.sha256(val).digest(), [])[:6]:
                    hits.append(f"{render_path(pe)} == dump {k} {render_path(dpe)} (whole sub-message)")
        total = sum(1 for _, wt, val in rl if (wt == 2 and len(val) >= 4) or (wt != 2 and not (wt == 0 and val < 65536)))
        w(f"- {label}: {len(hits)} match(es) among {total} qualifying leaf value(s)" + (":" if hits else "."))
        for h in hits[:12]:
            w(f"  - `{b.ex.method} {b.ex.path} {h}`")
        if len(hits) > 12:
            w(f"  - ... {len(hits) - 12} more")
    if not wrote:
        w("- No PUT or POST request bodies.")
    w("")

    # (c) consecutive dumps
    w("**Consecutive `/sync/dump` bodies**")
    w("")
    if len(dumps) < 2:
        w(f"- {len(dumps)} complete dump(s): nothing to compare.")
    for i in range(1, len(dumps)):
        w(f"- Dump {i + 1} vs {i}: {overlap_summary(dumps[i].data, dumps[i - 1].data)}")
    w("")

    # (d) timestamp-like leaves
    w("**Timestamp-like values** (varint/fixed within 2 years of the message time as Unix seconds or ms; minutes relative to the message time, negative = in the past)")
    w("")
    stats = {}
    for b in bodies:
        if not b.data:
            continue
        t_msg = (b.t_end if b.role == "response" else b.t_start) / 1e6
        leaves, subs = [], []
        walk(b.data, 1, (), leaves, subs)
        for pe, wt, val in leaves:
            if wt == 2:
                continue
            for unit, div in (("s", 1), ("ms", 1000)):
                if abs(val / div - t_msg) <= TWO_YEARS and val > 10 ** 9:
                    key = (f"{b.role} {b.ex.method} {b.ex.path}", render_path(pe, True), unit)
                    mins = (val / div - t_msg) / 60
                    e = stats.setdefault(key, [0, mins, mins])
                    e[0] += 1
                    e[1], e[2] = min(e[1], mins), max(e[2], mins)
                    break
    if not stats:
        w("- None found.")
    for (who, path, unit), (n, lo, hi) in sorted(stats.items()):
        w(f"- {who} {path}: {n} value(s) as Unix {unit}, {lo:.1f}..{hi:.1f} min")
    w("")

    # (e) band-initiated requests
    w("**Band-initiated requests**")
    w("")
    band = [ex for ex in exchanges if ex.dir == BAND]
    if not band:
        w("- None.")
    for ex in band[:60]:
        w(f"- {fmt_s(ex.t - sess.t0)} s `{ex.method} {ex.path}`" + (f" query keys {', '.join(safe_word(k) for k, _, h in ex.queries)}" if ex.queries else "") +
          f", request {len(ex.req['payload'])} B" +
          (f"; phone answered {code_name(ex.resp['code'])} in {(ex.t_resp - ex.t) / 1e6:.2f} s, {len(ex.resp['payload'])} B" if ex.resp else "; no response"))
        if ex.req["payload"]:
            w("  - request structure: " + " / ".join(l.strip() for l in structure(ex.req["payload"])[:12]))
        if ex.resp and ex.resp["payload"]:
            w("  - response structure: " + " / ".join(l.strip() for l in structure(ex.resp["payload"])[:12]))
        nxt = next_requests(exchanges, ex)
        w("  - phone requested next within 10 s: " + (", ".join(f"{e.method} `{e.path}` (+{(e.t - ex.t) / 1e6:.2f} s)" for e in nxt[:8]) or "nothing"))
    if len(band) > 60:
        w(f"- ... {len(band) - 60} more band-initiated requests")
    w("")


# ----------------------------------------------------------------------------- leak scan, keys, CLI

def load_keys(stream):
    try:
        raw = json.load(stream)
        if isinstance(raw, dict) and "fields" in raw:
            raw = {f.get("label"): f.get("value") for f in raw["fields"]}
        keys = {}
        for slot in ("primary", "secondary"):
            k = base64.b64decode(raw[slot + "Key"], validate=True)
            if len(k) != 16:
                raise ValueError
            keys[slot] = k
            keys[slot + "Id"] = int(raw[slot + "KeyId"])
            if not 0 <= keys[slot + "Id"] <= 0xFFFFFFFF:
                raise ValueError
        if keys["primaryId"] == keys["secondaryId"]:
            raise ValueError
    except Exception:
        raise DecodeError("could not read the band keys from stdin (expected the 1Password item JSON or "
                          "{primaryKey, secondaryKey, primaryKeyId, secondaryKeyId})") from None
    return keys


def leak_needles(keys, sessions, addresses):
    needles = {}
    def add(label, s):
        if s:
            needles[s] = label
    for slot in ("primary", "secondary"):
        raw = keys[slot]
        b64, url = base64.b64encode(raw).decode(), base64.urlsafe_b64encode(raw).decode()
        for s in (b64, b64.rstrip("="), url, url.rstrip("=")):
            add(f"{slot} key (base64)", s)
        hx = raw.hex()
        pairs = [f"{b:02x}" for b in raw]
        for case in (str.lower, str.upper):
            for sep in ("", " ", ":", "-", ","):
                add(f"{slot} key (hex)", case(sep.join(pairs)))
            add(f"{slot} key (hex)", ", ".join("0x" + case(p) for p in pairs))
            add(f"{slot} key (hex)", "".join("\\x" + case(p) for p in pairs))
        add(f"{slot} key (bytes)", ", ".join(str(b) for b in raw))
        add(f"{slot} key (bytes)", ",".join(str(b) for b in raw))
        kid = keys[slot + "Id"]
        add(f"{slot} key ID (decimal)", str(kid))
        add(f"{slot} key ID (hex)", f"{kid:08x}")
        add(f"{slot} key ID (hex)", f"{kid:08X}")
    for s in sessions:
        if s.identity_text and s.identity_kind != "BOOTSTRAP":   # BOOTSTRAP is public, not a secret
            add("PSK identity", s.identity_text)
            add("PSK identity (hex)", s.identity_text.encode("latin-1", "replace").hex())
            for part in re.findall(r"[0-9A-Fa-f]{8}", s.identity_text):      # key ID and expiry parts on their own
                add("PSK identity part", part.lower())
                add("PSK identity part", part.upper())
    for a in addresses:
        for raw in (a, a[::-1]):
            hx = raw.hex()
            for sep in (":", "-", ""):
                add("device address", sep.join(hx[i:i + 2] for i in range(0, 12, 2)))
                add("device address", sep.join(hx[i:i + 2] for i in range(0, 12, 2)).upper())
    return needles


def leak_scan(text, needles):
    hits = []
    lower = text.lower()
    for needle, label in needles.items():
        if re.fullmatch(r"[0-9]+", needle):
            found = re.search(r"(?<![0-9])" + re.escape(needle) + r"(?![0-9])", text) is not None
        elif re.fullmatch(r"[0-9a-fA-F:\- ,x\\]+", needle):
            found = needle.lower() in lower
        else:
            found = needle in text
        if found:
            hits.append(label)
    if re.search(r"(?<![0-9A-Fa-f:])[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}(?![0-9A-Fa-f:])", text):
        hits.append("a Bluetooth-address-shaped string")
    return sorted(set(hits))


def parse_int(s):
    return int(s, 0)


def git_out(parent, *args):
    try:
        r = subprocess.run(["git", "-C", parent, *args], capture_output=True, text=True)
    except OSError:
        raise DecodeError("git is required to verify that --plaintext-dir is ignored") from None
    return r


def check_ignored(directory):
    """Returns the resolved directory after three checks: it is inside a 'captures' folder, git ignores a file in it, and the
    ignoring rule comes from the repo's own .gitignore or .git/info/exclude (a global excludes file does not count).
    Creates nothing when a check fails."""
    directory = os.path.realpath(directory)
    if "captures" not in directory.split(os.sep):
        raise DecodeError("--plaintext-dir must be inside a folder named captures/ ; refusing")
    parent = directory
    while not os.path.isdir(parent):
        parent = os.path.dirname(parent)
    top = git_out(parent, "rev-parse", "--show-toplevel")
    excl = git_out(parent, "rev-parse", "--path-format=absolute", "--git-path", "info/exclude")
    if top.returncode != 0 or excl.returncode != 0:
        raise DecodeError("--plaintext-dir is not inside a git repository; refusing")
    top_dir = os.path.realpath(top.stdout.strip())
    exclude_file = os.path.realpath(excl.stdout.strip())
    probe = os.path.join(directory, "x.bin")
    r = git_out(parent, "check-ignore", "-v", "--", probe)
    if r.returncode != 0 or "\t" not in r.stdout:
        raise DecodeError("--plaintext-dir is not ignored by git (use the gitignored captures/ folder); refusing")
    source, _, pattern = r.stdout.split("\t", 1)[0].rsplit(":", 2)
    if pattern.startswith("!"):
        raise DecodeError("--plaintext-dir matches a negated ignore rule, so git does not ignore it; refusing")
    source = os.path.realpath(source if os.path.isabs(source) else os.path.join(top_dir, source))
    own = (os.path.basename(source) == ".gitignore" and (source == top_dir or source.startswith(top_dir + os.sep))) or source == exclude_file
    if not own:
        raise DecodeError("--plaintext-dir is only ignored by a global excludes file, not by this repo's .gitignore or .git/info/exclude; refusing")
    os.makedirs(directory, exist_ok=True)
    return directory


def write_plaintext(directory, sessions, analyses):
    n = 0
    for sess, an in zip(sessions, analyses):
        for i, b in enumerate(an["bodies"], 1):
            if not b.data:
                continue
            name = re.sub(r"[^A-Za-z0-9]+", "_", b.ex.path.strip("/")) or "root"
            fn = f"s{sess.index}-{i:03d}-{b.ex.method}-{name}-{b.role}.bin"
            try:
                fd = os.open(os.path.join(directory, fn), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            except FileExistsError:
                raise DecodeError("a plaintext file already exists in --plaintext-dir (refusing to overwrite or follow it); use an empty directory") from None
            with os.fdopen(fd, "wb") as f:
                f.write(b.data)
            n += 1
    return n


def main(argv=None):
    ap = argparse.ArgumentParser(description="Structure-only decoder for a PacketLogger trace of a Fitbit Air sync.")
    ap.add_argument("trace", help="PacketLogger .pklg file")
    ap.add_argument("--keys-stdin", action="store_true", required=True,
                    help="read the band keys as JSON from stdin (the 1Password item JSON, or {primaryKey, secondaryKey, primaryKeyId, secondaryKeyId})")
    ap.add_argument("--out", help="write the report here instead of stdout (only after the leak scan passes)")
    ap.add_argument("--plaintext-dir", help="also write decrypted bodies here; must be ignored by git")
    ap.add_argument("--body-hashes", action="store_true", help="print a truncated SHA-256 for each distinct body of 64 bytes or more")
    ap.add_argument("--conn", type=parse_int, help="HCI connection handle of the Air (default: auto-detect)")
    ap.add_argument("--tx-handle", type=parse_int, help="ATT handle the phone writes Gattlink to (ABBAFF01)")
    ap.add_argument("--rx-handle", type=parse_int, help="ATT handle the band notifies on (ABBAFF02)")
    args = ap.parse_args(argv)

    global SHOW_HASHES
    SHOW_HASHES = args.body_hashes
    KEYS.update(load_keys(sys.stdin))
    if args.plaintext_dir:
        args.plaintext_dir = check_ignored(args.plaintext_dir)

    att = AttEvents()
    truncated = False
    for t, rtype, payload in read_pklg(args.trace):
        if t is None:
            truncated = True
            break
        att.feed(t, rtype, payload)
    if att.first_t is None:
        raise DecodeError("the trace has no records")
    links, notes, unused = find_links(att, args)
    sessions, garbage = build_sessions(links)
    report, analyses = make_report(att, links, notes, unused, sessions, garbage, args)
    if truncated:
        report = report.replace("## Trace\n", "## Trace\n\n- WARNING: the last record is cut off.\n", 1)
    hits = leak_scan(report, leak_needles(KEYS, sessions, att.addresses))
    if hits:
        print("LEAK: the report would contain " + ", ".join(hits) + ". Nothing written.", file=sys.stderr)
        return 2
    if args.plaintext_dir:
        n = write_plaintext(args.plaintext_dir, sessions, analyses)
        print(f"wrote {n} decrypted bodies to the ignored plaintext directory", file=sys.stderr)
    if args.out:
        fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        with os.fdopen(fd, "w") as f:
            f.write(report)
    else:
        sys.stdout.write(report)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except DecodeError as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)
    except (OSError, MemoryError) as e:
        print(f"error: {type(e).__name__}: {e.strerror if isinstance(e, OSError) else ''}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:      # malformed input must be reported, not crash with a traceback that could echo data
        tb = e.__traceback__
        while tb.tb_next:
            tb = tb.tb_next
        print(f"error: internal failure while decoding ({type(e).__name__} at line {tb.tb_lineno}); "
              "the trace is probably malformed", file=sys.stderr)
        sys.exit(1)
