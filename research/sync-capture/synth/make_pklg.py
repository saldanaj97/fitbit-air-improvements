#!/usr/bin/env python3
"""Writes a SYNTHETIC Apple PacketLogger (.pklg) trace from the harness's Gattlink packet logs.

Original code (MIT, same as the Ferry project). The record layout follows what Wireshark's
packetlogger reader and Apple's `packetlogger convert` accept: per record a 4-byte big-endian
length (8 timestamp bytes + 1 type byte + payload), a 4-byte seconds and a 4-byte microseconds
timestamp, a type byte, then the payload. Type 0x01 is an HCI event, 0x02 an ACL packet sent by
the host (phone to band), 0x03 an ACL packet received (band to phone), 0xFC a text log line.

The trace holds:
  - the main session  : hub -> band as ATT Write Command on attribute handle 0x0042,
                        band -> hub as ATT Handle Value Notification on 0x0044, ACL-fragmented to 27 bytes
  - after a disconnect and reconnect (a second connection handle, same attribute handles): a BOOTSTRAP
    session, then a second normal session (so two links, three DTLS sessions, and dumps that cross sessions)
  - an unrelated second connection with noise, including garbage on the same attribute handles
  - synthetic HCI connection events carrying fake device addresses, for the leak scan

usage: make_pklg.py --main PREFIX --bootstrap PREFIX --main2 PREFIX --opaque P1 P2 --out FILE [--discovery] [--lossy]
"""
import argparse
import random
import struct

TRACE_START = 1781524800 + 18000      # synthetic: T0 + 5 h (T0 is the base time in harness.c)
CONN_AIR, CONN_NOISE, CONN_AIR2 = 0x0040, 0x0041, 0x0043
TX_HANDLE, RX_HANDLE = 0x0042, 0x0044  # attribute handles: phone writes, band notifies
ACL_FRAGMENT = 27
FAKE_ADDR_AIR = bytes.fromhex("02aabbcc0d01")       # synthetic addresses (little-endian on the wire)
FAKE_ADDR_NOISE = bytes.fromhex("02aabbcc0e02")


def read_log(path):
    out = []
    with open(path) as f:
        for line in f:
            us, hexdata = line.split()
            out.append((int(us), bytes.fromhex(hexdata)))
    return out


class Writer:
    def __init__(self):
        self.records = []   # (t_us, type, payload)

    def add(self, t_us, rtype, payload):
        self.records.append((t_us, rtype, payload))

    def acl(self, t_us, handle, sent, l2cap):
        first_pb = 0x0 if sent else 0x2
        for i in range(0, len(l2cap), ACL_FRAGMENT):
            chunk = l2cap[i:i + ACL_FRAGMENT]
            pb = first_pb if i == 0 else 0x1
            hdr = struct.pack("<HH", handle | (pb << 12), len(chunk))
            self.add(t_us, 0x02 if sent else 0x03, hdr + chunk)

    def att(self, t_us, handle, sent, att_pdu):
        self.acl(t_us, handle, sent, struct.pack("<HH", len(att_pdu), 0x0004) + att_pdu)

    def write_command(self, t_us, conn, attr, value):
        self.att(t_us, conn, True, bytes([0x52]) + struct.pack("<H", attr) + value)

    def notification(self, t_us, conn, attr, value):
        self.att(t_us, conn, False, bytes([0x1B]) + struct.pack("<H", attr) + value)

    def le_connection(self, t_us, handle, addr):
        params = bytes([0x01, 0x00]) + struct.pack("<H", handle) + bytes([0x01, 0x01]) + addr + \
            struct.pack("<HHH", 24, 0, 500) + bytes([0x00])
        self.add(t_us, 0x01, bytes([0x3E, len(params)]) + params)

    def disconnect(self, t_us, handle):
        self.add(t_us, 0x01, bytes([0x05, 4, 0x00]) + struct.pack("<H", handle) + bytes([0x13]))

    def text(self, t_us, message):
        self.add(t_us, 0xFC, message.encode())

    def discovery(self, t_us, conn):
        # Read By Type Response for characteristic declarations (UUID 0x2803): handle, props,
        # value handle, 128-bit UUID (little-endian). The Golden Gate Gattlink UUIDs.
        def entry(decl, value_handle, uuid_first):
            uuid = bytes.fromhex(f"{uuid_first:08x}") + bytes.fromhex("E56A484CB8328B17CF6CBFE8")[::-1][::-1]
            # UUID ABBAFF0x-E56A-484C-B832-8B17CF6CBFE8, little-endian byte order
            be = bytes.fromhex(f"{uuid_first:08X}E56A484CB8328B17CF6CBFE8")
            return struct.pack("<HBH", decl, 0x04 if uuid_first == 0xABBAFF02 else 0x0C, value_handle) + be[::-1]
        entries = entry(TX_HANDLE - 1, TX_HANDLE, 0xABBAFF01) + entry(RX_HANDLE - 1, RX_HANDLE, 0xABBAFF02)
        pdu = bytes([0x09, 21]) + entries
        self.att(t_us, conn, False, pdu)

    def save(self, path, with_discovery=False):
        ordered = sorted(enumerate(self.records), key=lambda x: (x[1][0], x[0]))
        with open(path, "wb") as f:
            for _, (t_us, rtype, payload) in ordered:
                secs, usecs = divmod(TRACE_START * 1_000_000 + t_us, 1_000_000)
                f.write(struct.pack(">III", 8 + 1 + len(payload), secs, usecs) + bytes([rtype]) + payload)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--main", required=True)
    ap.add_argument("--bootstrap", required=True)
    ap.add_argument("--main2", required=True, help="a second normal session, after the BOOTSTRAP one")
    ap.add_argument("--opaque", nargs=2, metavar="PREFIX", required=True, help="two opaque-body sessions (harness scenario opaque:N), after the second main session")
    ap.add_argument("--out", required=True)
    ap.add_argument("--lossy", action="store_true",
                    help="resend every 7th Gattlink data packet right after the original and drop the 45th band->phone data packet")
    ap.add_argument("--discovery", action="store_true", help="include ATT discovery naming the Gattlink characteristics")
    args = ap.parse_args()
    rng = random.Random(1234)
    w = Writer()

    w.le_connection(0, CONN_AIR, FAKE_ADDR_AIR)
    w.le_connection(200_000, CONN_NOISE, FAKE_ADDR_NOISE)
    w.text(10_000, "synthetic trace; no real device")
    if args.discovery:
        w.discovery(300_000, CONN_AIR)

    # Noise on the second connection, and garbage on the Air's own attribute handles (no valid IPv4).
    for i in range(40):
        t = 400_000 + i * 250_000
        w.notification(t, CONN_NOISE, 0x0030, bytes(rng.randrange(256) for _ in range(rng.randrange(4, 60))))
        if i % 3 == 0:
            w.write_command(t + 5_000, CONN_NOISE, 0x0032, bytes(rng.randrange(256) for _ in range(rng.randrange(2, 30))))
        if i % 5 == 0:
            w.notification(t + 9_000, CONN_NOISE, RX_HANDLE, bytes(rng.randrange(256) for _ in range(20)))
            w.write_command(t + 11_000, CONN_NOISE, TX_HANDLE, bytes(rng.randrange(256) for _ in range(20)))

    def damage(packets, drop=None):
        out, n = [], 0
        for t, pkt in packets:
            is_data = not (pkt[0] & 0x80) and len(pkt) > (2 if pkt[0] & 0x40 else 1)
            if is_data:
                n += 1
                if n == drop:
                    continue
            out.append((t, pkt))
            if is_data and n % 7 == 0:
                out.append((t + 300, pkt))      # a retransmission, identical bytes
        return out

    def place(prefix, offset_us, lossy=False, conn=CONN_AIR):
        end = 0
        hub, node = read_log(prefix + ".hub.log"), read_log(prefix + ".node.log")
        if lossy:
            hub, node = damage(hub), damage(node, drop=45)
        for t, pkt in hub:
            w.write_command(offset_us + t, conn, TX_HANDLE, pkt); end = max(end, t)
        for t, pkt in node:
            w.notification(offset_us + t, conn, RX_HANDLE, pkt); end = max(end, t)
        return offset_us + end

    end_main = place(args.main, 2_000_000, args.lossy)
    w.disconnect(end_main + 3_000_000, CONN_AIR)
    w.le_connection(end_main + 4_000_000, CONN_AIR2, FAKE_ADDR_AIR)
    end_boot = place(args.bootstrap, end_main + 20_000_000, conn=CONN_AIR2)
    end_main2 = place(args.main2, end_boot + 10_000_000, conn=CONN_AIR2)
    end_op1 = place(args.opaque[0], end_main2 + 10_000_000, conn=CONN_AIR2)
    end_op2 = place(args.opaque[1], end_op1 + 10_000_000, conn=CONN_AIR2)
    w.disconnect(end_op2 + 1_000_000, CONN_AIR2)
    w.save(args.out)


if __name__ == "__main__":
    main()
