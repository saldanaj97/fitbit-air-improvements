#!/usr/bin/env python3
"""Negative controls for the decoder's analysis functions, run on synthetic bytes. Original code, MIT.

Called by synth_check.py through `uv run ... python -I` (it needs the decoder's dependencies). Prints a JSON list of
[name, ok, detail]. Nothing here is real: every body is built from sha256 of a counter or from fixed formulas.
"""
import hashlib
import importlib.util
import json
import os
import sys
from types import SimpleNamespace

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("sync_capture", os.path.join(os.path.dirname(HERE), "sync_capture.py"))
sc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sc)

results = []


def check(name, ok, detail=""):
    results.append([name, bool(ok), "" if ok else str(detail)[:300]])


def noise(label, n):
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(f"{label}-{i}".encode()).digest()
        i += 1
    return out[:n]


def opaque_report(bodies):
    """bodies: list of bytes, all GET /sync/dump responses in one session, in order."""
    items = []
    for i, data in enumerate(bodies):
        ex = SimpleNamespace(method="GET", path="/sync/dump")
        items.append(SimpleNamespace(data=data, complete=True, role="response", ex=ex, t_start=i, blocks=[]))
    sess = SimpleNamespace(index=1)
    return "\n".join(sc.opaque_findings([sess], [{"bodies": items}]))


def counter_lines(report):
    return [l for l in report.split("\n") if "Counter (" in l]


def varint(v):
    out = bytearray()
    while v >= 0x80:
        out.append((v & 0x7F) | 0x80)
        v >>= 7
    out.append(v)
    return bytes(out)


def element(i):
    return b"\x08" + varint(i) + b"\x10" + varint(i * 3 + 1)


def body(ids, wrapper=False):
    inner = b"".join(b"\x12" + varint(len(element(i))) + element(i) for i in ids)
    return b"\x0a" + varint(len(inner)) + inner if wrapper else inner


# ---- counters
none = opaque_report([noise(f"none{i}", 64) for i in range(6)])
check("no counter in noise bodies: reported as none", "Counter (" in none and ": none." in none and "increments by" not in none, none[-300:])

two = opaque_report([bytes([0xC3, 0x5A, 0x01, 0x00, 0x00, c, 0x7E]) + noise(f"two{c}", 40) for c in (1, 2)])
check("a counter seen in only 2 bodies is labelled weak evidence", "WEAK EVIDENCE" in two and "increments by 1" in two, two[-300:])

six = opaque_report([bytes([0xC3, 0x5A, 0x01, 0x00, 0x00, c, 0x7E]) + noise(f"six{c}", 40) for c in range(1, 7)])
check("a 1-byte counter in 6 bodies is reported as 1 byte, not weak, with constant neighbours by position only",
      "header byte 5 (1 byte) increments by 1 per body across 6 bodies" in six and "WEAK" not in six and "before: 0..4" in six and "after: 6" in six, six[-300:])

be = opaque_report([bytes([0xC3, 0x5A, 0x01, 0x00]) + (0x00FD + k).to_bytes(2, "big") + b"\x7e" + noise(f"be{k}", 40) for k in range(6)])
check("a 2-byte big-endian counter that carries is reported at its full width (bytes 4..5), not as a 1-byte counter at byte 5",
      "header bytes 4..5 (2 bytes, big-endian) increments by 1" in be and "header byte 5 (1 byte)" not in be and "before: 0..3" in be and "after: 6" in be, be[-400:])

le = opaque_report([bytes([0xC3, 0x5A, 0x01, 0x00]) + (0x00FD + k).to_bytes(2, "little") + b"\x7e" + noise(f"le{k}", 40) for k in range(6)])
check("a 2-byte little-endian counter that carries is reported at its full width (bytes 4..5)",
      "header bytes 4..5 (2 bytes, little-endian) increments by 1" in le and "header byte 4 (1 byte)" not in le, le[-400:])

# ---- overlap
prev = body([0] + list(range(10, 30)))
cur = body([0] + list(range(50, 60)) + list(range(10, 30)))
ov = sc.overlap_summary(cur, prev)
check("overlap: the true longest aligned run is 20 despite a coincidental duplicate leading element",
      "longest aligned run 20 (elements 11..30 here are 1..20 before)" in ov and "21 of 31 elements" in ov, ov)

wprev, wcur = body([0] + list(range(10, 30)), True), body([0] + list(range(50, 60)) + list(range(10, 30)), True)
ow = sc.overlap_summary(wcur, wprev)
check("overlap: a dump wrapped in a single message is compared at the repeated field inside it (f1.f2), with the path named",
      "compared f1.f2:" in ow and "longest aligned run 20" in ow and "single-message wrapper field f1" in ow and "f1: 0 of 1" not in ow, ow)

# ---- path and query shapes
check("a normal path is printed verbatim", sc.safe_path(["sync", "dump"]) == "/sync/dump")
check("md/<4 hex> is printed verbatim", sc.safe_path(["md", "a1b2"]) == "/md/a1b2")
p = sc.safe_path(["sync", "dev1234567890ab"])
check("a digit-bearing path segment is printed as a shape, not verbatim", "dev1234567890ab" not in p and p == "/sync/<token, 15 chars>", p)
p = sc.safe_path(["sync", "ABCDEF123456"])
check("a hex serial-like segment is printed as a shape", "ABCDEF123456" not in p and "<hex, 12 chars>" in p, p)
p = sc.safe_path(["averyveryverylongname"])
check("a path segment longer than 16 characters is printed as a shape", "averyvery" not in p, p)
q = sc.query_text("serial0042", "", False)
check("a bare query word with digits is printed as a shape", "serial0042" not in q and q.startswith("<"), q)
q = sc.query_text("event", "a1b2c3", True)
check("a safe query key is verbatim and its value is a shape", q == "event=<hex, 6 chars>", q)
q = sc.query_text("k9", "x", True)
check("a query key with a digit is a shape", q.startswith("<") and "k9" not in q, q)

# ---- number parsing
bad = ["١٢٣", "9" * 5000, "²"]
ok = True
for v in bad:
    try:
        sc.value_shape(v), sc.charset_class(v), sc.is_num(v)
    except Exception as e:
        ok = False
check("Unicode digits and 5000-digit numbers do not crash value_shape/charset_class and are not treated as numbers",
      ok and not any(sc.is_num(v) for v in bad) and sc.is_num("1781524800"))

# ---- device addresses from every LE connection event
def meta(sub, handle, peer, lrpa=None, prpa=None, pad=12):
    params = bytes([sub, 0]) + handle.to_bytes(2, "little") + bytes([1, 0]) + peer
    if lrpa is not None:
        params += lrpa + prpa
    params += bytes(pad)
    return bytes([0x3E, len(params)]) + params


att = sc.AttEvents()
peer1, peer2, peer3 = bytes.fromhex("02aa00000001"), bytes.fromhex("02aa00000002"), bytes.fromhex("02aa00000003")
l1, p1 = bytes.fromhex("02bb00000001"), bytes.fromhex("02bb00000002")
att.hci_event(meta(0x01, 0x40, peer1, pad=8))
att.hci_event(meta(0x0A, 0x41, peer2, l1, p1))
att.hci_event(meta(0x29, 0x42, peer3, p1, l1, pad=8))
check("addresses are collected from LE Connection Complete, Enhanced v1 and v2, including local and peer RPAs",
      {peer1, peer2, peer3, l1, p1} <= att.addresses, len(att.addresses))
needles = sc.leak_needles({"primary": bytes(16), "secondary": bytes(range(16)), "primaryId": 1, "secondaryId": 2}, [], att.addresses)
labels = {n: l for n, l in needles.items()}
check("every address is scanned with colons, dashes, none, reversed, upper and lower case",
      all(f in needles for f in ("02:bb:00:00:00:01", "02BB00000001", "01-00-00-00-bb-02", "01000000bb02", "02aa00000003")))
ident = SimpleNamespace(identity_text="MD-0A0B0C02-5F5E1000", identity_kind="MD")
n2 = sc.leak_needles({"primary": bytes(16), "secondary": bytes(range(16)), "primaryId": 1, "secondaryId": 2}, [ident], set())
check("each 8-hex part of the PSK identity is scanned on its own", "5f5e1000" in n2 and "5F5E1000" in n2 and "0a0b0c02" in n2)

json.dump(results, sys.stdout)
