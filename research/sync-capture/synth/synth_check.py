#!/usr/bin/env python3
"""Assertions for the synthetic end-to-end check (see ./run). Original code, MIT.

Decodes the synthetic traces with sync_capture.py (keys on stdin, as in production), then checks the
report against values generated here independently of the C harness: the exact CoAP paths and
methods, the Block2 block numbers, the SHA-256 of both dump bodies, the PUT-equals-dump relation,
the overlap count, the BOOTSTRAP session, the auto-detected handles, the leak scan, and that bad
input fails cleanly. Prints PASS or FAIL for every assertion and writes synthetic-report.md.

usage: synth_check.py <work dir containing synth.pklg, synth-disc.pklg> <artifact path>
"""
import base64
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DECODER = os.path.join(os.path.dirname(HERE), "sync_capture.py")
CRYPTOGRAPHY = "cryptography==51.0.1"

# --- synthetic constants: keep in step with harness.c. These are NOT real keys. ---
T0, RECORDS, ADVANCE, BLOCK = 1781524800, 270, 20, 256
KEY_ID_PRIMARY, KEY_ID_SECONDARY = 0x0A0B0C01, 0x0A0B0C02
IDENTITY = "MD-0A0B0C02-5F5E1000"
FAKE_ADDRESSES = [bytes.fromhex("02aabbcc0d01"), bytes.fromhex("02aabbcc0e02")]


def synthetic_key(base):
    return bytes((base + 7 * i) % 256 for i in range(16))


def keys_json(**override):
    d = {"primaryKey": base64.b64encode(synthetic_key(0x10)).decode(),
         "secondaryKey": base64.b64encode(synthetic_key(0xA0)).decode(),
         "primaryKeyId": str(KEY_ID_PRIMARY), "secondaryKeyId": str(KEY_ID_SECONDARY)}
    d.update(override)
    return json.dumps(d)


def varint(v):
    out = bytearray()
    while v >= 0x80:
        out.append((v & 0x7F) | 0x80)
        v >>= 7
    out.append(v)
    return bytes(out)


def dump_body(generation):
    start = ADVANCE if generation > 1 else 0
    out = bytearray(b"\x08\x01")
    for i in range(start, start + RECORDS):
        rec = b"\x08" + varint(T0 + 60 * i) + b"\x10" + varint((i * 37 + 11) % 1000) + b"\x1d" + struct.pack("<I", 0xA5000000 | i)
        out += b"\x12" + bytes([len(rec)]) + rec
    return bytes(out)


results = []


def check(name, ok, detail=""):
    line = f"{'PASS' if ok else 'FAIL'}: {name}" + (f" ({detail})" if detail and not ok else "")
    results.append((ok, line))
    print(line, flush=True)


def decode(trace, keys, *extra, expect=0, env=None):
    p = subprocess.run(["uv", "run", "--no-project", "--with", CRYPTOGRAPHY, "python", "-I", DECODER, "--keys-stdin", trace, *extra],
                       input=keys.encode(), capture_output=True, env={**os.environ, **(env or {})})
    return p.returncode, p.stdout.decode(errors="replace"), p.stderr.decode(errors="replace")


def section(report, title):
    m = re.search(r"^" + re.escape(title) + r"\n(.*?)(?=^##? |\Z)", report, re.S | re.M)
    return m.group(1) if m else ""


def main():
    work, artifact = sys.argv[1], sys.argv[2]
    pklg = os.path.join(work, "synth.pklg")
    keys = keys_json()

    rc, report, err = decode(pklg, keys)
    check("decoder exits 0 on the synthetic trace", rc == 0, err.strip()[:200])
    if rc != 0:
        sys.exit(1)

    # sessions
    check("five DTLS sessions found on two links (main; after a reconnect BOOTSTRAP, main, opaque, opaque)",
          "- DTLS sessions: 5." in report and "connection handle 0x0043, phone writes on attribute handle 0x0042, band notifies on 0x0044" in report)
    s1 = section(report, "## Session 1")
    s2 = section(report, "## Session 2")
    s3 = section(report, "## Session 3")
    check("session 1: both Finished messages verified", "- Finished: band verified, phone verified." in s1)
    check("session 1: secondary key slot selected, MD identity, no key ID or identity printed",
          "PSK identity: MD (key slot: secondary)." in s1)
    check("session 1: extended master secret negotiated, cipher TLS_PSK_WITH_AES_128_CCM",
          "Cipher suite 0xC0A4; extended master secret negotiated" in s1)
    check("session 1: no decrypt failures", "band→phone 0, phone→band 0" in s1)
    check("session 2: BOOTSTRAP identity reported and skipped",
          "PSK identity: BOOTSTRAP." in s2 and "reported and skipped" in s2 and "CoAP messages decoded: 0" in s2
          and "Finished: band not checked, phone not checked" in s2)

    check("session 3 (after the reconnect): both Finished verified, dumps decoded",
          "- Finished: band verified, phone verified." in s3 and "CoAP messages decoded: 72" in s3)
    cross = section(report, "### Dumps in different sessions")
    check("a dump in a later session is compared with the last dump of an earlier session (250 of 270)",
          "Dump 3.1 vs previous dump 1.2" in cross and "f2: 250 of 270 elements" in cross and "20 new" in cross, cross[:200])

    # opaque bodies and the counter (sessions 4 and 5: dump counter 1, response 2, then dump 3, response 4)
    gate_text = section(report, "## Gate answers")
    opq = section(report, "### Opaque bodies")
    check("opaque bodies: 4 found in 2 kinds, with length, entropy and zlib ratio",
          "4 opaque (non-protobuf) bodies in 2 kind(s)" in opq and "GET /sync/dump response: 2 bodies, 700..700 B" in opq
          and "PUT /sync/response request: 2 bodies, 400..400 B" in opq)
    ents = [float(x) for x in re.findall(r"entropy ([0-9.]+)\.\.", opq)]
    ratios = [float(x) for x in re.findall(r"zlib ratio ([0-9.]+)\.\.", opq)]
    check("opaque bodies: entropy above 7 bits/byte and incompressible (zlib ratio above 1.0)",
          len(ents) == 2 and all(e > 7.0 for e in ents) and all(r > 1.0 for r in ratios), f"{ents} {ratios}")
    check("opaque header map: per kind bytes 0-5 constant, 6 varies, 7 constant; across kinds 4-5 vary and 6 is a counter",
          opq.count("header map (bytes 0..31): 0-5 constant; 6 varies; 7 constant; 8-31 varies") == 2
          and "across all kinds (bytes 0..31): 0-3 constant; 4-5 varies; 6 counter +1; 7 constant; 8-31 varies" in opq)
    check("opaque length field found: bytes 4..5 big-endian equals length - 6, per kind",
          opq.count("bytes 4..5 BE, length - 6") == 2)
    check("counter found: header byte 6 increments by 1 per message across dumps and responses, continuing across DTLS sessions",
          "(dump responses and PUT /sync/response bodies combined, in trace order): header byte 6 (1 byte) increments by 1 per body across 4 bodies, continuing across DTLS sessions; constant bytes next to it (after: 7)." in opq
          and "header byte 6 (1 byte)" in gate_text, opq[-600:])
    xp = section(report, "### Cross-path query relations (equal/differs and value shapes only)")
    check("PUT /sync/response: event equals the dump's, req differs by key but equals the dump's t value",
          "event vs most recent GET /sync/dump: equal" in xp and "req vs most recent GET /sync/dump: absent in the dump query" in xp
          and "equals the dump's t value" in xp)
    check("GET /sync/dump: event equals the band's /sync/request field 1 (14 bytes) as raw bytes and ASCII; t is numeric",
          "field 1 (14 bytes): equal as raw bytes, ASCII text" in xp and "t looks numeric (decimal, 10 chars)" in xp
          and "event: hex, 14 chars" in xp, xp[:600])
    check("cross-path relations print shapes only (no event/t/req values)",
          "a1b2c3d4e5f607" not in report and "1781524800" not in report)

    # exchanges: exact methods and paths
    table = section(report, "### Session 1 exchanges")
    rows = [[c.strip() for c in line.strip("|").split("|")] for line in table.splitlines() if line.startswith("| ") and not line.startswith("| t (s)")]
    seen = sorted((r[1], r[2], r[3]) for r in rows)
    expected = sorted([("band→phone", "CON POST", "`/sync/request`"),
                       ("phone→band", "CON GET", "`/sync/dump`"), ("phone→band", "CON GET", "`/sync/dump`"),
                       ("phone→band", "CON PUT", "`/sync/ack-synthetic`")])
    check("session 1: exact methods and paths", seen == expected, f"{seen}")
    dump_rows = [r for r in rows if r[3] == "`/sync/dump`"]
    gens = [dump_body(1), dump_body(2)]
    want_blocks = [-(-len(g) // BLOCK) for g in gens]
    check("dumps arrive in Block2 with contiguous numbers 0..N-1 and the expected block count",
          len(dump_rows) == 2 and all(f"response {n} blocks (num 0..{n - 1})" in r[11] for r, n in zip(dump_rows, want_blocks)),
          str([r[11] for r in dump_rows]))
    check("dump requests carry Block2 size 256 and a uint query value (shape only)",
          all("Block2 num=0" in r[5] and "size=256" in r[5] and r[4] == "since=<uint, 10 digits>" for r in dump_rows))
    check("session 1: band's POST /sync/request answered 2.04 Changed", any(r[3] == "`/sync/request`" and "2.04 Changed" in r[7] for r in rows))
    check("response options reported: ETag, Block2 num/M/size on dump responses",
          all("ETag(2 B)" in r[8] and "Block2 num=0" in r[8] and "M=1" in r[8] and "size=256" in r[8] for r in dump_rows), str([r[8] for r in dump_rows]))

    # reassembled bodies: compared with the independently generated ones through the opt-in hashes and the plaintext files
    check("default report prints no body hashes", "sha256" not in report)
    plain = os.path.join(HERE, ".build", "captures", "plaintext-test")
    shutil.rmtree(plain, ignore_errors=True)
    rcp, repp, errp = decode(pklg, keys, "--body-hashes", "--plaintext-dir", plain)
    structure = section(repp, "### Session 1 protobuf structure (field numbers, wire types, counts, lengths; no values)")
    m = re.search(r"GET /sync/dump response\*\*.*?sha256 ([0-9a-f, ]+)", structure)
    got = sorted(x.strip() for x in m.group(1).split(",")) if m else []
    want = sorted(hashlib.sha256(g).hexdigest()[:16] for g in gens)
    check("reassembled Block2 bodies match the generated bodies (SHA-256 in the report)", rcp == 0 and got == want, f"{got} vs {want}")
    files = sorted(os.listdir(plain)) if os.path.isdir(plain) else []
    dump_files = [f for f in files if f.startswith("s1-") and "sync_dump" in f]
    contents = [open(os.path.join(plain, f), "rb").read() for f in dump_files]
    check("--plaintext-dir (gitignored) writes the decrypted dump bodies, byte-equal to the generated ones",
          sorted(contents) == sorted(gens) and len(dump_files) == 2, str(files))
    check("--plaintext-dir files are mode 0600", all(os.stat(os.path.join(plain, f)).st_mode & 0o777 == 0o600 for f in files) and files != [])
    shutil.rmtree(plain, ignore_errors=True)
    # a second run into a directory that already holds the files must refuse, not overwrite
    decode(pklg, keys, "--plaintext-dir", plain)
    victim = os.path.join(plain, sorted(os.listdir(plain))[0])
    open(victim, "wb").write(b"old")
    rcw, outw, errw = decode(pklg, keys, "--plaintext-dir", plain)
    check("--plaintext-dir opens files with O_EXCL: an existing file is never overwritten (exit 1)",
          rcw == 1 and "already exists" in errw and open(victim, "rb").read() == b"old", errw.strip()[:120])
    shutil.rmtree(plain, ignore_errors=True)
    # ignored by the repo's .gitignore but not inside a captures/ folder: refused
    elsewhere = os.path.join(HERE, ".build", "not-captures-test")
    rce, oute, erre = decode(pklg, keys, "--plaintext-dir", elsewhere)
    check("--plaintext-dir outside a captures/ folder is refused even when git ignores it, and is not created",
          rce == 1 and "captures/" in erre and not os.path.exists(elsewhere), f"rc={rce} {erre.strip()[:100]}")
    # a global excludes file that ignores *.bin must not satisfy the guard; the repo's own .gitignore must
    gwork = os.path.join(work, "guard")
    os.makedirs(gwork)
    def git(*a, cwd):
        subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True)
    gexcl = os.path.join(gwork, "global-excludes")
    open(gexcl, "w").write("*.bin\n")
    gconf = os.path.join(gwork, "gitconfig")
    open(gconf, "w").write(f"[core]\n\texcludesFile = {gexcl}\n")
    genv = {"GIT_CONFIG_GLOBAL": gconf, "GIT_CONFIG_SYSTEM": os.devnull}
    repo_a = os.path.join(gwork, "repo-global-only")
    repo_b = os.path.join(gwork, "repo-own-ignore")
    for r in (repo_a, repo_b):
        os.makedirs(r)
        git("init", "-q", cwd=r)
    open(os.path.join(repo_b, ".gitignore"), "w").write("captures/\n")
    rcg, outg, errg = decode(pklg, keys, "--plaintext-dir", os.path.join(repo_a, "captures", "p"), env=genv)
    check("--plaintext-dir ignored only by a global core.excludesFile is refused (exit 1) and not created",
          rcg == 1 and "global excludes" in errg and not os.path.exists(os.path.join(repo_a, "captures")), f"rc={rcg} {errg.strip()[:120]}")
    rco, outo, erro = decode(pklg, keys, "--plaintext-dir", os.path.join(repo_b, "captures", "p"), env=genv)
    check("--plaintext-dir ignored by the repo's own .gitignore and inside captures/ is accepted",
          rco == 0 and os.path.isdir(os.path.join(repo_b, "captures", "p")) and os.listdir(os.path.join(repo_b, "captures", "p")), f"rc={rco} {erro.strip()[:120]}")
    repo_c = os.path.join(gwork, "repo-negated")
    repo_d = os.path.join(gwork, "repo-info-exclude")
    for r in (repo_c, repo_d):
        os.makedirs(r)
        git("init", "-q", cwd=r)
    open(os.path.join(repo_c, ".gitignore"), "w").write("captures/p/*\n!captures/p/*.bin\n")
    rcn, outn, errn = decode(pklg, keys, "--plaintext-dir", os.path.join(repo_c, "captures", "p"), env=genv)
    check("--plaintext-dir whose last matching rule is a negation (not ignored) is refused and not created",
          rcn == 1 and "negated" in errn and not os.path.exists(os.path.join(repo_c, "captures")), f"rc={rcn} {errn.strip()[:120]}")
    with open(os.path.join(repo_d, ".git", "info", "exclude"), "a") as f:
        f.write("captures/\n")
    os.makedirs(os.path.join(repo_d, "captures", "deeper"))
    rci, outi, erri = decode(pklg, keys, "--plaintext-dir", os.path.join(repo_d, "captures", "deeper", "p"), env=genv)
    check("--plaintext-dir ignored through .git/info/exclude with captures/ already present is accepted",
          rci == 0 and os.listdir(os.path.join(repo_d, "captures", "deeper", "p")), f"rc={rci} {erri.strip()[:120]}")
    refuse = os.path.join(work, "not-ignored")
    rcr, outr, errr = decode(pklg, keys, "--plaintext-dir", refuse)
    check("--plaintext-dir outside an ignoring git repo is refused (exit 1) and not created",
          rcr == 1 and "refusing" in errr and outr == "" and not os.path.exists(refuse), f"rc={rcr} {errr.strip()[:100]}")
    check("dump structure: f1 varint x1, f2 len x270 containing f1/f2 varint and f3 fixed32",
          all(s_ in structure for s_ in ("f2 len x270", "f1 varint x270", "f3 fixed32 x270")))

    # relations
    rel = section(report, "### Session 1 relations (no values)")
    check("PUT body leaf equals the last element of the previous dump (f1 == dump 1 f2[last].f1)",
          "PUT /sync/ack-synthetic f1 == dump 1 f2[last].f1" in rel)
    check("small constant in the PUT body (f2 = 1) is not reported as a match", "f2 ==" not in rel.split("**Consecutive")[0])
    check(f"dump 2 overlaps dump 1 by exactly {RECORDS - ADVANCE} of {RECORDS} elements",
          f"f2: {RECORDS - ADVANCE} of {RECORDS} elements also in the previous dump" in rel
          and f"{ADVANCE} new" in rel and f"elements 0..{RECORDS - ADVANCE - 1} here are {ADVANCE}..{RECORDS - 1} before" in rel)
    check("repeated GET /sync/dump: query value greater than the previous one", "since greater" in rel)
    check("repeated GET /sync/dump: response ETag compared (differs in value, greater than the previous)", "response ETag greater" in rel)
    check("timestamp-like leaves reported as paths with relative minutes only",
          "response GET /sync/dump f2[*].f1: 540 value(s) as Unix s" in rel and "min" in rel)
    check("band-initiated request: phone answer and next request reported",
          "`POST /sync/request`" in rel and "phone requested next within 10 s: GET `/sync/dump`" in rel)
    gate = section(report, "## Gate answers")
    check("gate answers: PUT path after dump 1, none after dump 2, overlap, /sync/request answer",
          "After dump 1, phone→band writes: PUT /sync/ack-synthetic" in gate and "After dump 2: no phone→band" in gate
          and "250 of 270" in gate and "phone answered 2.04 Changed" in gate)

    # handles
    check("handles auto-detected without discovery: connection 0x0040, write 0x0042, notify 0x0044",
          "found by auto-detected: connection handle 0x0040, phone writes on attribute handle 0x0042, band notifies on 0x0044" in report)
    check("noise connection reported as unused", "1 other connection(s) with ATT traffic carried no usable datagrams" in report)
    rc2, rep2, _ = decode(os.path.join(work, "synth-disc.pklg"), keys)
    check("handles taken from ATT discovery when the trace has it (ABBAFF01/ABBAFF02)",
          rc2 == 0 and "found by discovery (ABBAFF01/ABBAFF02): connection handle 0x0040, phone writes on attribute handle 0x0042, band notifies on 0x0044" in rep2)
    rc3, rep3, _ = decode(pklg, keys, "--conn", "0x40", "--tx-handle", "0x42", "--rx-handle", "0x44")
    check("--conn/--tx-handle/--rx-handle overrides work", rc3 == 0 and "found by command-line override" in rep3 and "- DTLS sessions: 1." in rep3)
    rc4, rep4, err4 = decode(pklg, keys, "--tx-handle", "0x99")
    check("a wrong handle override fails with a clear error", rc4 == 1 and err4.startswith("error: no connection carries Gattlink"))

    # leak scan: independent check of the report, then the in-process scan blocking output
    needles = []
    for base in (0x10, 0xA0):
        k = synthetic_key(base)
        needles += [base64.b64encode(k).decode().rstrip("="), base64.urlsafe_b64encode(k).decode().rstrip("="), k.hex(), k.hex().upper(),
                    " ".join(f"{b:02x}" for b in k), ":".join(f"{b:02x}" for b in k)]
    needles += [IDENTITY, f"{KEY_ID_PRIMARY:08x}", f"{KEY_ID_SECONDARY:08x}", f"{KEY_ID_PRIMARY:08X}", f"{KEY_ID_SECONDARY:08X}"]
    for a in FAKE_ADDRESSES:
        for raw in (a, a[::-1]):
            needles += [":".join(f"{b:02x}" for b in raw), ":".join(f"{b:02X}" for b in raw), raw.hex()]
    leaked = [n for n in needles if n.lower() in report.lower()]
    check("independent scan: no key, key ID, identity or device address in the report", not leaked, str(len(leaked)))
    decimal = re.search(r"(?<![0-9])(%d|%d)(?![0-9])" % (KEY_ID_PRIMARY, KEY_ID_SECONDARY), report)
    check("independent scan: no decimal key ID in the report", decimal is None)
    check("report has no payload bytes: no long hex runs", re.search(r"[0-9a-f]{32}", report) is None)
    check("report has no absolute times (no year/date strings, no 10-digit Unix times)",
          re.search(r"(?<![0-9])1[0-9]{9}(?![0-9])", report) is None and re.search(r"\b20[0-9]{2}-[0-9]{2}-[0-9]{2}\b", report) is None)

    out_path = os.path.join(work, "leak-demo.md")
    rc5, out5, err5 = decode(pklg, keys_json(primaryKeyId="17"), "--out", out_path)   # "17" is printed in the report ("17 blocks")
    check("in-process leak scan aborts (exit 2), prints nothing and writes no file when the report would contain a key ID",
          rc5 == 2 and out5 == "" and "LEAK" in err5 and not os.path.exists(out_path), f"rc={rc5} stderr={err5.strip()[:80]}")
    bad = synthetic_key(0xA0)[:-1] + b"\x00"
    rc6, rep6, _ = decode(pklg, keys_json(secondaryKey=base64.b64encode(bad).decode()))
    s6 = section(rep6, "## Session 1")
    check("a wrong key fails the Finished check (FAILED for both sides), counts tag failures and decodes no CoAP",
          rc6 == 0 and "Finished: band FAILED, phone FAILED" in s6 and "CoAP messages decoded: 0" in s6
          and re.search(r"band→phone [1-9][0-9]*, phone→band [1-9]", s6) is not None)
    check("a wrong key never produces plaintext structure", "GET /sync/dump #" not in rep6 and "phone→band GET /sync/dump" not in rep6)

    # lost and repeated Gattlink packets
    rcl, repl, errl = decode(os.path.join(work, "synth-lossy.pklg"), keys)
    check("lossy trace: retransmissions dropped, the gap reported (not filled in), no crash",
          rcl == 0 and re.search(r"Gattlink band→phone \(link 1\): .*?[1-9][0-9]* retransmissions dropped \(0 with a different payload\), 1 gaps \(1 packets lost\)", repl) is not None
          and re.search(r"Gattlink phone→band \(link 1\): .*?[1-9][0-9]* retransmissions dropped", repl) is not None, errl.strip()[:150])
    check("lossy trace: the handshake still verifies and the lost record is not invented",
          "- Finished: band verified, phone verified." in section(repl, "## Session 1") and "INCOMPLETE" in repl)

    # malformed input never crashes
    data = open(pklg, "rb").read()
    garbage = os.path.join(work, "garbage.pklg")
    open(garbage, "wb").write(os.urandom(5000))
    cut = os.path.join(work, "cut.pklg")
    open(cut, "wb").write(data[: len(data) // 2 + 7])
    flipped = os.path.join(work, "flipped.pklg")
    bb = bytearray(data)
    for i in range(1000, len(bb), 997):
        bb[i] ^= 0x5A
    open(flipped, "wb").write(bytes(bb))
    for name, path in (("random bytes", garbage), ("a truncated trace", cut), ("a trace with corrupted bytes", flipped)):
        rc7, out7, err7 = decode(path, keys)
        check(f"{name}: no traceback", "Traceback" not in err7 and rc7 in (0, 1, 2), f"rc={rc7} {err7.strip()[:120]}")
    rc8, _, err8 = decode(garbage, keys)
    check("random bytes: clear error, exit 1", rc8 == 1 and err8.startswith("error:"))
    rc9, _, err9 = decode(pklg, "not json")
    check("unreadable keys: clear error without echoing the input", rc9 == 1 and "not json" not in err9 and err9.startswith("error:"))

    # negative controls on the analysis functions (synthetic bodies, no trace needed)
    p = subprocess.run(["uv", "run", "--no-project", "--with", CRYPTOGRAPHY, "python", "-I", os.path.join(HERE, "negative_controls.py")],
                       capture_output=True)
    try:
        controls = json.loads(p.stdout)
    except ValueError:
        controls = []
        check("negative controls ran", False, p.stderr.decode(errors="replace")[-300:])
    for name, ok, detail in controls:
        check(name, ok, detail)

    pl = os.path.join(work, "packetlogger.txt")
    if os.path.exists(pl):
        line = open(pl).read().strip()
        results.insert(0, (not line.startswith("FAIL"), line))
    failed = [line for ok, line in results if not ok]
    header = ["# Synthetic end-to-end check", "",
              "Generated by `research/sync-capture/synth/run`. Everything here is synthetic: the keys, key IDs, identity and",
              "\"health data\" come from fixed formulas in `harness.c` and `synth_check.py`; no device or real trace was involved.",
              "Two Golden Gate peers (a DTLS client node and a DTLS server hub, built from the vendored sources) talked over",
              "Gattlink; `make_pklg.py` wrote their packets as a PacketLogger trace; `sync_capture.py` decoded it with the keys on stdin.",
              "", "## Results", "", "```"] + [line for _, line in results] + ["```", "",
              f"{len(results) - len(failed)} of {len(results)} assertions passed.", "", "---", ""]
    def mask_timing(text):
        """Wall-clock timings differ on every run; mask them so the committed artifact is stable. Entropy and zlib ratios are
        deterministic and stay."""
        out = []
        for line in text.split("\n"):
            if not any(k in line for k in ("entropy", "zlib ratio", "opaque body:")):
                line = re.sub(r"\d+\.\d\d", "T", re.sub(r"\(\d+ B/s\)", "(B/s)", line))
            out.append(line)
        return "\n".join(out)

    with open(artifact, "w") as f:
        f.write("\n".join(header) + "\n" + "Timings in the report below are masked as T (they vary per run).\n\n" + mask_timing(report))
    print(f"{len(results) - len(failed)} of {len(results)} assertions passed; wrote {os.path.relpath(artifact)}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
