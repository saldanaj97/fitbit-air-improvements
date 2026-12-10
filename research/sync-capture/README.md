# sync-capture

An offline tool that answers "what does Google Health do when it syncs a Fitbit Air?" from an Apple
PacketLogger trace, without copying any health data into the repo. It rebuilds the band's DTLS
session, decrypts it with the band keys, and prints a **structure-only** report of the CoAP
traffic: paths, methods, options, Block2 transfers, protobuf field layout, and relations between
messages (for example whether the PUT that follows `GET /sync/dump` echoes a value from the dump,
and how much two consecutive dumps overlap).

Stack it decodes: ATT notifications and write commands, Gattlink, uncompressed IPv4/UDP port 5684,
DTLS 1.2 `TLS_PSK_WITH_AES_128_CCM` (band = client, phone = server), CoAP with protobuf bodies.
Findings go into `docs/research-notes.md`; this folder holds only the tool.

## Safety rules

- A trace holds health data and device identifiers. Keep it under `captures/` (gitignored) and
  never commit one. The report is built to be safe to read and paste: no payload bytes, no keys,
  no key IDs, no PSK identity, no device addresses, no absolute times.
- The keys come from 1Password through a pipe into the Python process's stdin. They are never on a
  command line, never written to disk, never printed.
- Before anything is written or printed, the process scans the finished report for every encoding
  of both keys (base64, base64url, hex in both cases, with and without separators, byte lists),
  both key IDs (decimal and 8-digit hex), the PSK identity string, and any device address found in
  the trace's HCI connection events, plus anything shaped like `xx:xx:xx:xx:xx:xx`. A hit aborts
  with exit status 2 and writes nothing.
- A record whose authentication tag fails is counted and never shown. Sessions that use the public
  `BOOTSTRAP` identity are reported and skipped.
- `--plaintext-dir DIR` also writes the decrypted bodies, for later schema work. It refuses unless
  `DIR` is inside a folder named `captures/`, git ignores it through the repo's own `.gitignore` or
  `.git/info/exclude` (a global excludes file does not count), and no target file exists yet (files are
  opened with `O_EXCL | O_NOFOLLOW`, so use an empty directory). Those files are health data: keep them out of the repo
  and out of chat.

## Use

```sh
research/sync-capture/decode captures/air-sync.pklg
research/sync-capture/decode captures/air-sync.pklg --out captures/air-sync-report.md
research/sync-capture/decode captures/air-sync.pklg --plaintext-dir captures/plaintext
```

Needs `uv`, `op-sa` with access to the 1Password item "Ferry - Fitbit Air DTLS keys" in the
Agents vault (fields `primaryKey`, `secondaryKey`, `primaryKeyId`, `secondaryKeyId`), and Python 3.
`decode` runs `python -I sync_capture.py --keys-stdin` under `uv run --with cryptography==51.0.1`.

The Gattlink link is found automatically: ATT discovery naming the ABBAFF01/ABBAFF02
characteristics is used when the trace has it (iOS caches GATT, so it often does not); otherwise
the connection and handle pair whose streams yield valid IPv4/UDP port-5684 datagrams wins.
Override with `--conn`, `--tx-handle` (phone writes, ABBAFF01) and `--rx-handle` (band notifies,
ABBAFF02); values are integers such as `0x0042`.

Capturing the trace itself (PacketLogger, iOS Bluetooth logging profile) is not covered here.

## What the report contains

- **Trace**: duration, record and ATT counts, every Gattlink link found (a reconnect gives a second
  link) and how, Gattlink packet counts, resets, retransmissions dropped, gaps (reported, never
  filled in), IPv4/UDP counts.
- **Gate answers**: dump size, block count and transfer time; the PUT/POST paths after each dump;
  how much each dump overlaps the previous one (across sessions too); the phone's answer to `/sync/request` and what it
  asked for next.
- **Per DTLS session**: start offset, identity kind and key slot (never the ID), cipher suite,
  extended master secret, HelloVerifyRequest use, whether both Finished messages verified,
  record counts, decrypt failures, handshake duration, and a time-ordered exchange table (direction,
  CON/NON/ACK/RST, method or code, path, query keys with value *shape* such as `<uint, 10 digits>`,
  request and response option summaries including ETag, payload sizes, latency, Block2/Block1
  transfer summary). Runs of identical rows
  (for example 1 Hz `/liveactivity` polling) are collapsed.
- **Protobuf structure** per distinct body: field number, wire type, count, length min/max,
  varint encoded size, nesting up to depth 4 when a length-delimited field parses cleanly. No values.
  `--body-hashes` adds a truncated SHA-256 for bodies of 64 bytes or more (off by default).
- **Opaque bodies** (anything that is not protobuf): length, Shannon entropy (bits/byte), zlib
  ratio, a header map for bytes 0..31 per kind and across kinds (constant, varies, or a counter),
  header fields equal to the body length minus a small constant, and a counter search over
  `/sync/dump` responses and `/sync/response` requests, in trace order combined and per kind (1, 2 and 4
  byte fields, both endiannesses, across DTLS sessions). A field counts only when its first and last
  byte both vary, so a counter that carries is reported at its full width. Fewer than 4 bodies is
  labelled weak evidence. The positions (never values) of constant bytes next to a counter are listed.
- **Cross-path query relations**: for each `PUT /sync/response`, whether each query value equals
  the same key (or another key) of the most recent and earlier `GET /sync/dump`; for each dump,
  whether `event` equals field 1 of the most recent band `POST /sync/request` as raw bytes, ASCII,
  hex text or base64 text, and whether `t` is numeric. Equal/differs and value shapes only.
- **Relations**: query/ETag/body comparisons between repeated requests (equal, greater, less);
  PUT/POST leaf values that equal a leaf of the most recent dump, as field paths; per-element
  SHA-256 overlap between consecutive dumps; timestamp-like values as field paths with minutes
  relative to the message time; band-initiated requests with the phone's answer and its next
  requests within 10 s.

## Synthetic end-to-end check

`research/sync-capture/synth/run` proves the tool works before a real trace exists. It:

1. builds two Golden Gate peers (`harness.c`) from the vendored sources with clang (`build.sh`, same
   source set and defines as `Package.swift`; output in the ignored `synth/.build/`);
2. runs them as separate processes over Gattlink: a DTLS-client "band" with a synthetic key that
   serves `GET sync/dump` (about 4.2 KB of synthetic protobuf, in 256-byte Block2 blocks) and
   `PUT sync/ack-synthetic`, and POSTs `sync/request`; and a DTLS-server "phone" with a key
   resolver for two synthetic keys that fetches the dump, PUTs an ack carrying the last record's
   timestamp, and fetches a second dump that overlaps the first by 250 of 270 records. A second
   run uses the `BOOTSTRAP` identity and a third repeats the first; two more serve opaque (non-protobuf)
   bodies with a header counter and `event`/`t`/`req` queries;
3. writes the packets as a `.pklg` (`make_pklg.py`), ACL-fragmented to 27 bytes: the first run on
   one connection, the other two after a disconnect and reconnect (a second connection handle),
   plus an unrelated noisy connection, fake device addresses in the connection events, and
   variants with ATT discovery and with repeated and dropped Gattlink packets;
   `packetlogger convert` must parse it;
4. decodes it with the keys on stdin and asserts on the result (`synth_check.py`): Finished
   verified on both sides, exact methods and paths, Block2 numbers, body SHA-256 against an
   independently generated body (through `--body-hashes` and byte-for-byte through
   `--plaintext-dir`, including its refusal outside a git-ignored folder), the PUT-equals-dump
   relation, response ETags, the overlap count (within and across sessions), the BOOTSTRAP
   session skipped, handle auto-detection, discovery and overrides, retransmissions and a gap, an
   independent leak scan, the in-process leak scan blocking output, a wrong key, and malformed
   input.

It prints PASS or FAIL per assertion and writes `synth/synthetic-report.md` (results plus the
decoder's report), which is committed. The keys in this folder are synthetic and derived from a
fixed formula; none is a real key.

What it cannot prove: how real Google Health traffic looks (HelloVerifyRequest use, Gattlink
window behavior on a long lossy link, header compression, payload schemas). The synthetic stack
never sends a HelloVerifyRequest (Golden Gate's server does not use cookies), so that code path is
written to RFC 6347 but has not been exercised. The little-endian `.pklg` variant and a
NewSessionTicket from the phone are likewise handled in code but untested. The report's timing
lines change on every run, so the committed artifact masks them as `T`. The negative controls in
`synth/negative_controls.py` (no counter, weak evidence, counter width, overlap run, wrapper messages,
path shapes, number parsing, address collection) call the decoder's functions on synthetic bytes; they
do not go through a DTLS trace.
