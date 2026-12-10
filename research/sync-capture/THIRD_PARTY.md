# Third-party code and attribution

## sync_capture.py

Parts are derived from **medpar/pebble** (`scripts/summarize_trace.py`), MIT License,
Copyright (c) 2026 Mario (medpar). Source: https://github.com/medpar/pebble

What was taken: the Gattlink stream handling (control packets reset the stream, the optional ack
byte, the 5-bit sequence number, ack-only packets), the uncompressed-IPv4 parse with header
checksum, UDP extraction, and the DTLS record framing. Everything else is original code in this
repository (MIT, same as the Ferry project): the `.pklg` and HCI/L2CAP/ATT reader, Gattlink
discovery and handle auto-detection, DTLS handshake reassembly and key derivation, record
decryption, CoAP, protobuf structure analysis, the report and the leak scan. The notice is kept
in the file header and reproduced below.

## synth/harness.c

Derived from **medpar/pebble** `tests/native_transport_test.c` (MIT, same copyright): the
fork-two-peers-over-a-datagram-socketpair layout, the Golden Gate data source and sink glue, and
the stack construction (`DSNG` stack, Gattlink, NIP, DTLS). The roles, CoAP handlers, blockwise
dump, synthetic data and logging are new. The notice is in the file header.

## synth/build.sh, run, make_pklg.py, synth_check.py, decode

Original code in this repository (MIT). `make_pklg.py` follows the record layout that Wireshark's
packetlogger reader and Apple's `packetlogger convert` accept; `run` verifies the result with
`packetlogger convert`.

## Golden Gate and Mbed TLS (compiled, not copied)

`synth/build.sh` compiles the sources already vendored in
`Packages/FerryKit/Sources/GoldenGateCore/vendor/` with the same source set and defines as
`Packages/FerryKit/Package.swift`. Nothing from them is copied into this folder.

- **Golden Gate**, https://github.com/Google-Health-API/golden-gate at commit
  `b8a6f2552e12aaf92c1549dc88a41c9b7e73f1aa`. Copyright 2017-2020 Fitbit, Inc. Apache License 2.0.
- **Mbed TLS** 3.6.7, used under Apache-2.0 (it is dual-licensed Apache-2.0 OR GPL-2.0-or-later).

See `Packages/FerryKit/Sources/GoldenGateCore/THIRD_PARTY.md` for details.

## cryptography

Installed at run time by `uv` and pinned to 51.0.1 in `decode` and `synth/synth_check.py`
(Apache-2.0 OR BSD-3-Clause). It is not committed.

---

```
MIT License

Copyright (c) 2026 Mario (medpar)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
