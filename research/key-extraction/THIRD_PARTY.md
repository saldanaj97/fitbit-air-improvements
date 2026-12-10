# Third-party code and attribution

## capture_addon.py

Vendored, essentially verbatim, from **medpar/pebble**
(`scripts/device_key_capture.py`), MIT License, Copyright (c) 2026 Mario (medpar).
Source: https://github.com/medpar/pebble

The MIT license permits reuse with the copyright notice retained; the notice is
kept in the file header and reproduced below.

## patch_grpc_exp.py

Original code in this repository (MIT, same as the Ferry project). Its approach —
the exact `grpc-exp` edits and their expected counts for mitmproxy 12.2.3 — was
established by medpar/pebble's `scripts/prepare_proxy_runtime.py`, and by the NCC
Group note on gRPC interception with mitmproxy
(https://github.com/nccgroup/blackboxprotobuf/blob/master/mitmproxy/README.md#grpc).

## mitmproxy

Installed at pinned version 12.2.3 into `.venv/` by `setup.sh` (not committed).
mitmproxy is licensed under the MIT License. See https://mitmproxy.org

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
