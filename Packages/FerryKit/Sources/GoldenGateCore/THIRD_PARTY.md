# Third-party code in GoldenGateCore

Ferry's own code is MIT-licensed (see the repository's `LICENSE`). This target also contains
the code below, under its own license. `scripts/vendor-golden-gate` re-creates `vendor/`
from the pinned sources and checks them.

## Golden Gate

- Source: https://github.com/Google-Health-API/golden-gate (archived)
- Commit: `b8a6f2552e12aaf92c1549dc88a41c9b7e73f1aa`
- Copyright 2017–2020 Fitbit, Inc. License: Apache License 2.0.
- Files: a subset of `xp/` in `vendor/golden-gate/` (Gattlink, NIP IPv4/UDP, DTLS over Mbed TLS,
  CoAP, the generic loop, and the Apple, POSIX and stdc ports). Its `LICENSE` and `NOTICE` are
  kept in `vendor/golden-gate/` and must accompany any distribution.
- Changes:
  - `xp/stack_builder/ports/nip/gg_nip_stack_builder.c` is modified by
    `patches/golden-gate-nip-cleanup.patch`, which frees the NIP interface wrapper when a stack
    is destroyed. The patch comes from medpar/pebble (`Native/patches/`), which distributes it
    under Apache-2.0.
  - `xp/common/gg_version_info.h` is generated from Golden Gate's `gg_version_info.h.in`
    template (normally done by its CMake build).
  - Golden Gate's stdc random source is not built; `ferry_secure_random.c` provides the same
    functions with `SecRandomCopyBytes`.

## Mbed TLS

- Source: https://github.com/Mbed-TLS/mbedtls, release 3.6.7
- Archive SHA-256: `a7e8bcbec0e6f761b4af24f25677626b35f762f68eef79c08677a363212d11f6`
- License: dual `Apache-2.0 OR GPL-2.0-or-later`. Ferry uses it under **Apache-2.0**. Its
  `LICENSE` is kept in `vendor/mbedtls/`.
- Files: `include/mbedtls`, `include/psa` and `library/` (without `net_sockets.c`).
- Configuration: Golden Gate's `gg_dtls_default_config_v3.h`, then
  `config/ferry_mbedtls_user_config.h`, which removes `MBEDTLS_DEBUG_C`.

## medpar/pebble

- Source: https://github.com/medpar/pebble. License: MIT, Copyright (c) 2026 Mario (medpar).
- `include/ferry_link.h` and `ferry_link.c` are derived from Pebble's `Native/air_transport.h`
  and `Native/air_transport.c`. Ferry removed every write route, and added identity reporting,
  stack events and the refuse-all handoff mode.
- `ferry_secure_random.c` is Pebble's `Native/secure_random.c` with a header added.
- The Golden Gate option set (which ports and modules to build) follows Pebble's
  `Native/CMakeLists.txt`.

## fitbit_air

- Source: https://github.com/ThoreKoritzius/fitbit-air. License: MIT, Copyright (c) 2026 Thore Koritzius.
- No code is copied. The design of the channel handoff (a refuse-all key resolver that goes
  silent on the band's Gattlink reset), the sync-aware hold and the lost-race retry, and the
  `LiveActivity.Activity` schema, come from its research log and implementation.

## AirBuzz

- https://github.com/octavi42/airbuzz-app has no license, so it was read for reference only.
  Nothing from it is copied.

---

### MIT License (medpar/pebble)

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
