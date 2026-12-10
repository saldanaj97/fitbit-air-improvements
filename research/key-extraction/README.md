# research/key-extraction

Tooling to recover this band's per-device DTLS keys by observing the official
Fitbit/Google Health iOS app's own account traffic. The keys are the gate for
the **private BLE sync protocol** — the route to sleep stages, HRV, respiratory
rate, SpO2, skin temp and history that the standard Heart Rate Service cannot
provide. Without the keys, every private CoAP route returns `4.01 Unauthorized`.

This is interoperability research on **your own device and account**. It never
sends anything to the band.

## Status

- **Built and verified (machine-only, no phone):** patched mitmproxy env + CA.
- **Pending (needs iPhone):** Phases 1–5 in `RUNBOOK.md` — trust CA, pinning
  check, extract, verify, clean up.
- **Not started:** decoding `/sync/dump` into usable data once keys exist.

## Files

| File | Purpose |
|---|---|
| `setup.sh` | Build the isolated, patched mitmproxy + throwaway CA (needs `uv`). |
| `patch_grpc_exp.py` | Patch mitmproxy so ALPN `grpc-exp` is handled as HTTP/2. Idempotent; verify-only by default. |
| `capture_addon.py` | Scoped mitmproxy addon that observes the account traffic and writes only the two keys. Vendored from medpar/pebble (MIT) — see `THIRD_PARTY.md`. |
| `RUNBOOK.md` | The on-device procedure (phones + Mac), with stop conditions. |
| `THIRD_PARTY.md` | Attribution and licenses. |

Not committed (gitignored): `.venv/`, `.mitm-confdir/` (the CA), `captures/`
(keys and status). The recovered keys are secrets and must never be committed.

## Quick start (machine-only)

```
./setup.sh                               # build env + CA
.venv/bin/python patch_grpc_exp.py --venv .venv   # confirm patch present
```

Then follow `RUNBOOK.md` on the Mac + iPhone.

## Context

Full evidence, citations and risk analysis are in the Notion note
"Ferry: extracting Fitbit Air per-device keys via MITM". The closest prior art
is medpar/pebble, which performed this extraction and verified the keys
cryptographically on one iPhone / app v5.09 (Oct 2026).
