# Air per-device key extraction — runbook

Goal: recover this band's two per-device DTLS keys (`primaryKey`, `secondaryKey`)
by observing the official Fitbit/Google Health app's own account traffic on your
iPhone. The keys are the gate for the private BLE sync protocol. Nothing here
touches the band itself; the band is only involved later, once keys are verified.

**This targets your own device and your own account, for interoperability with
hardware you own.** Do not run it against anyone else's device or account.

Reference: medpar/pebble `docs/RESEARCH.md` (MIT), which demonstrated this on an
iPhone 12 / iOS 26.3 / app v5.09 (Oct 2026). Full evidence and citations are in
the Notion note "Ferry: extracting Fitbit Air per-device keys via MITM".

---

## What is already built (machine-only, no phone)

`setup.sh` produced, in this directory:
- `.venv/` — mitmproxy 12.2.3, patched so ALPN `grpc-exp` is handled as HTTP/2.
- `.mitm-confdir/` — a throwaway CA (regenerate per session; clean it up after).

All of the above is gitignored. Verify the patch any time with:
```
.venv/bin/python patch_grpc_exp.py --venv .venv
```

---

## Network notes (from the 2026-12-10 run)

That run worked end to end (Google Health 5.14.1, no pinning). These changes to
the steps below were needed:

- **VPN exit node bypasses the proxy.** With Tailscale using an exit node on the
  iPhone, the Wi-Fi proxy is ignored and nothing reaches mitmdump. Turn the exit
  node off for the session (Tailscale app → Exit Node → Disable) and back on in
  cleanup. Tailscale itself can stay connected.
- **Untrusted or open Wi-Fi.** Don't listen on the LAN. Bind mitmdump to the
  Mac's Tailscale address (`--listen-host $(tailscale ip -4)`) and use that
  address as the iPhone's proxy server.
- **Scope Phase 1.** Before the CA is trusted, add
  `--set 'allow_hosts=^mitm\.it(:80)?$'` so other apps pass through untouched
  instead of failing TLS.
- **Safari won't load `http://mitm.it`.** It upgrades to HTTPS and shows the real
  site, and with HTTPS-Only on, plain HTTP links fail. Serve only the public
  certificate from a localhost server and publish it inside the tailnet with
  `tailscale serve --bg --https=8443 http://127.0.0.1:<port>`, then open
  `https://<mac>.<tailnet>.ts.net:8443/<file>.cer` on the iPhone. Run
  `tailscale serve --https=8443 off` afterwards. Never serve `.mitm-confdir/`
  itself: it holds the CA's private key.
- Installing and removing the profile each need the iPhone passcode; the rest
  can be driven from the Mac (`devicectl`, AXe).

---

## Phase 1 — Trust the CA on the iPhone

1. On the Mac, find its LAN IP (`ipconfig getifaddr en0`).
2. On the iPhone, Settings → Wi-Fi → (your network) → Configure Proxy → Manual:
   server = Mac IP, port = 8080.
3. Start the proxy to serve its cert (from this directory):
   ```
   .venv/bin/mitmdump --set confdir=.mitm-confdir --listen-port 8080
   ```
4. On the iPhone open `http://mitm.it` in Safari and install the iOS cert, then
   Settings → General → VPN & Device Management → install the profile, then
   Settings → General → About → Certificate Trust Settings → enable full trust
   for the mitmproxy CA.
5. Confirm normal browsing still works through the proxy.

**Stop condition:** if the phone cannot load `mitm.it` or loses all connectivity,
fix the proxy/trust before continuing. Do not proceed to capture.

---

## Phase 2 — The pinning test (go / no-go)

With the proxy running and the capture addon loaded:
```
AIR_CAPTURE_DIR=./captures \
  .venv/bin/mitmdump --set confdir=.mitm-confdir --listen-port 8080 \
  -s capture_addon.py
```
Open the Fitbit/Google Health app, pull to refresh, open the alarms screen.
Watch the mitmdump event log and `./captures/status.jsonl`.

- **GO:** you see `request_headers` / `response_headers` events for
  `fitbit-pa.googleapis.com` and `fitbitvestibuleshim-pa.googleapis.com`, and
  decoded `GaiaToFitbitAuthProxyService/HTTPRequest` envelopes.
- **NO-GO (pinning):** `fitbit_tls_client_failure` events on those hosts, or the
  app refuses to sync while trusted interception is on. **Stop.** Certificate
  pinning on the key path means a user-trusted CA cannot read it; bypass would
  need Frida on a jailbroken device or app patching — a separate, bigger task.
  Report back before attempting any bypass.

Pebble saw no pinning at app v5.09. This must be re-confirmed on your current
app version; Phase 2 is exactly that check.

---

## Phase 3 — Extract the keys

1. Arm the single-use probe (10-minute expiry):
   ```
   echo "$(python3 -c 'import time; print(time.time()+600)')" > ./captures/read-keys-once
   ```
2. Force the app to re-provision so it issues the account calls. From the Mac:
   ```
   xcrun devicectl device process launch --terminate-existing \
     --device <DEVICE> com.fitbit.FitbitMobile
   ```
   (or quit and reopen the app by hand).
3. The addon issues at most two extra GETs — the device list, then the unique
   Air's keys — reusing the app's own in-memory credentials, and writes the two
   validated 16-byte keys to `./captures/device-keys-*.json` (mode 0600).

**Stop conditions:** more than one Air in the device list (ambiguous → aborts),
any non-200, or the probe window expires. Re-arm and retry; never widen scope.

---

## Phase 4 — Verify

1. Confirm the file holds exactly two keys, distinct 32-bit IDs, each 16 bytes
   when base64-decoded.
2. (Stronger, optional) capture one Bluetooth DTLS handshake and confirm a key
   decrypts a session offline. This proves the keys are real before any app code
   is built on them. See Pebble `docs/RESEARCH.md` "Live handshake" for method.

---

## Phase 5 — Cleanup (mandatory)

1. Stop mitmdump.
2. iPhone: remove the proxy (Wi-Fi → Configure Proxy → Off), remove the
   certificate profile (VPN & Device Management), and turn off its trust.
3. Delete the throwaway CA: `rm -rf .mitm-confdir`.
4. Confirm the Fitbit/Google Health app syncs normally and your alarms are intact.
5. Keep `./captures/device-keys-*.json` only if you mean to use the keys; it is
   gitignored and must never be committed. Treat it as a secret.

---

## Safety invariants (enforced by the addon)

- Interception is scoped to a fixed Fitbit/Google host allowlist; all other
  hosts tunnel untouched.
- Only the two keys + their IDs + a capture timestamp are persisted. No
  authorization headers, cookies, URLs, device identifiers, account strings, or
  unrelated bodies are saved.
- The key probe is single-use and expires in 10 minutes.
- Nothing is ever sent to the band in this procedure.
