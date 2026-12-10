# Research notes

Redact device serials, MAC addresses and personal health data before adding anything here.

## Prior art / existing research

### Fitbit Air-specific (all dated Oct-Dec 2026)

- **fitbit_air (Flutter/Kotlin, Android only; MIT plus Apache-2.0 native parts).** It has the most detailed public research log on the Air.
  - Path: Android BLE, then Gattlink, then a DTLS bootstrap session, then CoAP `/settings`.
  - Features: haptics, Find-my-Air by RSSI, standard HR, device info, battery, and wrist-presence events.
  - Verified only on one Pixel 7 Pro with Air firmware 67.20001.253.2.
  - iOS is "not implemented".
  - Sources: https://github.com/ThoreKoritzius/fitbit-air (created 2026-10-14), https://pub.dev/packages/fitbit_air, and its research log https://github.com/ThoreKoritzius/fitbit-air/blob/main/doc/research.md. The Air Relay Play Store app is built on it.
  - Confidence: high for what it reports (hardware-tested, dated trials), but single-device and single-firmware.
- **AirBuzz (iOS, SwiftUI + CoreBluetooth + vendored Golden Gate C core).**
  - Makes the Air buzz for iPhone notifications through an iOS 27 Shortcuts automation that calls an App Intent.
  - Uses the public BOOTSTRAP identity and the same `/settings` trick as fitbit_air.
  - States that Google Health keeps working alongside it.
  - Source: https://github.com/octavi42/airbuzz-app (created 2026-11-22).
  - Confidence: medium. It is working code, but its coexistence claim comes from the README and is not measured.
- **Pebble (iOS, native, offline; MIT).** It is the closest prior art to this project.
  - Embeds Golden Gate and Mbed TLS.
  - Uses the paired-device keys, which its author recovered with a scoped mitmproxy capture of the official iOS app's own account traffic.
  - With those keys it reads `/alarms`, `/settings`, `/liveactivity` (steps, HR snapshot) and `/device/info` (battery), and writes alarms and haptic settings.
  - It decrypted a full official-app session offline and lists the routes it saw.
  - It imports from HealthKit read-only. It does not write Air data to Apple Health.
  - Sources: https://github.com/medpar/pebble (created 2026-10-14), https://github.com/medpar/pebble/blob/main/docs/PROTOCOL.md, https://github.com/medpar/pebble/blob/main/docs/RESEARCH.md
  - Confidence: medium-high. The author reports cryptographic verification of a captured session, on one device.
- **jotx19/fitbit-air-ble-protocol: capture write-up using only an iPhone.**
  - Method: Apple's Bluetooth logging profile plus a sysdiagnose `.pklg` file, analysed with tshark.
  - Identifies the stack as IPv4/UDP on port 5684, then DTLS 1.2, then CoAP.
  - The band is the DTLS client. The suite chosen is TLS_PSK_WITH_AES_128_CCM.
  - Source: https://github.com/jotx19/fitbit-air-ble-protocol (2026-10-26).
  - Confidence: high for the packet-level facts. Its conclusions about keys are contradicted elsewhere (see Protocol observations).
- **fitbit-air-notification-bridge (Android).**
  - Turns notifications into haptic patterns over the BOOTSTRAP DTLS session, built on Golden Gate.
  - Pebble credits it as the source of the "change intensity to make it buzz" idea.
  - Source: https://github.com/paceaitian/fitbit-air-notification-bridge (created 2026-08-11).
- **Cuff (Android, MIT).** Call and notification buzzes plus a health dashboard. It uses short Bluetooth sessions with a 15 s gap so Google Health can still sync. Source: https://github.com/srineere/cuff
- **AyushSagar16/fitbit-air.** Reads live HR over standard 0x180D and gets steps and history from the official Google Health API, not BLE. Source: https://github.com/AyushSagar16/fitbit-air
- **Press coverage:**
  - 9to5Google, 2026-11-23, on Air Relay and Cuff: https://9to5google.com/?p=739474
  - Gadgets & Wearables, 2026-11-24, on Air Relay, Cuff and AirBuzz: https://gadgetsandwearables.com/?p=18603353
- **Ecosystem pattern.** Many other "Fitbit Air" repos (dashboards, readiness apps, MCP coaches) use the cloud Google Health API rather than BLE, found via a `gh search repos "fitbit air"` run on 2026-12-05.

### The underlying stack (Google/Fitbit, not Air-specific)

- **Golden Gate.** Fitbit and Google's open-source framework, Apache-2.0, for running IP, UDP, DTLS and CoAP over BLE GATT. It has a C core with Swift and Kotlin bindings. The repository is archived (last push 2024-04-17). All the Air projects above vendor a pinned commit (b8a6f25). Source: https://github.com/Google-Health-API/golden-gate
  - Golden Gate's security doc says the phone (hub) is the DTLS server and the node is the DTLS client, and that PSK management is deployment-specific: https://github.com/Google-Health-API/golden-gate/blob/b8a6f2552e12aaf92c1549dc88a41c9b7e73f1aa/docs/src/architecture/security.md (cited via Pebble's research log; not opened directly).
  - The reference source is not the Air's firmware.

### Official, non-BLE alternative

- **Google Health API.** Google calls it the successor to the Fitbit Web API. It uses Google OAuth 2.0 with Restricted scopes, which require a privacy and security review. It offers heart-rate, HRV and other data types: https://developers.google.com/health/about and https://developers.google.com/health/migration
- Sources disagree on when the legacy Fitbit Web API shuts down (September 2026 vs 2026-11-02); check before relying on it.
- This is the only documented, sanctioned path to Air history today, but it is cloud-based, not direct BLE.

### Other Fitbit devices (NOT the Fitbit Air: older, pre-Golden-Gate protocol)

- **Gadgetbridge.** No Fitbit vendor appears on its gadgets page (read 2026-12-05): https://gadgetbridge.org/gadgets/
  - Its Codeberg tracker has open, unfulfilled requests: "Support for fitbit devices" #504 (2017), Charge 2 #1802, Versa #1845, Flex 2 #4128, Inspire 2 HR #5204 and Inspire 3 #6779. None is for the Air. Source: https://codeberg.org/Freeyourgadget/Gadgetbridge/issues?q=fitbit
  - Its generic support shows live HR from any device with the standard heart rate service: https://gadgetbridge.org/gadgets/generic-support/
  - So the Air would work in Gadgetbridge only as a generic HR sensor while sharing is on. That is an inference from the generic-support page; it has not been tested.
- **galileo.** A Python sync utility, LGPLv3+, for old BLE trackers (One, Zip, Flex, Force, Charge, Charge HR). It relays the tracker's sync data to Fitbit's web service. https://github.com/benallard/galileo (last push 2023)
- **libfitbit.** For the ANT-era Fitbit Ultra; archived. https://github.com/openyou/libfitbit
- **fitbit-fatbat.** Documents the old MEGA_DUMP packet. https://github.com/mrquincle/fitbit-fatbat (2014)
- **seemoo-lab fitness-app (TU Darmstadt).** An Android app that authenticates the way the official app did, gets per-device credentials from the Fitbit server, and decrypts "activity dumps" and live mode on older models. https://github.com/seemoo-lab/fitness-app (2019)
- **34C3 "Doping your Fitbit" (2017).** Reports that cloud-issued credentials were bound to the device ID and replayable, and that a plaintext "live mode" existed. https://hackaday.com/2017/12/29/34c3-fitbit-sniffing-and-firmware-hacking
- **Fereidooni et al., "Breaking Fitness Records without Moving" (arXiv 2017).** Covers the sync protocol's semantics and end-to-end encryption, bypassed by a hardware attack. https://arxiv.org/abs/1706.09165
- **Two more papers, low confidence (read from search excerpts only; the PDFs were not read):**
  - Classen et al., IMWUT 2018, Fitbit app, firmware and cloud: https://homepages.inf.ed.ac.uk/ppatras/pub/imwut18.pdf
  - breakMi (CHES 2022; Hardwear.io 2023 talk), which extends its toolkit to Fitbit's custom protocols: https://nebelwelt.net/files/22CHES.pdf and https://www.hardwear.io/usa-2023/presentation/breakMi-reversing-exploiting-and-fixing-xiaomi-and-fitbit-fitness-tracking-ecosystems.pdf
- **How the older work relates to the Air.** The older trackers used a custom "airlink"/megadump packet protocol. The Air uses Golden Gate (IP/DTLS/CoAP). fitbit_air's research log separates the classic `AirlinkPacketDecoder` pairing flow in Google Health from the Golden Gate pairing handler (research.md, "Tap-path reassessment"). The old dump formats probably do not transfer directly; this is an inference.
  - The cloud-provisioned per-device key model does look similar. Then: credentials from the Fitbit server, tied to the device ID. Now: primary and secondary keys from the account API.
  - A "fitbit-rs" project was not searched for.

## Device & GATT services

### First-hand: Ferry GATT survey on iOS (2026-12-09)

Ferry's read-only survey (Debug build, Log → GATT survey) on an iPhone 15 Pro with Google Health installed and paired, firmware `67.20001.253.2`. It discovered every service and characteristic, read only model, firmware and link-status fields, and never wrote or subscribed. Serial Number and System ID were not read. The survey found the band already connected through `retrieveConnectedPeripherals`, so the advertisement was not captured.

Core Bluetooth hides GAP (0x1800) and GATT (0x1801) from apps, so iOS lists six services. With those two added, this matches fitbit_air's count of eight.

| Service | Characteristic | Properties | Value read |
|---|---|---|---|
| Device Information `180A` | `2A29` Manufacturer Name | read | `Fitbit` |
| | `2A24` Model Number | read | `67` |
| | `2A25` Serial Number | read | not read (identifying) |
| | `2A27` Hardware Revision | read | empty |
| | `2A26` Firmware Revision | read | `67.20001.253.2` |
| | `2A28` Software Revision | read | empty |
| | `2A23` System ID | read | not read (identifying) |
| | `2A2A` IEEE 11073 regulatory data | read | not read |
| | `2A50` PnP ID | read | all zeros (7 bytes) |
| `ABBAFD00-E56A-484C-B832-8B17CF6CBFE8` link status | `ABBAFD01` connection configuration | read, notify | `78 00 03 00 90 01 F7 00 02` |
| | `ABBAFD02` connection status | read, notify | `03 00 00 00 00 00 00` |
| | `ABBAFD03` (bond secure in Golden Gate's table) | read | not read |
| `ABBAFF00-E56A-484C-B832-8B17CF6CBFE8` Golden Gate tracker | `ABBAFF01` phone to band | write without response | — |
| | `ABBAFF02` band to phone | notify | — |
| `AC2F0045-8182-4BE5-91E0-2992E6B40EBB` GATT-cache confirmation | `AC2F0145-…` | read | not read |
| | `AC2F2845-…` | write | — |
| Heart Rate `180D` | `2A37` Heart Rate Measurement | notify | — |
| `4EEE1C00-4133-479B-8663-02C84BDC14BE` unclassified | `4EEE1C01` | notify, indicate | — |
| | `4EEE1C02` | write without response, write | — |
| | `4EEE1C03` | read | not read |
| | `4EEE1C04` | indicate | — |
| | `4EEE1C05` | notify | — |
| | `4EEE1C06` | read, write, notify | not read |
| | `4EEE1C07` | read, write, indicate | not read |

(`…` stands for the rest of the service's base UUID.)

What this settles:

- **Tracker service on this firmware: `ABBAFF00`.** It is in the GATT table; `FD62` is not. `FD62` is an *advertised* UUID only; see the advertisement scan below.
- **No Battery Service, no 2A38 or 2A39.** Heart Rate has only the measurement characteristic.
- **`ABBAFD01` decoded (inference: assumes little-endian 16-bit fields in the order fitbit_air lists, interval, latency, timeout, MTU, then a mode byte):** interval 120 × 1.25 ms = 150 ms, latency 3, supervision timeout 400 × 10 ms = 4 s, MTU 247, mode 2. Interval and MTU match fitbit_air's Android measurement.
- **`4EEE1C00`** has seven characteristics, five of them notify or indicate, which matches fitbit_air's description.

### First-hand: advertisement scan from a Mac (2026-12-09)

A passive scan from a MacBook Pro: a throwaway Core Bluetooth command-line tool (not in the repo) scanned with no service filter and duplicates allowed, and printed only the local name, advertised service UUIDs, service-data *keys*, the connectable flag and whether manufacturer data was present. It never connected or read. No addresses, RSSI, service-data values or manufacturer data were recorded. Same band and phone as the survey above (firmware `67.20001.253.2`); only one "Google Fitbit Air" was in range.

| Run | Phone state | Packets from the band | Advertised |
|---|---|---|---|
| 1 (30 s) | Locked, Ferry not in foreground; link state not checked | 12 | `180D`, `FD62`; service data keyed `180A` |
| 2 (30 s) | Ferry streaming HR over the band's link the whole time (screenshot confirmed) | 4 | `FD62` only; service data keyed `180A` |
| 3 (45 s) | Phone Bluetooth off (Settings) | 430 (411 with `FD62`, 19 with `180D`) | `180D`, `FD62`; service data keyed `180A` |
| 4 (15 s) | Google Health just opened in the foreground, Ferry not running | 4 | `180D` only |
| 5 (10 s) | Same, while Ferry launched | 3 | `180D` only |
| 6 (12 s) | Google Health killed, Ferry streaming then stopped; the link stayed up (Ferry found it connected right after) | 0 | nothing |

What this settles:

- **The band advertises `FD62` (16-bit) with the name "Google Fitbit Air".** It also advertises Heart Rate `180D`, and carries service data under the `180A` (Device Information) key. All packets were connectable; none had manufacturer data.
- **It keeps advertising while the phone holds a link, but slowly and not always both UUIDs.** About 0.1–0.3 packets/s were seen while linked vs. about 9.5/s with no link. Which UUID appeared varied: `FD62` only while Ferry streamed HR, `180D` only right after Google Health opened, and none in one 12 s window.
- Inference, not tested: the band may run two advertising sets (`FD62` for the Google Health channel, `180D` for HR sharing) and slow or pause each depending on what the connected phone is using. The windows were short (10–45 s), so "absent" here may mean "rarer than the window".
- So Pebble's `0xFD62` is the advertised UUID, and `ABBAFF00` is the GATT service. A scan that must find *this* band should filter on `FD62`, not `180D`: `180D` also matches other HR devices nearby (see Ferry's scan path below).
- Inference: Core Bluetooth on the Mac merges an advertisement with its scan response, so the variants that list both `180D` and `FD62` are probably merged packets, not a third advertisement set. Which UUID is in the primary advertisement and which in the scan response was not determined.

### First-hand: confirming the band on every connection path (2026-12-09)

- Ferry now treats a peripheral as the band only after service discovery finds the tracker service (`ABBAFF00`). It discovers `180D` and `ABBAFF00` together and touches nothing on `ABBAFF00`. Without it, Ferry disconnects and looks again.
- On the state-restoration path, iOS delivered a `2A37` heart rate notification to the restored peripheral before Ferry had run service discovery in the new process: the subscription from the previous launch was still active. A check on service discovery alone is therefore not enough; readings must also be dropped until the peripheral is confirmed.
- Verified on an iPhone 15 Pro for all three paths (restore, already connected, scan): each logs "Confirmed the band (tracker service present)" before streaming.

### Earlier notes

Labels: **first-hand** means confirmed by the survey above; **third-party** means from other projects only.

- **Device Information.** Model `67`, manufacturer `Fitbit`. There are eight GATT services in all. *First-hand* (six visible on iOS, plus hidden GAP and GATT); first reported by fitbit_air's dump on firmware 67.20001.253.2 (research.md).
- **Services seen** (fitbit_air's dump; each one *first-hand* too, except GAP and GATT):
  - GAP and GATT (*third-party*: hidden by Core Bluetooth)
  - Device Information (0x180A)
  - `ABBAFD00-E56A-484C-B832-8B17CF6CBFE8`: link status. `ABBAFD01` is the current connection configuration (interval, latency, timeout, MTU, mode). `ABBAFD02` is connection status (bonded and encrypted flags, data-length limits). Both can be read without opening DTLS. *First-hand* for the readable characteristics; the field meanings are *third-party*.
  - `ABBAFF00-E56A-484C-B832-8B17CF6CBFE8`: the Golden Gate tracker channel. The phone writes `ABBAFF01` (write without response); the band notifies on `ABBAFF02`. Golden Gate's rx/tx labels are reversed relative to AirBuzz's, so these are described by direction here.
  - `AC2F0045-8182-4BE5-91E0-2992E6B40EBB`: Golden Gate GATT-cache confirmation.
  - Heart Rate Service `0x180D` with measurement `0x2A37`.
  - `4EEE1C00-4133-479B-8663-02C84BDC14BE`: unclassified, with five notify/indicate characteristics. Google Health does not reference it (*third-party*).
- **Not present:** Battery Service (0x180F), Immediate Alert (0x1802) and Alert Notification (0x1811). *First-hand.* Source: https://github.com/ThoreKoritzius/fitbit-air/blob/main/doc/research.md
- **Golden Gate's reference UUID table** (https://github.com/Google-Health-API/golden-gate/blob/b8a6f2552e12aaf92c1549dc88a41c9b7e73f1aa/platform/apple/apps/host/Source/BluetoothConfiguration%2BDefaults.swift, read 2026-12-05). *Third-party.*
  - Lists `ABBAFF00` as "the original, but now deprecated" service and `FD62` as "the shiny new, 16-bit" service, with the same `ABBAFF01`/`ABBAFF02` characteristics.
  - Also lists `ABBAFC00` (preferred connection configuration and mode, plus a general-purpose command characteristic) and `ABBAFD03` (bond secure).
  - This is reference code, not Air firmware. The survey found `ABBAFD03` on the band but no `ABBAFC00` service.
- **FD62 vs ABBAFF00, mostly resolved.** Pebble's README gives the Air's tracker service as `0xFD62`. fitbit_air's dump, AirBuzz's working iOS code and Ferry's survey (*first-hand*, firmware 67.20001.253.2) all find `ABBAFF00` in the GATT table, and no `FD62` service. **Resolved 2026-12-09:** `FD62` is what the band advertises (Mac scan above), so Pebble was quoting the advertisement. Code should still accept both, in case newer firmware moves the GATT service to `FD62`.
- **Live link parameters, from one Android measurement:** encrypted=true, MTU 247, interval 150 ms (research.md). *Third-party*; MTU and interval are consistent with the `ABBAFD01` value read first-hand on iOS.
- **Heart rate over standard 0x180D** (*first-hand* on iOS for streaming; see Open questions):
  - Notifications arrive only while Google Health's "Share heart rate" session is active. Before that, subscribing succeeds but no data comes.
  - Samples arrive about once a second as standard UINT8/UINT16 BPM. Pebble reports RR intervals in 1/1024 s.
  - No keys or DTLS are needed.
  - Verified on Android by fitbit_air. AyushSagar16 says any BLE central can subscribe. Pebble's table says "Needs sharing turned on" and does not mark it verified on iOS.
  - Google's help page lists the Air among devices that can share HR with Bluetooth Heart Rate Profile equipment and apps. It is enabled per session in Google Health (Connections, then the device, then Share heart rate) and affects battery: https://support.google.com/googlehealth/answer/14236705?hl=en
- **Phone-side GATT service** (*third-party*). Google Health hosts `16BCFD00-253F-C348-E831-0DB3E334D580` (ANCS-like source, control and data characteristics) on the phone, and the Air connects to it. Another app cannot use it. Source: fitbit_air research.md.
- **ANCS** (*third-party*). Pebble's Bluetooth trace found that the Air does not subscribe to Apple's ANCS (Pebble README, "What the Air can't do from an iPhone").

## Protocol observations

- **Stack.** BLE GATT, then Gattlink (reliable, windowed fragmentation with sequence numbers and ACKs), then IPv4/UDP on link-local 169.254.0.x, port 5684, then DTLS 1.2, then CoAP with protobuf bodies. Sources: jotx19 README and Pebble PROTOCOL.md.
- **Roles.** The band is the DTLS client and sends the ClientHello. The phone is the DTLS server.
  - The band offers PSK-AES128-CCM (0xC0A4), PSK-AES128-GCM-SHA256 and ECDHE-PSK-AES128-CBC-SHA256.
  - The official app chooses TLS_PSK_WITH_AES_128_CCM, with extended master secret.
  - Plain PSK has no forward secrecy (jotx19).
  - The band is also a CoAP client: it POSTs to phone-side `/events` and `/eventsSecure` (EventSet protobuf), `/sync/request` and `/aspen/info` (Pebble RESEARCH.md; fitbit_air research.md).
- **Two DTLS identities.**
  - **"BOOTSTRAP":** a fixed key published in open-source code (for example AirBuzz `Core/ab_session.c`). Over it, only `/settings` and `/md/606` (DeviceInfo: battery level, millivolts, on-charger) answer. `liveactivity`, `/alarms`, `/sync/status`, `sb/records`, `aspen/info` and `aspen/summary` return CoAP 4.01 Unauthorized (fitbit_air research.md, "Read-only resource boundary").
  - **Mobile-data identity:** the PSK identity looks like `MD-<keyId, 8 hex>-<expiry, 8 hex>` and selects one of two 16-byte keys (primary and secondary), each with a 32-bit key ID (Pebble README, "Keys and the handshake").
- **Where the per-device keys come from.**
  - Both fitbit_air (decompiled Android Google Health) and Pebble (live iOS capture) say Google Health fetches them from the user's account: `user/-/devices/device/<id>/keys(.json)`, returning `primaryKey` and `secondaryKey` objects. They are not derived from the Bluetooth address.
  - On Android they are cached in a keystore-backed file. On iOS they are not reachable by other apps.
  - Pebble got them only by MITM-proxying the official app's own traffic with a user-installed CA. Its log says the iOS app reaches Google gRPC hosts (`fitbit-pa.googleapis.com`) and needed a patched mitmproxy to handle `grpc-exp`.
  - Sources: fitbit_air research.md ("Credential provisioning confirmation"); Pebble RESEARCH.md.
  - Rotation is unknown. The identity carries an expiry and there are two keys, but no source documents the schedule.
  - **First-hand: extracted on iOS (2026-12-10).** Pebble's method, reproduced with `research/key-extraction/` on an iPhone 15 Pro running Google Health 5.14.1 (`com.fitbit.FitbitMobile`).
    - No certificate pinning: through a user-trusted CA, the app's gRPC traffic to `fitbit-pa.googleapis.com` and `fitbitvestibuleshim-pa.googleapis.com` was readable (about 128 calls, no TLS failures), and the `GaiaToFitbitAuthProxyService/HTTPRequest` envelopes decoded.
    - The device-list read and the key read both returned 200, with exactly one Air on the account. Result: two 16-byte keys with distinct 32-bit key IDs, kept only in the gitignored `captures/` folder.
    - Not yet proven against the band: no DTLS handshake has been run with them.
    - The capture saves only `key` and `keyId`, so whether the account response also carries an expiry was not recorded. Key lifetime stays open until a handshake shows the band's `MD-<keyId>-<expiry>` identity.
    - The app's own screens read from cloud gRPC services such as `TimeSeriesServiceV4`, `SleepServiceV4/ReconcileSleeps` and `ReadinessServiceV4/GetCalibration`. This does not settle whether the band or the cloud computes sleep stages.
- **Routes the official app uses** (Pebble's decrypted trace): GET `/alarms`, `/device/info`, `/liveactivity`, `/aspen/info`, `/app/outbox`, `/exercise/sessions` and `/sync/dump`, plus sync-related PUTs. Ferry's own decrypted capture (below) names the PUTs: `/sync/response`, `/sync/config` and `/md/3e00`.
- **liveactivity schema** (fitbit_air research.md; Pebble):
  - Fields: timestamp, steps, distance, calories, elevation, active_minutes, heart_rate, heart_rate_confidence, daily_zone_minutes and weekly_zone_minutes.
  - Google Health polls it about once a second in the foreground.
  - It returns 4.01 over BOOTSTRAP and works with the device keys (Pebble).
  - It is a current-day snapshot, not history.
- **Haptics.** There is no "buzz" command. Changing the haptic intensity in `/settings` (protobuf value 1 off, 2 low, 3 high) produces a single pulse. In this protocol, PUT `/settings` is the read and POST is the write (fitbit_air; Pebble).
- **Single shared secure channel.**
  - "The Air has one secure channel shared with Google Health." A third-party session desynchronises Google Health, which recovers through a watchdog reconnect after about 60 s.
  - fitbit_air hands the channel back by running a handshake that refuses every identity. This makes the Air reset the link for all clients, so Google Health resynchronises at once. AirBuzz uses the same trick.
  - In 8 of 8 measured trials, Google Health syncs completed when a command was sent during a sync.
  - All GATT clients on the link receive the tracker channel's notifications. A listen-only client can watch traffic timing, though the payloads are encrypted.
  - Source: fitbit_air research.md.
- **Events.** Event IDs are four packed ASCII bytes: `rset`, `bsnc`, `cgps`, `ping`, `aofl`, `wrs+`/`wrs-` (wrist on/off). No tap event is exported.
  - **Conflict:** fitbit_air received WRS_ON/WRS_OFF matching a physical removal and replacement of the band. Pebble's Air "has only ever sent `rset`".
- **Battery source.** fitbit_air reads `/md/606` over BOOTSTRAP. Pebble reads `/device/info` field 13 with device keys. These may be the same resource under two path names; this is unconfirmed.
- **First-hand: Ferry's own DTLS session on iOS (2026-12-10).** Three runs of `scripts/e2e-liveactivity` on the iPhone 15 Pro, with Google Health installed and connected. The redacted log is in `docs/e2e/2026-12-10-liveactivity.md`.
  - The extracted keys work. In 2 of 3 runs the band offered `MD-<keyId>-<expiry>` matching the **primary** key, and the DTLS session (Ferry as server, TLS_PSK_WITH_AES_128_CCM) was up about 1.5 s after Gattlink started.
  - The expiry field was `0x6B492768` in both runs. Read as Unix seconds it is 2027-01-14, 35 days after the keys were captured; the unit is still an inference.
  - GET `/liveactivity` answered 2.05 in about 0.4 s, with all ten fields present and in range.
  - Write-without-response MTU was 244.
  - The handoff worked every time. The refuse-all handshake led to a Gattlink reset about 0.4 to 1.8 s after the handoff started (`reset_observed`), and the band kept sending 12 to 69 notifications (646 to 7879 bytes) in the next 15 s while Ferry stayed silent. The channel was busy again, which suggests Google Health resumed; its own sync is confirmed separately in its app.
  - **The band sometimes offers BOOTSTRAP instead.** In run 3, 90 s after run 2's handoff, the band sent the 9-byte BOOTSTRAP identity on both attempts, 1.5 s apart, so Golden Gate refused it (`-10601`, unknown identity) and the run ended without a read. fitbit_air reports the same switch: after a refused identity the Air falls back to BOOTSTRAP. Its documented recovery is another refusal. How long the band stays on BOOTSTRAP, and whether Google Health brings it back to MD, is open.

- **First-hand: Google Health's sync, decrypted offline (2026-12-10).** One PacketLogger trace from the iPhone 15 Pro (Bluetooth logging profile, about 2.5 minutes). It covers an iPhone Bluetooth off/on, Google Health reconnecting, and one pull-to-refresh. Ferry did not run and sent nothing. `research/sync-capture/` decoded the trace with the extracted keys and printed only structure. The trace and decrypted bodies stay in the gitignored `captures/`.
  - **Sessions.** After the toggle the band opened three DTLS sessions on the same link.
    - The first used `BOOTSTRAP` for about 5 s, with 30 application records each way. Google Health accepts that identity and talks over it; the content was not decrypted.
    - The next two used the **primary** key. The band's and the phone's Finished messages verified in both sessions, with 0 decrypt failures. They lasted 72 s and 23 s, about 59 s apart.
    - Each handshake took 0.06 s.
  - **Session start.** The band POSTs `/events` (2.04) and `/eventsSecure` (Google Health answers 4.04 here too). The phone PUTs `/md/3e00` (2 B protobuf) and `/sync/config` (6 B protobuf, Block1), and the band POSTs `/aspen/info`. In the second session the phone first GETs `/exercise/sessions` and `/app/outbox`, and both return 2.05 with an empty body.
  - **The sync cycle, seen 5 times (3 in one session, 2 in the next):**
    1. The sync starts in one of two ways:
       - **Band-initiated.** The band POSTs `/sync/request` (34 B protobuf; field 1 is 14 bytes). Google Health answers 2.04 with no payload at once and GETs the dump 0.3–0.9 s later.
       - **Phone-initiated.** The other 2 dumps had no `/sync/request` before them. Both used the 27-character `event`; presumably the pull-to-refresh (inference).
    2. `GET /sync/dump?event=<…>&req=<UUID>&t=<…>`.
       - For a band request, `event` is that request's field 1, as ASCII; the phone-initiated syncs used a 27-character `event`.
       - `req` is a fresh UUID for every sync.
       - `t` is 2 or 7 base64url characters.
       - Values repeat across syncs for `event`, not for `req`.
    3. The band answers in Block2 blocks of 1024 bytes. The first dump after the reconnect was 41,397 B in 41 blocks (3.6 s, about 11 KB/s); the other four were 1.1–4.1 KB in 2–5 blocks, each under 1 s.
    4. **`PUT /sync/response?event=<same>&req=<same>`** with a 309–469 B body (Block1, one block). The band answers 2.04. The `event` and `req` values always match the dump they follow. This is the acknowledgement Pebble did not name.
  - **The dump is end-to-end encrypted.** Neither the dump nor the `/sync/response` body is protobuf.
    - Both look like ciphertext: 7.8–8.0 bits/byte of entropy for dumps (7.2–7.5 for responses), and zlib cannot shrink them.
    - Every body starts with the same header layout: bytes 0–4 constant, a counter at byte 5, bytes 6–20 constant, then varying data. No header field equals the body length.
    - **The counter rises by exactly 1 per message, alternating dump then response, across all 10 bodies and across both DTLS sessions.** So the band numbers each dump, and the reply it receives carries the next number.
    - Inference: the dump is sealed by the band for the Fitbit/Google cloud, and `/sync/response` is the cloud's sealed reply, which the band checks. Google Health would just relay both. This matches the older trackers' megadump design (see "Other Fitbit devices"), but on the new IP/DTLS/CoAP stack.
    - The DTLS keys alone do not reveal the dump's contents. Whether either account key also opens this inner envelope is untested.
  - **What this means for step 3 (reading history from the band):**
    - Decoding health data from `/sync/dump` needs the inner key or format. Until one is found, the dump is a sealed blob to Ferry.
    - The counter is band state that a dump touches. Not shown: whether a `GET /sync/dump` with no `/sync/response` advances the counter, re-sends the same data next time, or affects Google Health's next sync. Google Health always acknowledged in this trace.
    - So a Ferry read is not yet known to be harmless, and the planned GET-only read (step 3b) is not started.
  - Unrelated: `/device/info` is 79 B of protobuf (18 top-level fields) and `/alarms` is 31 B, both stable across polls. Google Health polls `/liveactivity` about once a second and `/alarms` repeatedly while in the foreground.

## What Google Health already writes to Apple Health

### First-hand: Google Health's Apple Health permissions and data (2026-12-10)

Read on the iPhone 15 Pro paired with the band, in Settings → Privacy & Security → Health → Google Health, driven from the Mac with AXe. Read-only: no setting was changed. The Google Health app version was not recorded.

- **Data present** (the "Data from Google Health" list): Heart Rate, Resting Heart Rate, Blood Oxygen, Respiratory Rate, Sleep, Steps, Walking + Running Distance, Active Energy and Workouts, plus one symptom type (omitted).
  - Sleep is staged: each night has In Bed, Awake, REM, Core and Deep intervals.
  - Blood Oxygen and Respiratory Rate: one value per night, timestamped at midnight. Not every night has one.
  - Resting Heart Rate: one value per day, timestamped at midnight.
- **Allowed to write, but no data:** Body Temperature, Cardio Fitness, Flights Climbed, Workout Routes, Blood Glucose, and the cycle tracking, mindfulness, body measurement, nutrition and other symptom types.
- **Not written at all:** Heart Rate Variability and Wrist Temperature are not in Google Health's write permissions, and Apple Health holds no data for them from Google Health. With Body Temperature empty, skin temperature does not reach Apple Health either.
- Ferry can read the present types with HealthKit read permission alone; no band access or keys are involved. The resolution is whatever Google Health syncs: nightly or daily summaries for SpO2, respiratory rate and resting heart rate, not raw samples.
- **What this means for WHOOP-style metrics** (sleep, recovery, strain):
  - Sleep stages, SpO2, respiratory rate, resting heart rate, workouts and active energy can come from HealthKit. Sleep performance, efficiency and consistency would be computed by Ferry from the stages.
  - HRV, which a recovery score needs, and skin temperature cannot. They are now the only reason to get the per-device keys and read the band's private routes.
  - The Google Health API lists HRV among its data types (see Official, non-BLE alternative), so the cloud API is the other route to it.

## Open questions

Answers to the four existing questions, from current public evidence:

- **Can historical data be accessed directly?** No one has shown it yet.
  - Route names for history exist in a decrypted official session: `/sync/dump`, `/exercise/sessions`, `/app/outbox`, plus band-initiated `/sync/request` (Pebble RESEARCH.md).
  - `/sync/status` returns 4.01 over BOOTSTRAP (fitbit_air), so any history access needs the per-device keys.
  - No payload schema, paging, or sync-acknowledgement semantics are published. **Partly answered first-hand (2026-12-10):** paging is CoAP Block2 (1024 B), and the acknowledgement is `PUT /sync/response`. The dump itself is an encrypted envelope for the cloud (see Protocol observations, "Google Health's sync, decrypted offline").
  - Risk (inference): if a sync acknowledges or deletes data on the band, a third-party sync could take data that Google Health never receives. Pebble deliberately sends no sync acknowledgements or deletions.
  - Not needed for every type: Google Health already writes staged sleep, SpO2, respiratory rate, resting heart rate and workouts to Apple Health, where Ferry can read them (first-hand, 2026-12-10; see What Google Health already writes to Apple Health). HRV and skin temperature are not written.
- **How do authentication and pairing work?**
  - Pairing and provisioning are owned by Google Health and a Google account; the account is required to set up the Air (Google Store listing).
  - The session key is a per-device PSK fetched from the account (see Protocol observations).
  - No project has paired or provisioned an Air without Google Health. Every project relies on the existing OS-level bond.
  - Unknown: whether the account key endpoint can be called by a third-party client with ordinary Google OAuth (Pebble needed a MITM of the official app), and the key rotation and expiry policy.
- **Can this coexist with the official companion app?**
  - Yes, with care: short sessions plus the refused-handshake handoff. This is measured on Android (fitbit_air, 8/8) and claimed on iOS (AirBuzz README).
  - Pebble keeps sessions short (about 3 s for an activity read, 35 s hard timeout).
  - A long-held session stops Google Health syncing.
  - On iOS, `retrieveConnectedPeripherals(withServices:)` returns peripherals that other apps connected. Apple: "The list of connected peripherals can include those that other apps have connected. You need to connect these peripherals locally ... before using them." https://developer.apple.com/documentation/corebluetooth/cbcentralmanager/retrieveconnectedperipherals(withservices:)
  - AirBuzz finds the band this way, then connects without scanning or re-pairing (App/Sources/AirLink.swift, `retrieveBand()`).
- **Can iOS background sync be made reliable?** Unproven.
  - AirBuzz declares the `bluetooth-central` and `audio` background modes and uses CoreBluetooth state restoration (`CBCentralManagerOptionRestoreIdentifierKey`).
  - It plays looping silent audio to stay awake for timers (App/Resources/Info.plist; App/Sources/KeepAlive.swift).
  - Pebble offers an opt-in "Keep Pebble running" with silent audio plus `voip` and `audio` modes.
  - Neither reports a reliability measurement.
  - Inference: the silent-audio approach is likely to be a problem for App Store review. Nobody has documented periodic background sync on iOS.

New open questions:

- ~~Is the tracker service `FD62` or `ABBAFF00` on current firmware?~~ **`ABBAFF00` in the GATT table** on 67.20001.253.2 (Ferry survey, 2026-12-09). **The band advertises `FD62`** and `180D`, fast when unlinked and slowly while the phone holds a link (passive Mac scan, 2026-12-09; see Device & GATT services). Still open: whether later firmware changes this.
- ~~What do `/sync/dump` and `/exercise/sessions` return?~~ **Partly answered (2026-12-10):** `/sync/dump` returns an encrypted, numbered envelope for the cloud, followed by a `PUT /sync/response` acknowledgement. `/exercise/sessions` and `/app/outbox` returned empty bodies. Still open:
  - Does either account key, or anything else on the phone, open the dump's inner envelope?
  - Does a `GET /sync/dump` without `/sync/response` change band state (the counter, re-sending), or Google Health's next sync?
  - What is in the `BOOTSTRAP` session Google Health runs right after a reconnect?
- ~~Does standard 0x180D HR stream to a third-party iOS app on the same iPhone that runs Google Health, while sharing is on?~~ **Answered: yes.** Verified on iOS 2026-12-07 with Ferry on an iPhone 15 Pro, with Google Health installed and paired, and "Share heart rate" on (always visible). Ferry subscribed to 0x2A37 and received about one sample per second.
  - Observed flags: sensor contact reported as not supported, and no RR intervals in the samples seen. Energy expended not seen.
  - **How Ferry finds the band: already connected.** On 2026-12-09, after a force-quit and fresh launch, Ferry logged "Found the band already connected (by Google Health or iOS)": `retrieveConnectedPeripherals` returned the band, so the link was held by Google Health or the OS, not by Ferry. The earlier GATT surveys found it the same way.
  - In that run the band dropped the link about 1 s after Ferry connected (`CBError.peripheralDisconnected`, "The specified device has disconnected from us."). Ferry reconnected at once and was streaming about 3 s after launch. Cause unknown; one observation. Possibly the band or Google Health resetting the link when a new client connects.
  - Google Health was not opened before that launch, but it may have been running in the background from earlier use; not confirmed either way.
  - **Did not recur in 10 repeat runs (2026-12-09, 16:08–16:11).** Driven from the Mac: `devicectl` to kill and launch apps and to copy `connection-log.json` out of Ferry's container, and AXe to tap Ferry's buttons.
    - Runs 2–6, Google Health running in the foreground: Ferry stopped, killed and relaunched, then "Connect to band" tapped. Each found the band already connected and was streaming about 1.7 s later. 0 drops.
    - Runs 7–9, Google Health process killed (`devicectl process terminate`): the link stayed up, and the same path ran. 0 drops.
    - Runs 10–11, Ferry killed while streaming, then relaunched: iOS state restoration handed Ferry the connected band ("Relaunched by iOS to restore"), streaming within 0.4 s. 0 drops.
    - Run 1, Google Health force-quit by swipe: no band was connected, so Ferry scanned instead (see the next item). That path never reaches the drop.
  - Not reproduced exactly: a swipe-up force-quit of Ferry followed by auto-connect at launch. AXe could not open the app switcher on the phone, so Ferry was stopped and killed instead, which also avoids the restore path. The 15:04 drop also came 12 s after a simulated termination and restore relaunch, which may have left a session tearing down. Status: one drop in 11 launches; no pattern; no code change.
  - **Ferry's scan path picks any Heart Rate device.** In run 1 nothing was connected, so Ferry scanned for `180D` and connected to the first result: a nearby WHOOP strap. It then streamed and wrote that strap's heart rate to Apple Health for about 4 minutes. Fix chosen: scan for `FD62`, which only the band advertises.
- Can Apple Health writes reasonably avoid double counting if Google Health also writes to Apple Health? Nothing found either way; not researched.
  - Confirmed 2026-12-07: Google Health is a heart rate source in Apple Health on the same iPhone, alongside Ferry. Ferry's per-minute samples appear in Health. Whether the two overlap minute for minute after Google Health syncs is not yet checked. Apple Health's source priority order decides which one its summaries use.
- How long does a fetched key stay valid, and what happens after Google Health rotates it?
- Is the Air protocol stable across firmware? Every finding above is from one or two devices and one firmware family.

## Sources

All accessed 2026-12-05. Dates are the source's own where known.

- https://github.com/ThoreKoritzius/fitbit-air (created 2026-10-14, pushed 2026-11-30): README, doc/research.md, doc/architecture.md, doc/background.md
- https://pub.dev/packages/fitbit_air (v0.4.0)
- https://github.com/octavi42/airbuzz-app (created 2026-11-22, pushed 2026-12-04): README, CLAUDE.md, App/Sources/AirLink.swift, AirLinkDelegates.swift, KeepAlive.swift, App/Resources/Info.plist, Core/ab_session.c
- https://github.com/medpar/pebble (created 2026-10-14, pushed 2026-10-26): README, docs/PROTOCOL.md, docs/RESEARCH.md
- https://github.com/jotx19/fitbit-air-ble-protocol (2026-10-26)
- https://github.com/paceaitian/fitbit-air-notification-bridge (2026-08-11)
- https://github.com/srineere/cuff (2026-11-03)
- https://github.com/AyushSagar16/fitbit-air (2026-08-10)
- https://github.com/Google-Health-API/golden-gate (archived; pinned commit b8a6f25)
- https://9to5google.com/?p=739474 (2026-11-23)
- https://gadgetsandwearables.com/?p=18603353 (2026-11-24)
- https://support.google.com/googlehealth/answer/14236705 (undated)
- https://store.google.com/us/product/google_fitbit_air and https://blog.google/intl/en-au/products/devices-services/introducing-the-all-new-fitbit-air/ (launch May 2026)
- https://developers.google.com/health/about and https://developers.google.com/health/migration (undated, conflicting dates)
- https://developer.apple.com/documentation/corebluetooth/cbcentralmanager/retrieveconnectedperipherals(withservices:)
- https://gadgetbridge.org/gadgets/ and https://gadgetbridge.org/gadgets/generic-support/
- Codeberg issue search for "fitbit": https://codeberg.org/Freeyourgadget/Gadgetbridge/issues?q=fitbit
- https://github.com/benallard/galileo (2023), https://github.com/openyou/libfitbit (archived), https://github.com/mrquincle/fitbit-fatbat (2014), https://github.com/seemoo-lab/fitness-app (2019)
- https://hackaday.com/2017/12/29/34c3-fitbit-sniffing-and-firmware-hacking (2017-12-29)
- https://arxiv.org/abs/1706.09165 (2017-06-28)
- Excerpt only: https://homepages.inf.ed.ac.uk/ppatras/pub/imwut18.pdf (2018), https://nebelwelt.net/files/22CHES.pdf (2022)

### Method

- Built-in WebSearch and WebFetch.
- The `gh` CLI for repository metadata, READMEs and source files.
- The Codeberg public API for the Gadgetbridge issue search, and Apple's documentation JSON for the CoreBluetooth quote.
- No Firecrawl or Parallel tools; no credits spent.
- Nothing in the repository was changed.
