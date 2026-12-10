# Ferry

Ferry is an exploratory iOS app to find out whether a native iOS app can read data from a Fitbit Air directly over Bluetooth Low Energy (BLE) and write it to Apple Health (HealthKit), without waiting on the Google Health app's sync.

## Status

Early prototype. Phase 1 streams live heart rate from the band's standard Bluetooth Heart Rate Service (0x180D), which works while "Share heart rate" is on in Google Health. Phase 2 writes one averaged heart rate sample per minute to Apple Health. There is no commitment to build a full replacement app. Prior art and protocol notes are in [docs/research-notes.md](docs/research-notes.md).

## Goals

- Find out whether direct BLE communication with a Fitbit Air is feasible from iOS.
- Retrieve and validate live sensor readings, then look at historical data.
- Prototype writing that data to Apple Health.
- Learn BLE, protocol reverse engineering, binary data analysis and native iOS development along the way.

## Approach

1. Survey existing Fitbit Air BLE research and open-source implementations.
2. Establish direct communication with the device and study the protocol, live readings first, then historical data.
3. Prototype a Swift app using Core Bluetooth and HealthKit.
4. Evaluate background sync, timestamp handling and duplicate prevention.

## Milestones

- [x] 1. Retrieve and validate one live sensor reading directly from the wearable (live heart rate over 0x180D, 2026-12-07)
- [x] 2. Document the device's GATT services and the observed protocol (first-hand GATT survey on iOS, 2026-12-09; see docs/research-notes.md)
- [ ] 3. Access historical data
- [x] 4. Write readings to HealthKit (per-minute heart rate, verified in the Health app 2026-12-07)
- [ ] 5. Evaluate background sync, timestamps and duplicate prevention
  - [x] Background streaming and per-minute saving with the phone locked (verified 2026-12-07: 10 consecutive minutes, no gaps)
  - [x] Recovery after iOS terminates the app (state restoration: relaunched in the background and resumed per-minute saving, verified 2026-12-08)
  - [x] Recovery after Bluetooth is turned off and back on (reconnected without reopening the app; Health gap only while off, verified 2026-12-08)
  - [ ] Recovery after the band goes out of range and comes back
  - [ ] Overlap with Google Health's own heart rate writes

## Open questions

- Can historical data be accessed directly?
- How do authentication and pairing work?
- Can this coexist with the official companion app?
- Can iOS background sync be made reliable?

## Stack

Swift 6 (strict concurrency), SwiftUI, Core Bluetooth, and later HealthKit and SwiftData, targeting iOS 27. The Xcode project is generated with [XcodeGen](https://github.com/yonaskolb/XcodeGen).

## Project structure

```
project.yml              XcodeGen spec (the .xcodeproj is generated, not committed)
App/                     SwiftUI app target
  Features/LiveHeartRate/
  Features/LiveActivity/ Debug-only screen for the band's private channel
Packages/FerryKit/       Local Swift package with the app's logic
  Sources/FerryBLE/      Band discovery, connection, heart-rate parser
  Sources/FerryHealth/   Per-minute averaging, the on-disk write queue and Apple Health sync
  Sources/GoldenGateCore/ Vendored Golden Gate + Mbed TLS and a read-only C bridge (see THIRD_PARTY.md)
  Sources/FerryLink/     Band keys, the DTLS session and the /liveactivity decoder
  Tests/
Configs/                 Shared xcconfig; Local.xcconfig (gitignored) holds your signing team
scripts/check            All local checks (format, lint, tests, build)
scripts/vendor-golden-gate  Re-creates the vendored Golden Gate and Mbed TLS sources
scripts/load-band-keys   Copies the band keys from 1Password into a Debug build on a phone
scripts/e2e-liveactivity Runs the live activity session on a phone and writes docs/e2e/
.githooks/pre-push       Runs scripts/check before a push
docs/                    Research notes
```

## Build

1. `brew install xcodegen`
2. Create `Configs/Local.xcconfig` containing `DEVELOPMENT_TEAM = <your team ID>`.
3. `xcodegen generate`, then open `Ferry.xcodeproj` and run on a device (Bluetooth does not work in the simulator).
4. Package tests: `cd Packages/FerryKit && swift test`.

## Checks

Everything runs locally; there is no hosted CI.

- `scripts/check` runs SwiftFormat (lint mode), SwiftLint (strict), the package tests and a Simulator build of the app. `scripts/check --fix` applies formatting first.
- `git config core.hooksPath .githooks` makes `scripts/check` run before every push. Skip it once with `git push --no-verify`.
- Tools: `brew install swiftformat swiftlint xcodegen`.

## Disclaimer

This is an independent hobby and research project. It is not affiliated with or endorsed by Google or Fitbit. All trademarks belong to their respective owners. It is intended for interoperability with the author's own device. Use at your own risk.

## License

[MIT](LICENSE)
