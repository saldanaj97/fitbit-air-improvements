# fitbit-air-improvements

Exploratory project: sync Fitbit Air data directly to Apple Health (HealthKit) over BLE on iOS, bypassing the companion app.
The app is called Ferry. Early prototype; see README.md for goals, milestones, structure and build steps.

## Standing rules

- Never commit raw BLE captures, device serials, MAC addresses or personal health data. Redact them in docs.
- Keep protocol findings in `docs/research-notes.md`.
- Swift code uses Core Bluetooth and HealthKit.
- Use Conventional Commits.
- Run `scripts/check` before pushing; it must pass. There is no hosted CI, so this is the only gate.
- Keep logic in `Packages/FerryKit` with tests; the app target holds only UI and wiring.
- Use feature branches and pull requests once code exists.
