# fitbit-air-improvements

Exploratory project: sync Fitbit Air data directly to Apple Health (HealthKit) over BLE on iOS, bypassing the companion app.
The app is called Ferry. Early prototype; see README.md for goals, milestones, structure and build steps.

## Standing rules

- Never commit raw BLE captures, device serials, MAC addresses or personal health data. Redact them in docs.
- Keep protocol findings in `docs/research-notes.md`.
- Swift code uses Core Bluetooth and HealthKit.
- Use Conventional Commits.
- Use feature branches and pull requests once code exists.
