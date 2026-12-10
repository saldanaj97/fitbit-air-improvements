#if DEBUG
    import FerryLink
    import SwiftUI

    /// Debug-only: runs one read-only session on the band's private channel and shows the
    /// decoded `/liveactivity` snapshot. Each step is also written to the connection log.
    struct LiveActivityView: View {
        @Environment(AppModel.self) private var model

        private var session: BandSession { model.session }

        var body: some View {
            List {
                Section {
                    Button("Read live activity") { session.start() }
                        .disabled(session.isRunning)
                        .accessibilityIdentifier("readLiveActivity")
                    LabeledContent("Status", value: status)
                        .accessibilityIdentifier("liveActivityStatus")
                } footer: {
                    Text(
                        "Opens Ferry's own encrypted session with the band, reads GET /liveactivity once, "
                            + "then hands the channel back to Google Health. Read-only. "
                            + "Needs the band keys, loaded with scripts/load-band-keys."
                    )
                }

                if let identity = session.identity {
                    Section("Band identity") {
                        LabeledContent("Key", value: session.matchedSlot?.name ?? "matches neither")
                        LabeledContent("Expiry (raw)", value: identity.expiryHex)
                        LabeledContent("Expiry if Unix seconds") {
                            Text(identity.expiryIfUnixSeconds, format: .dateTime.year().month().day())
                        }
                    }
                }

                if let activity = session.activity {
                    Section("Live activity") {
                        ForEach(LiveActivity.Field.allCases, id: \.self) { field in
                            LabeledContent(field.name, value: activity[field].map(String.init) ?? "absent")
                        }
                    }
                }
            }
            .navigationTitle("Live activity")
            .navigationBarTitleDisplayMode(.inline)
        }

        private var status: String {
            switch session.phase {
            case .idle: "Not run yet"
            case .connecting: "Connecting…"
            case .holding: "Waiting for a quiet channel…"
            case let .handshake(attempt): "Handshake, attempt \(attempt)…"
            case .reading: "Reading…"
            case .handoff: "Handing the channel back…"
            case .observing: "Listening for Google Health…"
            case let .finished(outcome):
                switch outcome {
                case .read: "Done: read"
                case .noKeys: "No band keys on this device"
                case .keysRejected: "Band rejected both stored keys"
                case let .failed(reason): "Failed: \(reason)"
                }
            }
        }
    }
#endif
