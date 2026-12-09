#if DEBUG
    import FerryBLE
    import SwiftUI

    /// Debug-only: lists the band's GATT services for docs/research-notes.md.
    struct GATTSurveyView: View {
        @State private var survey = GATTSurvey()

        var body: some View {
            List {
                Section {
                    Button("Run survey") { survey.start() }
                        .disabled(survey.isRunning)
                } footer: {
                    Text(
                        "Read-only: lists every service and characteristic, reads only model and firmware "
                            + "fields and link status, and never touches the Golden Gate channel. "
                            + "Serial number and system ID are not read."
                    )
                }

                switch survey.state {
                case .idle:
                    EmptyView()
                case let .running(step):
                    Section { Label(step, systemImage: "hourglass") }
                case let .failed(message):
                    Section { Text(message).foregroundStyle(.red) }
                case let .finished(report):
                    Section {
                        ShareLink(item: report.markdown()) { Label("Share report", systemImage: "square.and.arrow.up") }
                        Text(report.markdown())
                            .font(.caption.monospaced())
                            .textSelection(.enabled)
                    }
                }
            }
            .navigationTitle("GATT survey")
            .navigationBarTitleDisplayMode(.inline)
        }
    }
#endif
