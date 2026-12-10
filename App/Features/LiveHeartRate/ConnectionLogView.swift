import FerryBLE
import SwiftUI

struct ConnectionLogView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var confirmTermination = false

    var body: some View {
        NavigationStack {
            List {
                #if DEBUG
                    Section {
                        Button("Simulate iOS closing Ferry", role: .destructive) {
                            confirmTermination = true
                        }
                    } footer: {
                        Text(
                            "Ends Ferry the way iOS does to free memory. Don't reopen it: "
                                + "if state restoration works, iOS relaunches Ferry in the background "
                                + "and a \"Relaunched by iOS\" entry appears here."
                        )
                    }
                    Section {
                        NavigationLink("GATT survey") { GATTSurveyView() }
                        NavigationLink("Live activity") { LiveActivityView() }
                    }
                #endif

                Section("Events, newest first") {
                    if model.log.events.isEmpty {
                        Text("No events yet").foregroundStyle(.secondary)
                    }
                    ForEach(model.log.events.reversed()) { event in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(event.message)
                            Text(event.date, format: .dateTime.month().day().hour().minute().second())
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
            .navigationTitle("Connection log")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Clear") { model.log.clear() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                }
            }
            #if DEBUG
            .confirmationDialog("Close Ferry now?", isPresented: $confirmTermination, titleVisibility: .visible) {
                Button("Close Ferry", role: .destructive) { model.simulateSystemTermination() }
            } message: {
                Text("Ferry quits immediately. Leave it closed and check back in 2 minutes.")
            }
            #endif
        }
    }
}
