import FerryBLE
import FerryHealth
import SwiftUI

struct LiveHeartRateView: View {
    @Environment(AppModel.self) private var model
    @Environment(\.scenePhase) private var scenePhase
    @State private var showLog = false

    private var monitor: HeartRateMonitor { model.monitor }
    private var health: HealthSync { model.health }

    var body: some View {
        NavigationStack {
            VStack(spacing: 24) {
                Text(monitor.latest.map { "\($0.beatsPerMinute)" } ?? "--")
                    .font(.system(size: 96, weight: .bold, design: .rounded))
                    .monospacedDigit()
                    .contentTransition(.numericText())
                    .accessibilityLabel(monitor.latest.map { "\($0.beatsPerMinute) beats per minute" } ?? "No reading")
                Text("BPM").font(.headline).foregroundStyle(.secondary)

                Text(statusText)
                    .font(.callout)
                    .multilineTextAlignment(.center)
                    .foregroundStyle(.secondary)

                if let latest = monitor.latest, let at = monitor.latestAt {
                    LabeledContent("Samples", value: "\(monitor.sampleCount)")
                    LabeledContent("Sensor contact", value: String(describing: latest.sensorContact))
                    LabeledContent("Last reading") { Text(at, style: .relative) }
                    if let rr = latest.rrIntervals.last {
                        LabeledContent("RR interval", value: "\(Int(rr * 1000)) ms")
                    }
                }

                Button(isRunning ? "Stop" : "Connect to band") {
                    if isRunning { model.disconnect() } else { model.connect() }
                }
                .buttonStyle(.borderedProminent)

                Divider()

                Toggle("Write to Apple Health", isOn: Binding(
                    get: { health.isOn },
                    set: { on in
                        if on { Task { await health.enable() } } else { health.disable() }
                    }
                ))
                Text(healthText)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding()
            .navigationTitle("Ferry")
            .toolbar {
                Button("Log", systemImage: "list.bullet.rectangle") { showLog = true }
            }
            .sheet(isPresented: $showLog) {
                ConnectionLogView()
            }
            .onChange(of: scenePhase) { _, phase in
                switch phase {
                case .background:
                    health.checkpoint()
                    // Hands the band's channel back instead of holding it in the background.
                    model.session.cancel()
                case .active: health.retryPending()
                default: break
                }
            }
        }
    }

    private var isRunning: Bool {
        switch monitor.state {
        case .idle, .failed, .bluetoothUnavailable: false
        default: true
        }
    }

    private var healthText: String {
        switch health.status {
        case .off: "Off. Readings are shown but not saved."
        case .unavailable: "Apple Health is not available on this device."
        case .denied: "Ferry can't write heart rate. Allow it in Settings > Health > Data Access & Devices > Ferry."
        case let .failed(message): "A write failed: \(message). Ferry will retry."
        case .writing:
            if let last = health.lastWritten {
                "Saved \(health.minutesWritten) minute(s) this session. "
                    + "Last: \(Int(last.averageBPM.rounded())) BPM avg of \(last.readingCount) readings.\(pendingText)"
            } else {
                "On. Saves one averaged reading per minute."
            }
        }
    }

    private var pendingText: String {
        health.pendingCount > 0 ? " \(health.pendingCount) waiting." : ""
    }

    private var statusText: String {
        switch monitor.state {
        case .idle: "Not connected"
        case let .bluetoothUnavailable(reason): reason
        case .searching: "Looking for your band…"
        case let .connecting(name): "Connecting to \(name)…"
        case let .connected(name): "Connected to \(name). Waiting for heart rate…"
        case let .streaming(name): "Live from \(name)"
        case let .failed(message): message
        }
    }
}

#Preview {
    LiveHeartRateView()
        .environment(AppModel())
}
