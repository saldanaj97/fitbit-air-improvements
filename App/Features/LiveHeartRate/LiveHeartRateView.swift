import FerryBLE
import SwiftUI

struct LiveHeartRateView: View {
    @State private var monitor = HeartRateMonitor()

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
                    isRunning ? monitor.stop() : monitor.start()
                }
                .buttonStyle(.borderedProminent)
            }
            .padding()
            .navigationTitle("Ferry")
        }
    }

    private var isRunning: Bool {
        switch monitor.state {
        case .idle, .failed, .bluetoothUnavailable: false
        default: true
        }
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
}
