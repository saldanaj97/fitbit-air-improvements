import FerryBLE
import FerryHealth
import Foundation
import Observation

/// Owns the long-lived pieces so they exist from launch, including when iOS relaunches
/// Ferry in the background to restore its Bluetooth connection.
@MainActor
@Observable
final class AppModel {
    let monitor = HeartRateMonitor(restoreIdentifier: "dev.juansaldana.ferry.central")
    let health = HealthSync()

    @ObservationIgnored private let defaults: UserDefaults
    private static let streamingKey = "streamingEnabled"

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        monitor.onMeasurement = { [health] measurement, date in
            health.record(bpm: measurement.beatsPerMinute, at: date)
        }
        // Reconnect at every launch if the user left streaming on. This also recreates the
        // central manager with its restore identifier, which state restoration requires.
        if defaults.bool(forKey: Self.streamingKey) { monitor.start() }
    }

    func connect() {
        defaults.set(true, forKey: Self.streamingKey)
        monitor.start()
    }

    func disconnect() {
        defaults.set(false, forKey: Self.streamingKey)
        health.flush()
        monitor.stop()
    }
}
