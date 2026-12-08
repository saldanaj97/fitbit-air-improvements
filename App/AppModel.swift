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
    let log = ConnectionLog(url: ConnectionLog.defaultURL())

    @ObservationIgnored private let defaults: UserDefaults
    private static let streamingKey = "streamingEnabled"

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        log.add("Ferry launched")
        monitor.onEvent = { [log] message in log.add(message) }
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

    #if DEBUG
        /// Ends the process the way iOS does when it reclaims memory. Unlike a swipe-up
        /// force quit, this lets Core Bluetooth state restoration relaunch Ferry.
        func simulateSystemTermination() {
            log.add("Simulated iOS terminating Ferry")
            kill(getpid(), SIGKILL)
        }
    #endif

    func disconnect() {
        defaults.set(false, forKey: Self.streamingKey)
        health.flush()
        monitor.stop()
    }
}
