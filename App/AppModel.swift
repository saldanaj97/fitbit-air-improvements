import FerryBLE
import FerryHealth
import FerryLink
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
    /// One short, read-only session on the band's private channel (debug UI only for now).
    let session = BandSession()

    @ObservationIgnored private let defaults: UserDefaults
    private static let streamingKey = "streamingEnabled"

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        log.add("Ferry launched")
        monitor.onEvent = { [log] message in log.add(message) }
        session.onEvent = { [log] message in log.add(message) }
        #if DEBUG
            importBandKeys()
        #endif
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
        /// Moves band keys copied from the Mac by scripts/load-band-keys into the keychain.
        /// Logs only the outcome, never the keys.
        private func importBandKeys() {
            switch BandKeys.importPendingFile() {
            case .noFile: break
            case .imported: log.add("Band keys imported into the keychain; import file deleted")
            case .invalidFile: log.add("Band key import file was invalid; deleted")
            case let .keychainFailed(status): log.add("Band key import failed (keychain \(status)); file deleted")
            }
        }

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
