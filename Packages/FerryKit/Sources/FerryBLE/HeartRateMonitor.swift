@preconcurrency import CoreBluetooth
import Foundation
import Observation

/// Finds the band and streams standard heart rate notifications (0x180D / 0x2A37).
///
/// Uses `retrieveConnectedPeripherals` first, so a band that Google Health already
/// holds a connection to is reused without scanning or re-pairing.
///
/// With a restore identifier and the `bluetooth-central` background mode, iOS keeps
/// delivering notifications in the background and relaunches the app to restore the
/// connection if it was terminated for memory.
///
/// Whatever path finds a peripheral (state restoration, already connected, or scan), Ferry
/// confirms it exposes the band's tracker service before subscribing to heart rate, and
/// disconnects from anything else.
@MainActor
@Observable
public final class HeartRateMonitor: NSObject {
    public enum State: Equatable, Sendable {
        case idle
        case bluetoothUnavailable(String)
        case searching
        case connecting(name: String)
        case connected(name: String)
        case streaming(name: String)
        case failed(String)
    }

    public private(set) var state: State = .idle {
        didSet {
            // Streaming re-sets the state on every sample; log only real changes.
            if state != oldValue { onEvent?(Self.describe(state)) }
        }
    }

    public private(set) var latest: HeartRateMeasurement?
    public private(set) var latestAt: Date?
    public private(set) var sampleCount = 0

    /// Called with a short description of each connection event, for the connection log.
    @ObservationIgnored public var onEvent: (@MainActor (String) -> Void)?

    /// Called on the main actor for every decoded reading, including in the background.
    @ObservationIgnored public var onMeasurement: (@MainActor (HeartRateMeasurement, Date) -> Void)?

    @ObservationIgnored private let restoreIdentifier: String?
    @ObservationIgnored private var central: CBCentralManager?
    @ObservationIgnored private var peripheral: CBPeripheral?
    @ObservationIgnored private var wantsStart = false
    /// Peripherals that turned out not to be the band, skipped until `stop()`.
    @ObservationIgnored private var rejected: Set<UUID> = []
    /// The peripheral whose tracker service was confirmed. Readings from anything else are
    /// dropped: a restored peripheral can still have notifications on from the last launch.
    @ObservationIgnored private var confirmed: UUID?

    /// Shown until the tracker service confirms the band. Another device's name can embed
    /// its serial number, and connection states go to the connection log.
    private static let unconfirmedName = "Band"

    public init(restoreIdentifier: String? = nil) {
        self.restoreIdentifier = restoreIdentifier
        super.init()
    }

    public func start() {
        wantsStart = true
        if let central {
            if central.state == .poweredOn { findBand() }
        } else {
            // Main queue, so delegate callbacks arrive on the main actor.
            var options: [String: Any] = [:]
            if let restoreIdentifier { options[CBCentralManagerOptionRestoreIdentifierKey] = restoreIdentifier }
            central = CBCentralManager(delegate: self, queue: .main, options: options)
        }
    }

    public func stop() {
        wantsStart = false
        rejected = []
        confirmed = nil
        central?.stopScan()
        if let peripheral { central?.cancelPeripheralConnection(peripheral) }
        peripheral = nil
        state = .idle
    }

    static func describe(_ state: State) -> String {
        switch state {
        case .idle: "Stopped"
        case let .bluetoothUnavailable(reason): reason
        case .searching: "Searching for the band"
        case let .connecting(name): "Connecting to \(name)"
        case let .connected(name): "Connected to \(name)"
        case let .streaming(name): "Streaming from \(name)"
        case let .failed(message): message
        }
    }

    private func findBand() {
        guard let central else { return }
        if let peripheral {
            // Restored by iOS, or reconnecting to the band we already had.
            resume(peripheral)
            return
        }
        let connected = central.retrieveConnectedPeripherals(withServices: BandUUIDs.bandServices)
        if let band = connected.first(where: { !rejected.contains($0.identifier) }) {
            onEvent?("Found the band already connected (by Google Health or iOS)")
            connect(band)
        } else {
            state = .searching
            central.scanForPeripherals(withServices: [BandUUIDs.advertisedService])
        }
    }

    private func resume(_ band: CBPeripheral) {
        band.delegate = self
        if band.state == .connected {
            state = .connected(name: Self.unconfirmedName)
            verify(band)
        } else {
            connect(band)
        }
    }

    private func connect(_ band: CBPeripheral) {
        central?.stopScan()
        peripheral = band
        band.delegate = self
        state = .connecting(name: Self.unconfirmedName)
        central?.connect(band)
    }

    /// Discovers the tracker service alongside Heart Rate, to confirm the peripheral is the
    /// band. Discovery only: nothing on the tracker service is read, written or subscribed to.
    private func verify(_ band: CBPeripheral) {
        confirmed = nil
        band.discoverServices([BandUUIDs.heartRateService, BandUUIDs.trackerService])
    }

    /// Drops a peripheral that is not the band and goes back to looking for the band.
    private func reject(_ other: CBPeripheral) {
        // Never log the name: other devices' names can embed a serial number.
        onEvent?("Not the band (<no name>), disconnecting")
        rejected.insert(other.identifier)
        // Clear first, so the disconnect callback doesn't reconnect to it.
        if peripheral?.identifier == other.identifier { peripheral = nil }
        central?.cancelPeripheralConnection(other)
        if wantsStart { findBand() }
    }

    private func handle(_ value: Data) {
        do {
            let measurement = try HeartRateMeasurement(data: value)
            let now = Date.now
            latest = measurement
            latestAt = now
            sampleCount += 1
            onMeasurement?(measurement, now)
            if let peripheral { state = .streaming(name: peripheral.name ?? "Band") }
        } catch {
            state = .failed("Could not decode heart rate: \(error)")
        }
    }
}

extension HeartRateMonitor: CBCentralManagerDelegate {
    public nonisolated func centralManager(_ central: CBCentralManager, willRestoreState dict: [String: Any]) {
        // Safe: the central's queue is the main queue, so this callback already runs there.
        nonisolated(unsafe) let restored = (dict[CBCentralManagerRestoredStatePeripheralsKey] as? [CBPeripheral])?.first
        MainActor.assumeIsolated {
            // iOS relaunched the app for a connection it was keeping for us; pick it back up
            // once Bluetooth reports powered on.
            wantsStart = true
            onEvent?(
                restored == nil
                    ? "Relaunched by iOS to resume the search for the band"
                    : "Relaunched by iOS to restore the band connection"
            )
            if let restored {
                peripheral = restored
                restored.delegate = self
            }
        }
    }

    public nonisolated func centralManagerDidUpdateState(_ central: CBCentralManager) {
        let state = central.state
        MainActor.assumeIsolated {
            switch state {
            case .poweredOn: if wantsStart { findBand() }
            case .unauthorized: self.state = .bluetoothUnavailable("Bluetooth permission denied")
            case .poweredOff: self.state = .bluetoothUnavailable("Bluetooth is off")
            case .unsupported: self.state = .bluetoothUnavailable("Bluetooth LE unsupported")
            default: self.state = .bluetoothUnavailable("Bluetooth not ready")
            }
        }
    }

    public nonisolated func centralManager(
        _ central: CBCentralManager,
        didDiscover peripheral: CBPeripheral,
        advertisementData: [String: Any],
        rssi RSSI: NSNumber
    ) {
        MainActor.assumeIsolated {
            guard !rejected.contains(peripheral.identifier) else { return }
            onEvent?("Found the band by scanning")
            connect(peripheral)
        }
    }

    public nonisolated func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        MainActor.assumeIsolated {
            state = .connected(name: Self.unconfirmedName)
            verify(peripheral)
        }
    }

    public nonisolated func centralManager(
        _ central: CBCentralManager,
        didFailToConnect peripheral: CBPeripheral,
        error: Error?
    ) {
        let message = error?.localizedDescription ?? "unknown error"
        MainActor.assumeIsolated {
            self.peripheral = nil
            guard wantsStart else {
                state = .failed("Connection failed: \(message)")
                return
            }
            // Back off instead of retrying in a tight loop, then look for the band afresh.
            state = .failed("Connection failed: \(message). Retrying in 5 seconds…")
            Task { [weak self] in
                try? await Task.sleep(for: .seconds(5))
                guard let self, wantsStart, self.peripheral == nil else { return }
                findBand()
            }
        }
    }

    public nonisolated func centralManager(
        _ central: CBCentralManager,
        didDisconnectPeripheral peripheral: CBPeripheral,
        error: Error?
    ) {
        let reason = error?.localizedDescription ?? "no error"
        MainActor.assumeIsolated {
            // A peripheral Ferry rejected, or one it has already let go of: nothing to resume.
            guard peripheral.identifier == self.peripheral?.identifier else { return }
            onEvent?("Disconnected (\(reason))")
            if wantsStart {
                // A pending connect never times out, and iOS completes it in the background
                // when the band comes back in range.
                connect(peripheral)
            } else {
                self.peripheral = nil
                state = .idle
            }
        }
    }
}

extension HeartRateMonitor: CBPeripheralDelegate {
    public nonisolated func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        let failure = error?.localizedDescription
        MainActor.assumeIsolated {
            // Late results for a peripheral Ferry has stopped or rejected.
            guard peripheral.identifier == self.peripheral?.identifier else { return }
            // A failed discovery says nothing about identity; don't reject the band over it.
            if let failure {
                state = .failed("Service discovery failed: \(failure)")
                return
            }
            guard let services = peripheral.services else {
                state = .failed("Service discovery returned no services")
                return
            }
            guard services.contains(where: { $0.uuid == BandUUIDs.trackerService }) else {
                reject(peripheral)
                return
            }
            confirmed = peripheral.identifier
            onEvent?("Confirmed the band (tracker service present)")
            guard let service = services.first(where: { $0.uuid == BandUUIDs.heartRateService }) else {
                state = .failed("Band exposes no Heart Rate Service. Is \"Share heart rate\" on in Google Health?")
                return
            }
            peripheral.discoverCharacteristics([BandUUIDs.heartRateMeasurement], for: service)
        }
    }

    public nonisolated func peripheral(
        _ peripheral: CBPeripheral,
        didDiscoverCharacteristicsFor service: CBService,
        error: Error?
    ) {
        MainActor.assumeIsolated {
            guard let measurement = service.characteristics?
                .first(where: { $0.uuid == BandUUIDs.heartRateMeasurement })
            else {
                state = .failed("Heart Rate Service has no measurement characteristic")
                return
            }
            peripheral.setNotifyValue(true, for: measurement)
        }
    }

    public nonisolated func peripheral(
        _ peripheral: CBPeripheral,
        didUpdateValueFor characteristic: CBCharacteristic,
        error: Error?
    ) {
        guard characteristic.uuid == BandUUIDs.heartRateMeasurement, let value = characteristic.value else { return }
        let source = peripheral.identifier
        MainActor.assumeIsolated {
            guard source == confirmed else { return }
            handle(value)
        }
    }
}
