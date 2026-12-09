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
        if let band = connected.first {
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
            state = .connected(name: band.name ?? "Band")
            band.discoverServices([BandUUIDs.heartRateService])
        } else {
            connect(band)
        }
    }

    private func connect(_ band: CBPeripheral) {
        central?.stopScan()
        peripheral = band
        band.delegate = self
        state = .connecting(name: band.name ?? "Band")
        central?.connect(band)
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
            onEvent?("Found the band by scanning")
            connect(peripheral)
        }
    }

    public nonisolated func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        MainActor.assumeIsolated {
            state = .connected(name: peripheral.name ?? "Band")
            peripheral.discoverServices([BandUUIDs.heartRateService])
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
        MainActor.assumeIsolated {
            guard let service = peripheral.services?.first(where: { $0.uuid == BandUUIDs.heartRateService }) else {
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
        MainActor.assumeIsolated { handle(value) }
    }
}
