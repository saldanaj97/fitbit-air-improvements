@preconcurrency import CoreBluetooth
import Foundation
import Observation

/// Finds the band and streams standard heart rate notifications (0x180D / 0x2A37).
///
/// Uses `retrieveConnectedPeripherals` first, so a band that Google Health already
/// holds a connection to is reused without scanning or re-pairing.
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

    public private(set) var state: State = .idle
    public private(set) var latest: HeartRateMeasurement?
    public private(set) var latestAt: Date?
    public private(set) var sampleCount = 0

    @ObservationIgnored private var central: CBCentralManager?
    @ObservationIgnored private var peripheral: CBPeripheral?
    @ObservationIgnored private var wantsStart = false

    override public init() {
        super.init()
    }

    public func start() {
        wantsStart = true
        if let central {
            if central.state == .poweredOn { findBand() }
        } else {
            // Main queue, so delegate callbacks arrive on the main actor.
            central = CBCentralManager(delegate: self, queue: .main)
        }
    }

    public func stop() {
        wantsStart = false
        central?.stopScan()
        if let peripheral { central?.cancelPeripheralConnection(peripheral) }
        peripheral = nil
        state = .idle
    }

    private func findBand() {
        guard let central else { return }
        let connected = central.retrieveConnectedPeripherals(withServices: BandUUIDs.bandServices)
        if let band = connected.first {
            connect(band)
        } else {
            state = .searching
            central.scanForPeripherals(withServices: [BandUUIDs.heartRateService])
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
            latest = try HeartRateMeasurement(data: value)
            latestAt = .now
            sampleCount += 1
            if let peripheral { state = .streaming(name: peripheral.name ?? "Band") }
        } catch {
            state = .failed("Could not decode heart rate: \(error)")
        }
    }
}

extension HeartRateMonitor: CBCentralManagerDelegate {
    nonisolated public func centralManagerDidUpdateState(_ central: CBCentralManager) {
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

    nonisolated public func centralManager(
        _ central: CBCentralManager,
        didDiscover peripheral: CBPeripheral,
        advertisementData: [String: Any],
        rssi RSSI: NSNumber
    ) {
        MainActor.assumeIsolated { connect(peripheral) }
    }

    nonisolated public func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        MainActor.assumeIsolated {
            state = .connected(name: peripheral.name ?? "Band")
            peripheral.discoverServices([BandUUIDs.heartRateService])
        }
    }

    nonisolated public func centralManager(
        _ central: CBCentralManager,
        didFailToConnect peripheral: CBPeripheral,
        error: Error?
    ) {
        let message = error?.localizedDescription ?? "unknown error"
        MainActor.assumeIsolated { state = .failed("Connection failed: \(message)") }
    }

    nonisolated public func centralManager(
        _ central: CBCentralManager,
        didDisconnectPeripheral peripheral: CBPeripheral,
        error: Error?
    ) {
        MainActor.assumeIsolated {
            self.peripheral = nil
            // Reconnect while the user still wants a stream.
            if wantsStart { findBand() } else { state = .idle }
        }
    }
}

extension HeartRateMonitor: CBPeripheralDelegate {
    nonisolated public func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        MainActor.assumeIsolated {
            guard let service = peripheral.services?.first(where: { $0.uuid == BandUUIDs.heartRateService }) else {
                state = .failed("Band exposes no Heart Rate Service. Is \"Share heart rate\" on in Google Health?")
                return
            }
            peripheral.discoverCharacteristics([BandUUIDs.heartRateMeasurement], for: service)
        }
    }

    nonisolated public func peripheral(
        _ peripheral: CBPeripheral,
        didDiscoverCharacteristicsFor service: CBService,
        error: Error?
    ) {
        MainActor.assumeIsolated {
            guard let measurement = service.characteristics?.first(where: { $0.uuid == BandUUIDs.heartRateMeasurement }) else {
                state = .failed("Heart Rate Service has no measurement characteristic")
                return
            }
            peripheral.setNotifyValue(true, for: measurement)
        }
    }

    nonisolated public func peripheral(
        _ peripheral: CBPeripheral,
        didUpdateValueFor characteristic: CBCharacteristic,
        error: Error?
    ) {
        guard characteristic.uuid == BandUUIDs.heartRateMeasurement, let value = characteristic.value else { return }
        MainActor.assumeIsolated { handle(value) }
    }
}
