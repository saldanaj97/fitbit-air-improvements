@preconcurrency import CoreBluetooth
import Foundation
import Observation

/// Lists every GATT service and characteristic the band exposes, for documentation.
///
/// It is strictly passive: it discovers everything but reads only the characteristics
/// `GATTSurveyPolicy` allows, and never writes or subscribes. In particular it leaves the
/// Golden Gate tracker channel alone, because a third-party session there disrupts
/// Google Health.
///
/// It uses its own central manager, so its `CBPeripheral` and delegate are separate from
/// `HeartRateMonitor`'s and a running heart rate stream is not touched.
@MainActor
@Observable
public final class GATTSurvey: NSObject {
    public enum State: Equatable, Sendable {
        case idle
        case running(String)
        case finished(GATTSurveyReport)
        case failed(String)
    }

    public private(set) var state: State = .idle

    @ObservationIgnored private var central: CBCentralManager?
    @ObservationIgnored private var peripheral: CBPeripheral?
    @ObservationIgnored private var discovery: GATTSurveyReport.Discovery = .alreadyConnected
    @ObservationIgnored private var pendingServices = 0
    @ObservationIgnored private var pendingReads = 0
    @ObservationIgnored private var values: [CBUUID: GATTSurveyReport.Value] = [:]
    @ObservationIgnored private var run = 0
    private let timeout: Duration

    public init(timeout: Duration = .seconds(20)) {
        self.timeout = timeout
        super.init()
    }

    public var isRunning: Bool {
        if case .running = state { return true }
        return false
    }

    public func start() {
        guard !isRunning else { return }
        reset()
        run += 1
        state = .running("Waiting for Bluetooth")
        if let central, central.state == .poweredOn {
            findBand()
        } else if central == nil {
            central = CBCentralManager(delegate: self, queue: .main)
        }
        let thisRun = run
        Task { [weak self, timeout] in
            try? await Task.sleep(for: timeout)
            guard let self, run == thisRun, isRunning else { return }
            if peripheral?.services != nil {
                finish(isComplete: false)
            } else {
                fail("Timed out. Is the band nearby and \"Share heart rate\" on in Google Health?")
            }
        }
    }

    private func reset() {
        if let peripheral { central?.cancelPeripheralConnection(peripheral) }
        central?.stopScan()
        peripheral = nil
        discovery = .alreadyConnected
        pendingServices = 0
        pendingReads = 0
        values = [:]
    }

    private func findBand() {
        guard let central else { return }
        if let band = central.retrieveConnectedPeripherals(withServices: BandUUIDs.bandServices).first {
            discovery = .alreadyConnected
            connect(band)
        } else {
            state = .running("Scanning for the band")
            central.scanForPeripherals(withServices: [BandUUIDs.advertisedService])
        }
    }

    private func connect(_ band: CBPeripheral) {
        central?.stopScan()
        peripheral = band
        band.delegate = self
        state = .running("Connecting to \(band.name ?? "the band")")
        central?.connect(band)
    }

    private func characteristicsDiscovered(for service: CBService) {
        for characteristic in service.characteristics ?? [] {
            let uuid = characteristic.uuid.uuidString
            values[characteristic.uuid] = GATTSurveyPolicy.initialValue(for: uuid)
            if GATTSurveyPolicy.shouldRead(uuid), characteristic.properties.contains(.read) {
                pendingReads += 1
                peripheral?.readValue(for: characteristic)
            }
        }
        pendingServices -= 1
        finishIfDone()
    }

    private func finishIfDone() {
        if pendingServices == 0, pendingReads == 0 { finish(isComplete: true) }
    }

    private func finish(isComplete: Bool) {
        guard isRunning, let peripheral else { return }
        let services = (peripheral.services ?? []).map { service in
            GATTSurveyReport.Service(
                uuid: service.uuid.uuidString,
                isPrimary: service.isPrimary,
                characteristics: (service.characteristics ?? []).map { characteristic in
                    GATTSurveyReport.Characteristic(
                        uuid: characteristic.uuid.uuidString,
                        properties: GATTSurveyPolicy.propertyNames(characteristic.properties.rawValue),
                        value: values[characteristic.uuid] ?? .notRead
                    )
                }
            )
        }
        state = .finished(GATTSurveyReport(
            date: .now,
            bandName: peripheral.name ?? "Band",
            discovery: discovery,
            services: services,
            isComplete: isComplete
        ))
        // Drops only this manager's claim; the link stays up while Google Health or
        // HeartRateMonitor still uses it.
        central?.cancelPeripheralConnection(peripheral)
        self.peripheral = nil
    }

    private func fail(_ message: String) {
        reset()
        state = .failed(message)
    }
}

extension GATTSurvey: CBCentralManagerDelegate {
    public nonisolated func centralManagerDidUpdateState(_ central: CBCentralManager) {
        let state = central.state
        MainActor.assumeIsolated {
            guard isRunning else { return }
            switch state {
            case .poweredOn: if peripheral == nil { findBand() }
            case .poweredOff: fail("Bluetooth is off")
            case .unauthorized: fail("Bluetooth permission denied")
            case .unsupported: fail("Bluetooth LE unsupported")
            default: break
            }
        }
    }

    public nonisolated func centralManager(
        _ central: CBCentralManager,
        didDiscover peripheral: CBPeripheral,
        advertisementData: [String: Any],
        rssi RSSI: NSNumber
    ) {
        // Only the advertised service UUIDs are kept: manufacturer data can identify the unit.
        let advertised = (advertisementData[CBAdvertisementDataServiceUUIDsKey] as? [CBUUID] ?? [])
            + (advertisementData[CBAdvertisementDataOverflowServiceUUIDsKey] as? [CBUUID] ?? [])
        let uuids = advertised.map(\.uuidString)
        MainActor.assumeIsolated {
            guard isRunning, self.peripheral == nil else { return }
            discovery = .scan(advertisedServices: uuids)
            connect(peripheral)
        }
    }

    public nonisolated func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        MainActor.assumeIsolated {
            guard isRunning else { return }
            state = .running("Discovering services")
            peripheral.discoverServices(nil)
        }
    }

    public nonisolated func centralManager(
        _ central: CBCentralManager,
        didFailToConnect peripheral: CBPeripheral,
        error: Error?
    ) {
        let message = error?.localizedDescription ?? "unknown error"
        MainActor.assumeIsolated {
            if isRunning, peripheral === self.peripheral { fail("Connection failed: \(message)") }
        }
    }

    public nonisolated func centralManager(
        _ central: CBCentralManager,
        didDisconnectPeripheral peripheral: CBPeripheral,
        error: Error?
    ) {
        let message = error?.localizedDescription ?? "no error"
        MainActor.assumeIsolated {
            // A late callback for a connection an earlier run cancelled is not this run's failure.
            if isRunning, peripheral === self.peripheral { fail("Disconnected during the survey (\(message))") }
        }
    }
}

extension GATTSurvey: CBPeripheralDelegate {
    public nonisolated func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        let message = error?.localizedDescription
        MainActor.assumeIsolated {
            guard isRunning else { return }
            if let message { return fail("Service discovery failed: \(message)") }
            let services = peripheral.services ?? []
            state = .running("Discovering characteristics of \(services.count) services")
            pendingServices = services.count
            for service in services {
                peripheral.discoverCharacteristics(nil, for: service)
            }
            finishIfDone()
        }
    }

    public nonisolated func peripheral(
        _ peripheral: CBPeripheral,
        didDiscoverCharacteristicsFor service: CBService,
        error: Error?
    ) {
        MainActor.assumeIsolated {
            guard isRunning else { return }
            characteristicsDiscovered(for: service)
        }
    }

    public nonisolated func peripheral(
        _ peripheral: CBPeripheral,
        didUpdateValueFor characteristic: CBCharacteristic,
        error: Error?
    ) {
        let uuid = characteristic.uuid
        let data = characteristic.value
        let message = error?.localizedDescription
        MainActor.assumeIsolated {
            guard isRunning else { return }
            if let message {
                values[uuid] = .readFailed(message)
            } else if let data {
                values[uuid] = GATTSurveyPolicy.value(for: uuid.uuidString, data: data)
            }
            pendingReads -= 1
            finishIfDone()
        }
    }
}
