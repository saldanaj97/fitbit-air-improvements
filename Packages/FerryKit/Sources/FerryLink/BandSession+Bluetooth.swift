@preconcurrency import CoreBluetooth
import FerryBLE
import Foundation
import GoldenGateCore

extension BandSession: CBCentralManagerDelegate {
    public nonisolated func centralManagerDidUpdateState(_ central: CBCentralManager) {
        let state = central.state
        MainActor.assumeIsolated {
            guard isRunning else { return }
            if state == .poweredOn {
                findBand()
            } else if state != .unknown, state != .resetting {
                log(phase == .handoff ? "Bluetooth unavailable; handoff cut short" : "Bluetooth unavailable")
                finish(pendingOutcome ?? .failed("Bluetooth unavailable"))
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
            guard phase == .connecting, self.peripheral == nil else { return }
            log("Found the band by scanning")
            connect(peripheral)
        }
    }

    public nonisolated func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        MainActor.assumeIsolated {
            guard phase == .connecting, peripheral == self.peripheral else { return }
            peripheral.discoverServices(BandUUIDs.bandServices)
        }
    }

    public nonisolated func centralManager(
        _ central: CBCentralManager,
        didFailToConnect peripheral: CBPeripheral,
        error: Error?
    ) {
        MainActor.assumeIsolated {
            guard peripheral == self.peripheral, isRunning else { return }
            log("Could not connect to the band")
            finish(.failed("Could not connect to the band"))
        }
    }

    public nonisolated func centralManager(
        _ central: CBCentralManager,
        didDisconnectPeripheral peripheral: CBPeripheral,
        error: Error?
    ) {
        MainActor.assumeIsolated {
            guard peripheral == self.peripheral, isRunning else { return }
            // The link is gone, so there is no channel to hand back.
            log(phase == .handoff ? "Band disconnected; handoff cut short" : "Band disconnected during the session")
            finish(pendingOutcome ?? .failed("Band disconnected"))
        }
    }
}

extension BandSession: CBPeripheralDelegate {
    public nonisolated func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        MainActor.assumeIsolated {
            guard phase == .connecting, peripheral == self.peripheral else { return }
            guard error == nil,
                  let service = peripheral.services?.first(where: { BandUUIDs.bandServices.contains($0.uuid) })
            else {
                log("Tracker service not found")
                finish(.failed("Tracker service not found"))
                return
            }
            peripheral.discoverCharacteristics([BandUUIDs.trackerToBand, BandUUIDs.trackerFromBand], for: service)
        }
    }

    public nonisolated func peripheral(
        _ peripheral: CBPeripheral,
        didDiscoverCharacteristicsFor service: CBService,
        error: Error?
    ) {
        MainActor.assumeIsolated {
            guard phase == .connecting, peripheral == self.peripheral else { return }
            let characteristics = service.characteristics ?? []
            guard error == nil,
                  let toBand = characteristics.first(where: { $0.uuid == BandUUIDs.trackerToBand }),
                  let fromBand = characteristics.first(where: { $0.uuid == BandUUIDs.trackerFromBand })
            else {
                log("Tracker characteristics not found")
                finish(.failed("Tracker characteristics not found"))
                return
            }
            self.toBand = toBand
            self.fromBand = fromBand
            peripheral.setNotifyValue(true, for: fromBand)
        }
    }

    public nonisolated func peripheral(
        _ peripheral: CBPeripheral,
        didUpdateNotificationStateFor characteristic: CBCharacteristic,
        error: Error?
    ) {
        MainActor.assumeIsolated {
            guard phase == .connecting, peripheral == self.peripheral,
                  characteristic.uuid == BandUUIDs.trackerFromBand
            else { return }
            guard error == nil, characteristic.isNotifying else {
                log("Could not subscribe to the tracker channel")
                finish(.failed("Could not subscribe to the tracker channel"))
                return
            }
            log("Listening on the tracker channel")
            beginHold()
        }
    }

    public nonisolated func peripheral(
        _ peripheral: CBPeripheral,
        didUpdateValueFor characteristic: CBCharacteristic,
        error: Error?
    ) {
        guard characteristic.uuid == BandUUIDs.trackerFromBand, let value = characteristic.value else { return }
        MainActor.assumeIsolated {
            guard peripheral == self.peripheral else { return }
            recordTraffic(value.count)
            guard let link else { return }
            let result = value.withUnsafeBytes { buffer in
                ferry_link_receive(link, buffer.bindMemory(to: UInt8.self).baseAddress, buffer.count)
            }
            pump()
            // Skip when the pump already ended this stack.
            if result != 0, self.link == link {
                // Gattlink is sequenced, so a dropped packet ends this attempt.
                log("Golden Gate dropped \(value.count) bytes from the band (\(result))")
                switch phase {
                case .handshake: handshakeFailed()
                case .reading: endSession(.failed("Golden Gate dropped data from the band"))
                default: break
                }
            }
        }
    }

    public nonisolated func peripheralIsReady(toSendWriteWithoutResponse peripheral: CBPeripheral) {
        MainActor.assumeIsolated {
            guard peripheral == self.peripheral else { return }
            flushOutgoing()
        }
    }
}
