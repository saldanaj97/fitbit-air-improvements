@preconcurrency import CoreBluetooth
import FerryBLE
import Foundation
import GoldenGateCore

/// The session's steps, from finding the band to the handoff.
extension BandSession {
    func findBand() {
        guard phase == .connecting, let central else { return }
        if let band = central.retrieveConnectedPeripherals(withServices: BandUUIDs.bandServices).first {
            log("Found the band already connected")
            connect(band)
        } else {
            log("Band not connected; scanning")
            central.scanForPeripherals(withServices: [BandUUIDs.advertisedService])
        }
    }

    func connect(_ band: CBPeripheral) {
        central?.stopScan()
        peripheral = band
        band.delegate = self
        central?.connect(band)
    }

    func beginHold() {
        enter(.holding)
        holdStartedAt = .now
        scheduleStep(after: limits.holdObserve) { $0.checkHold() }
    }

    /// Waits while the band is sending a sync burst to Google Health (fitbit_air's
    /// sync-aware hold): at least `busyBytes` in the last `busyWindow`, for at most `holdMax`.
    func checkHold() {
        guard phase == .holding, let holdStartedAt else { return }
        let now = ContinuousClock.now
        let recent = traffic.filter { now - $0.at <= limits.busyWindow }.reduce(0) { $0 + $1.bytes }
        let held = now - holdStartedAt
        if recent >= limits.busyBytes, held < limits.holdMax {
            scheduleStep(after: .milliseconds(100)) { $0.checkHold() }
            return
        }
        let waited = held > limits.holdObserve + .milliseconds(50)
        let outcome = recent >= limits.busyBytes ? "max" : waited ? "waited" : "none"
        log("Channel hold: \(outcome) (\(Self.seconds(held)))")
        startHandshake()
    }

    func startHandshake() {
        guard let keys, let peripheral else {
            endSession(.failed("Lost the band before the handshake"))
            return
        }
        attempt += 1
        enter(.handshake(attempt: attempt))
        identity = nil
        matchedSlot = nil
        let mtu = UInt16(clamping: min(peripheral.maximumWriteValueLength(for: .withoutResponse), 512))
        let context = Unmanaged.passRetained(self)
        let created = keys.ids.withUnsafeBufferPointer { ids in
            keys.keys.withUnsafeBufferPointer { bytes in
                ferry_link_create(
                    mtu,
                    FERRY_LINK_MODE_SESSION,
                    ids.baseAddress,
                    bytes.baseAddress,
                    Self.callbacks,
                    context.toOpaque()
                )
            }
        }
        guard let created else {
            context.release()
            log("Could not create the Golden Gate stack")
            endSession(.failed("Could not create the Golden Gate stack"))
            return
        }
        link = created
        linkContext = context
        linkMode = FERRY_LINK_MODE_SESSION
        touchedChannel = true
        log("Handshake attempt \(attempt) (MTU \(mtu))")
        let result = ferry_link_start(created)
        guard result == 0 else {
            endSession(.failed("Golden Gate stack did not start (\(result))"))
            return
        }
        // Scheduled before the pump: if the pump moves the session on, `enter` cancels this.
        scheduleStep(after: limits.handshake) { session in
            session.log("Handshake timed out")
            session.handshakeFailed()
        }
        pump()
    }

    func handshakeFailed() {
        guard case .handshake = phase else { return }
        if identity != nil, matchedSlot == nil {
            endSession(.keysRejected)
        } else if attempt < limits.maxAttempts {
            destroyLink()
            log("Retrying in \(Self.seconds(limits.retryDelay)) (Google Health may have answered first)")
            scheduleStep(after: limits.retryDelay) { $0.startHandshake() }
        } else {
            endSession(.failed("Handshake failed"))
        }
    }

    func sessionEstablished() {
        guard case .handshake = phase, let link else { return }
        log("DTLS session established (\(matchedSlot?.name ?? "unknown") key)")
        enter(.reading)
        let result = ferry_link_get(link, FERRY_LINK_ROUTE_LIVE_ACTIVITY)
        guard result == 0 else {
            endSession(.failed("Could not send GET /liveactivity (\(result))"))
            return
        }
        log("GET /liveactivity sent")
        scheduleStep(after: limits.request) { $0.endSession(.failed("No answer to GET /liveactivity")) }
        pump()
    }

    func received(code: Int32, payload: Data?) {
        guard phase == .reading else { return }
        guard code == Self.coapContent, let payload else {
            let coap = "\(code >> 5).\(String(format: "%02d", code & 31))"
            let reason = code < 0 ? "request failed (\(code))" : "band answered \(coap)"
            log("GET /liveactivity: \(reason)")
            endSession(.failed("GET /liveactivity \(reason)"))
            return
        }
        do {
            let decoded = try LiveActivity(data: payload)
            activity = decoded
            let fields = LiveActivity.Field.allCases.map { field in
                "\(field.name) \(decoded[field] == nil ? "absent" : decoded.isPlausible(field) ? "ok" : "out-of-range")"
            }
            // Only presence and range checks are logged; the values are health data and stay on screen.
            log("Live activity fields: \(fields.joined(separator: ", "))")
            endSession(.read)
        } catch {
            log("Live activity did not decode (\(payload.count) bytes): \(error)")
            endSession(.failed("Live activity did not decode"))
        }
    }

    /// Ends the session: hands the channel back if Ferry used it, otherwise just closes.
    func endSession(_ outcome: Outcome) {
        switch phase {
        case .connecting, .holding, .handshake, .reading: break
        default: return
        }
        pendingOutcome = outcome
        capTask?.cancel()
        destroyLink()
        guard touchedChannel, let peripheral, peripheral.state == .connected, toBand != nil else {
            finish(outcome)
            return
        }
        beginHandoff()
    }

    func sessionLimitReached() {
        switch phase {
        case .connecting, .holding, .handshake, .reading:
            log("Session reached its \(Self.seconds(limits.session)) limit")
            endSession(.failed("Timed out"))
        default:
            break
        }
    }

    /// Refuses every identity on a fresh stack. The band's handshake fails, it resets the
    /// channel for every client, and Google Health resynchronizes (fitbit_air's handoff).
    func beginHandoff() {
        enter(.handoff)
        handoffGattlinkOpen = false
        outgoing.removeAll()
        guard let peripheral else { return }
        let mtu = UInt16(clamping: min(peripheral.maximumWriteValueLength(for: .withoutResponse), 512))
        let context = Unmanaged.passRetained(self)
        guard let created = ferry_link_create(
            mtu,
            FERRY_LINK_MODE_REFUSE,
            nil,
            nil,
            Self.callbacks,
            context.toOpaque()
        )
        else {
            context.release()
            completeHandoff("could not create the handoff stack")
            return
        }
        link = created
        linkContext = context
        linkMode = FERRY_LINK_MODE_REFUSE
        log("Handoff started")
        guard ferry_link_start(created) == 0 else {
            completeHandoff("handoff stack did not start")
            return
        }
        scheduleStep(after: limits.handoff) { $0.completeHandoff("deadline") }
        pump()
    }

    func completeHandoff(_ outcome: String) {
        guard phase == .handoff else { return }
        if let link { ferry_link_mute(link) }
        destroyLink()
        outgoing.removeAll()
        log("Handoff finished: \(outcome)")
        enter(.observing)
        observed = (0, 0)
        scheduleStep(after: limits.observe) { session in
            session.log(
                "After the handoff: \(session.observed.packets) notifications, \(session.observed.bytes) bytes "
                    + "from the band in \(Self.seconds(session.limits.observe)) (Ferry silent)"
            )
            session.finish(session.pendingOutcome ?? .failed("No outcome"))
        }
    }

    func finish(_ outcome: Outcome) {
        capTask?.cancel()
        stepTask?.cancel()
        destroyLink()
        outgoing.removeAll()
        central?.stopScan()
        if let peripheral {
            if let fromBand, fromBand.isNotifying, peripheral.state == .connected {
                peripheral.setNotifyValue(false, for: fromBand)
            }
            // Drops only Ferry's own reference; iOS keeps the link for Google Health.
            central?.cancelPeripheralConnection(peripheral)
        }
        peripheral = nil
        toBand = nil
        fromBand = nil
        keys = nil
        enter(.finished(outcome))
        let elapsed = startedAt.map { Self.seconds(.now - $0) } ?? "0.0 s"
        log("Session finished: \(Self.describe(outcome)) (\(elapsed))")
    }
}
