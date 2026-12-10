@preconcurrency import CoreBluetooth
import FerryBLE
import Foundation
import GoldenGateCore

/// Golden Gate plumbing: callbacks from the C bridge, writes, and the event pump.
extension BandSession {
    enum LinkEvent {
        case identity([UInt8], slot: Int32)
        case gattlinkReady
        case gattlinkReset
        case tls(state: Int32, error: Int32)
        case response(code: Int32, payload: Data?)
    }

    static let callbacks = FerryLinkCallbacks(
        send: { context, bytes, length in
            guard let context, let bytes else { return -1 }
            let data = Data(bytes: bytes, count: length)
            let session = Unmanaged<BandSession>.fromOpaque(context).takeUnretainedValue()
            return MainActor.assumeIsolated { session.send(data) }
        },
        identity: { context, bytes, length, slot in
            guard let context, let bytes else { return }
            let identity = Array(UnsafeBufferPointer(start: bytes, count: length))
            let session = Unmanaged<BandSession>.fromOpaque(context).takeUnretainedValue()
            MainActor.assumeIsolated { session.linkEvents.append(.identity(identity, slot: slot)) }
        },
        event: { context, event, state, error in
            guard let context else { return }
            let session = Unmanaged<BandSession>.fromOpaque(context).takeUnretainedValue()
            let linkEvent: LinkEvent? = switch event {
            case Int32(FERRY_LINK_EVENT_GATTLINK_READY.rawValue): .gattlinkReady
            case Int32(FERRY_LINK_EVENT_GATTLINK_RESET.rawValue): .gattlinkReset
            case Int32(FERRY_LINK_EVENT_TLS_STATE.rawValue): .tls(state: state, error: error)
            default: nil
            }
            guard let linkEvent else { return }
            MainActor.assumeIsolated { session.linkEvents.append(linkEvent) }
        },
        response: { context, code, bytes, length in
            guard let context else { return }
            let payload = bytes.map { Data(bytes: $0, count: length) }
            let session = Unmanaged<BandSession>.fromOpaque(context).takeUnretainedValue()
            MainActor.assumeIsolated { session.linkEvents.append(.response(code: code, payload: payload)) }
        }
    )

    /// Called by the stack, in order. Packets wait in a FIFO while Core Bluetooth is busy, so
    /// Gattlink sequence numbers are never reordered (a failure Pebble hit).
    func send(_ data: Data) -> Int32 {
        guard let peripheral, let toBand, peripheral.state == .connected else { return -1 }
        if outgoing.isEmpty, peripheral.canSendWriteWithoutResponse {
            peripheral.writeValue(data, for: toBand, type: .withoutResponse)
            return 0
        }
        guard outgoing.count < Self.maxQueuedPackets else { return 1 }
        outgoing.append(data)
        return 0
    }

    func flushOutgoing() {
        guard link != nil, let peripheral, let toBand else { return }
        while !outgoing.isEmpty, peripheral.canSendWriteWithoutResponse {
            peripheral.writeValue(outgoing.removeFirst(), for: toBand, type: .withoutResponse)
        }
        if outgoing.isEmpty, let link { ferry_link_writable(link) }
        pump()
    }

    /// Runs the stack's pending work and timers, then handles what it reported. Callbacks
    /// only queue events, so the link is never destroyed from inside Golden Gate.
    func pump() {
        guard let link else { return }
        var delay = UInt32.max
        _ = ferry_link_work(link, &delay)
        workTask?.cancel()
        if delay != UInt32.max {
            let current = link
            workTask = Task { [weak self] in
                try? await Task.sleep(for: .milliseconds(Int(delay)))
                guard !Task.isCancelled, let self, self.link == current else { return }
                pump()
            }
        }
        handleLinkEvents()
    }

    func handleLinkEvents() {
        while !linkEvents.isEmpty {
            let event = linkEvents.removeFirst()
            if linkMode == FERRY_LINK_MODE_REFUSE {
                handleHandoff(event)
            } else {
                handleSession(event)
            }
        }
    }

    func handleSession(_ event: LinkEvent) {
        switch event {
        case let .identity(bytes, slot):
            identity = BandIdentity(bytes: bytes)
            matchedSlot = slot >= 0 ? BandKeys.Slot(rawValue: Int(slot)) : nil
            guard let identity else {
                log("Band sent an identity in an unknown format (\(bytes.count) bytes)")
                return
            }
            let expiry = "expiry \(identity.expiryHex) (\(Self.day(identity.expiryIfUnixSeconds)) if Unix seconds)"
            if let matchedSlot {
                log("Band identity matched the \(matchedSlot.name) key; \(expiry)")
            } else {
                log("Band identity matched neither stored key (rejected or rotated); \(expiry)")
            }
        case .gattlinkReady:
            log("Gattlink session open")
        case .gattlinkReset:
            log("Gattlink reset by the band")
        case let .tls(state, error):
            if state == 2 {
                sessionEstablished()
            } else if state == 3 {
                log("Handshake failed (Golden Gate error \(error))")
                handshakeFailed()
            }
        case let .response(code, payload):
            received(code: code, payload: payload)
        }
    }

    func handleHandoff(_ event: LinkEvent) {
        switch event {
        case .identity:
            log("Handoff: refused the band's identity")
        case .gattlinkReady:
            handoffGattlinkOpen = true
        case .gattlinkReset:
            // Only a reset after this stack's own session opened counts as the band's reset.
            if handoffGattlinkOpen { completeHandoff("reset_observed") }
        case .tls, .response:
            break
        }
    }

    func destroyLink() {
        workTask?.cancel()
        workTask = nil
        linkEvents.removeAll()
        outgoing.removeAll()
        if let link { ferry_link_destroy(link) }
        link = nil
        linkContext?.release()
        linkContext = nil
    }
}
