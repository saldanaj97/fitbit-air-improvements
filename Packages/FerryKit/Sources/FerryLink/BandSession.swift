@preconcurrency import CoreBluetooth
import FerryBLE
import Foundation
import GoldenGateCore
import Observation

/// One short, read-only session on the band's private channel: Gattlink, IPv4/UDP, DTLS
/// (Ferry is the server) and CoAP. It reads GET `/liveactivity` once, then hands the channel
/// back to Google Health with a refused handshake.
///
/// The band has one secure channel, shared with Google Health. So the session:
/// 1. waits for a quiet channel when Google Health is mid-sync (hold),
/// 2. retries the handshake once if Google Health answered the band first (lost race),
/// 3. always ends with the handoff once it has touched the channel: Ferry refuses the band's
///    next handshake, the band resets the channel, and Ferry goes silent,
/// 4. then listens, without writing, to see Google Health's traffic resume.
///
/// It uses its own central manager, so the heart rate stream in `HeartRateMonitor` is not
/// touched. Everything runs on the main actor: Golden Gate's loop is bound to one thread.
@MainActor
@Observable
public final class BandSession: NSObject {
    public enum Phase: Equatable, Sendable {
        case idle
        case connecting
        case holding
        case handshake(attempt: Int)
        case reading
        case handoff
        case observing
        case finished(Outcome)
    }

    public enum Outcome: Equatable, Sendable {
        case read
        case noKeys
        case keysRejected
        case failed(String)
    }

    /// Time limits. Every phase before the handoff fits in `session`; the handoff adds at most
    /// `handoff`, so a session ends within 35 s, the same bound Pebble uses.
    struct Limits {
        var holdObserve: Duration = .milliseconds(700)
        var busyWindow: Duration = .milliseconds(1200)
        var busyBytes = 400
        var holdMax: Duration = .seconds(10)
        var handshake: Duration = .seconds(6)
        var retryDelay: Duration = .milliseconds(1500)
        var maxAttempts = 2
        var request: Duration = .seconds(5)
        var session: Duration = .seconds(25)
        var handoff: Duration = .seconds(10)
        var observe: Duration = .seconds(15)
    }

    public internal(set) var phase: Phase = .idle
    public internal(set) var activity: LiveActivity?
    public internal(set) var identity: BandIdentity?
    public internal(set) var matchedSlot: BandKeys.Slot?

    /// Called with each session event, for the connection log. Never carries key material.
    @ObservationIgnored public var onEvent: (@MainActor (String) -> Void)?

    @ObservationIgnored let limits = Limits()
    @ObservationIgnored var central: CBCentralManager?
    @ObservationIgnored var peripheral: CBPeripheral?
    @ObservationIgnored var toBand: CBCharacteristic?
    @ObservationIgnored var fromBand: CBCharacteristic?
    @ObservationIgnored var keys: BandKeys?
    @ObservationIgnored var link: OpaquePointer?
    /// Keeps the session alive while Golden Gate holds a pointer to it (released in `destroyLink`).
    @ObservationIgnored var linkContext: Unmanaged<BandSession>?
    @ObservationIgnored var linkMode: FerryLinkMode = FERRY_LINK_MODE_SESSION
    @ObservationIgnored var linkEvents: [LinkEvent] = []
    @ObservationIgnored var outgoing: [Data] = []
    @ObservationIgnored var attempt = 0
    @ObservationIgnored var touchedChannel = false
    @ObservationIgnored var handoffGattlinkOpen = false
    @ObservationIgnored var pendingOutcome: Outcome?
    @ObservationIgnored var startedAt: ContinuousClock.Instant?
    @ObservationIgnored var holdStartedAt: ContinuousClock.Instant?
    @ObservationIgnored var traffic: [(at: ContinuousClock.Instant, bytes: Int)] = []
    @ObservationIgnored var observed = (packets: 0, bytes: 0)
    /// Bumped on every phase change; a timer for an older step does nothing.
    @ObservationIgnored var step = 0
    @ObservationIgnored var workTask: Task<Void, Never>?
    @ObservationIgnored var capTask: Task<Void, Never>?
    @ObservationIgnored var stepTask: Task<Void, Never>?

    static let maxQueuedPackets = 64
    static let coapContent: Int32 = 2 * 32 + 5

    override public init() {
        super.init()
    }

    public var isRunning: Bool {
        switch phase {
        case .idle, .finished: false
        default: true
        }
    }

    /// Starts one session. Does nothing while one is running.
    public func start() {
        guard !isRunning else { return }
        resetState()
        startedAt = .now
        let stored: BandKeys?
        do {
            stored = try BandKeys.load()
        } catch {
            finish(.failed("Could not read the band keys from the keychain"))
            return
        }
        guard let stored else {
            finish(.noKeys)
            return
        }
        keys = stored
        enter(.connecting)
        log("Live activity session started")
        capTask = Task { [weak self, limits] in
            try? await Task.sleep(for: limits.session)
            guard !Task.isCancelled else { return }
            self?.sessionLimitReached()
        }
        if let central {
            if central.state == .poweredOn { findBand() }
        } else {
            central = CBCentralManager(delegate: self, queue: .main)
        }
    }

    /// Ends the session early (the app is going to the background, or the user cancelled).
    /// If Ferry already used the channel, it still hands it back.
    public func cancel() {
        switch phase {
        case .connecting, .holding, .handshake, .reading:
            log("Session cancelled")
            endSession(.failed("Cancelled"))
        default:
            break
        }
    }

    func enter(_ next: Phase) {
        phase = next
        step += 1
        stepTask?.cancel()
    }

    func scheduleStep(after delay: Duration, _ action: @escaping @MainActor (BandSession) -> Void) {
        let current = step
        stepTask?.cancel()
        stepTask = Task { [weak self] in
            try? await Task.sleep(for: delay)
            guard !Task.isCancelled, let self, step == current else { return }
            action(self)
        }
    }

    func resetState() {
        activity = nil
        identity = nil
        matchedSlot = nil
        attempt = 0
        touchedChannel = false
        pendingOutcome = nil
        traffic = []
        observed = (0, 0)
        outgoing = []
        linkEvents = []
    }

    func log(_ message: String) {
        let elapsed = startedAt.map { "+\(Self.seconds(.now - $0)) " } ?? ""
        onEvent?("\(elapsed)\(message)")
    }

    static func seconds(_ duration: Duration) -> String {
        let value = Double(duration.components.seconds) + Double(duration.components.attoseconds) / 1e18
        return String(format: "%.1f s", value)
    }

    static func day(_ date: Date) -> String {
        date.formatted(.iso8601.year().month().day())
    }

    static func describe(_ outcome: Outcome) -> String {
        switch outcome {
        case .read: "live activity read"
        case .noKeys: "no band keys on this device"
        case .keysRejected: "the band's identity matches neither stored key"
        case let .failed(reason): "failed: \(reason)"
        }
    }

    func recordTraffic(_ count: Int) {
        let now = ContinuousClock.now
        traffic.append((now, count))
        traffic.removeAll { now - $0.at > .seconds(2) }
        if phase == .observing {
            observed.packets += 1
            observed.bytes += count
        }
    }
}
