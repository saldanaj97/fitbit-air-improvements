import Foundation
import Observation

/// Turns live readings into one Apple Health sample per minute.
///
/// Minutes go through an on-disk queue, so a minute that isn't confirmed by HealthKit
/// survives the app being suspended or terminated and is written on the next attempt.
@MainActor
@Observable
public final class HealthSync {
    public enum Status: Equatable, Sendable {
        case off
        case unavailable
        case denied
        case writing
        case failed(String)
    }

    public private(set) var status: Status = .off
    public private(set) var minutesWritten = 0
    public private(set) var lastWritten: HeartRateMinute?
    public private(set) var pendingCount = 0

    @ObservationIgnored private let writer: any HealthSampleWriting
    @ObservationIgnored private let store: PendingMinuteStore
    @ObservationIgnored private let defaults: UserDefaults
    @ObservationIgnored private var aggregator = HeartRateMinuteAggregator()
    @ObservationIgnored private var pending: [HeartRateMinute] = []
    @ObservationIgnored private var failures: [String: Int] = [:]
    @ObservationIgnored private var drainTask: Task<Void, Never>?

    private static let enabledKey = "healthWritesEnabled"
    /// A minute HealthKit rejects this many times is dropped, so it can't block later ones.
    private static let maxAttempts = 3

    public init(
        writer: any HealthSampleWriting = HealthWriter(),
        store: PendingMinuteStore = PendingMinuteStore(url: PendingMinuteStore.defaultURL()),
        defaults: UserDefaults = .standard
    ) {
        self.writer = writer
        self.store = store
        self.defaults = defaults
        pending = store.load()
        pendingCount = pending.count
        if defaults.bool(forKey: Self.enabledKey) {
            // Permission was granted before; no prompt is needed to resume.
            if !writer.isAvailable {
                status = .unavailable
            } else {
                status = writer.canWrite ? .writing : .denied
            }
        }
        retryPending()
    }

    public var isOn: Bool {
        if case .off = status { return false }
        return true
    }

    public func enable() async {
        defaults.set(true, forKey: Self.enabledKey)
        guard writer.isAvailable else {
            status = .unavailable
            return
        }
        do {
            try await writer.requestAuthorization()
            status = writer.canWrite ? .writing : .denied
            retryPending()
        } catch {
            status = .failed(error.localizedDescription)
        }
    }

    public func disable() {
        flush()
        defaults.set(false, forKey: Self.enabledKey)
        status = .off
    }

    public func record(bpm: Int, at date: Date) {
        guard isCollecting else { return }
        if let minute = aggregator.add(bpm: bpm, at: date) {
            enqueue(minute)
        }
    }

    /// Writes and closes the minute in progress, when streaming stops.
    public func flush() {
        guard isCollecting, let minute = aggregator.flush() else { return }
        enqueue(minute)
    }

    /// Writes the minute so far but keeps it open, when the app goes to the background.
    /// The full minute later replaces it (same sync identifier, higher version).
    public func checkpoint() {
        guard isCollecting, let minute = aggregator.snapshot() else { return }
        enqueue(minute)
    }

    /// Writes anything left in the queue, e.g. at launch or when the app becomes active.
    public func retryPending() {
        guard !pending.isEmpty else { return }
        scheduleDrain()
    }

    /// Waits for any write in progress to finish. Used by tests and before suspension.
    public func waitForWrites() async {
        await drainTask?.value
    }

    private func enqueue(_ minute: HeartRateMinute) {
        pending = PendingMinuteStore.merging(minute, into: pending)
        persist()
        scheduleDrain()
    }

    /// One drain at a time. A running drain also picks up minutes queued while it saves.
    private func scheduleDrain() {
        guard drainTask == nil else { return }
        drainTask = Task {
            await drain()
            drainTask = nil
        }
    }

    private func persist() {
        pendingCount = pending.count
        do {
            try store.save(pending)
        } catch {
            report(.failed("Could not save the pending queue: \(error.localizedDescription)"))
        }
    }

    private func drain() async {
        // Minutes already captured are written even if the toggle was turned off since.
        guard writer.canWrite else { return }
        while let minute = pending.first {
            do {
                try await writer.save(minute)
                removeHead(minute)
                minutesWritten += 1
                lastWritten = minute
                if isFailed { report(.writing) }
            } catch HealthWriter.WriteError.notAuthorized {
                // Keep the queue; it is written once permission is back.
                report(.denied)
                return
            } catch {
                let attempts = failures[minute.syncIdentifier, default: 0] + 1
                failures[minute.syncIdentifier] = attempts
                report(.failed(error.localizedDescription))
                guard attempts >= Self.maxAttempts else { return }
                removeHead(minute)
            }
        }
    }

    /// Removes the written minute, unless a fuller version of it replaced it while saving.
    private func removeHead(_ minute: HeartRateMinute) {
        guard let head = pending.first, head == minute else { return }
        pending.removeFirst()
        failures[minute.syncIdentifier] = nil
        persist()
    }

    /// Updates the status unless the user turned writing off, so a background write
    /// result never flips the toggle back on.
    private func report(_ newStatus: Status) {
        guard isOn else { return }
        status = newStatus
    }

    /// Readings keep being collected after a failed write; only off, denied or
    /// unavailable stop collection.
    private var isCollecting: Bool {
        status == .writing || isFailed
    }

    private var isFailed: Bool {
        if case .failed = status { return true }
        return false
    }
}
