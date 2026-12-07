import FerryBLE
import FerryHealth
import Foundation
import Observation

/// Turns live readings into one Apple Health sample per minute.
@MainActor
@Observable
final class HealthSync {
    enum Status: Equatable {
        case off
        case unavailable
        case denied
        case writing
        case failed(String)
    }

    private(set) var status: Status = .off
    private(set) var minutesWritten = 0
    private(set) var lastWritten: HeartRateMinute?

    @ObservationIgnored private let writer = HealthWriter()
    @ObservationIgnored private var aggregator = HeartRateMinuteAggregator()
    @ObservationIgnored private var pending: [HeartRateMinute] = []
    @ObservationIgnored private var isDraining = false

    var isOn: Bool {
        if case .off = status { return false }
        return true
    }

    func enable() async {
        guard writer.isAvailable else {
            status = .unavailable
            return
        }
        do {
            try await writer.requestAuthorization()
            status = writer.canWrite ? .writing : .denied
        } catch {
            status = .failed(error.localizedDescription)
        }
    }

    func disable() {
        flush()
        status = .off
    }

    func record(_ measurement: HeartRateMeasurement, at date: Date) {
        guard status == .writing else { return }
        if let minute = aggregator.add(bpm: measurement.beatsPerMinute, at: date) {
            enqueue(minute)
        }
    }

    /// Writes and closes the minute in progress, when streaming stops.
    func flush() {
        guard status == .writing, let minute = aggregator.flush() else { return }
        enqueue(minute)
    }

    /// Writes the minute so far but keeps it open, when the app goes to the background.
    /// The full minute later replaces it (same sync identifier, higher version).
    func checkpoint() {
        guard status == .writing, let minute = aggregator.snapshot() else { return }
        enqueue(minute)
    }

    private func enqueue(_ minute: HeartRateMinute) {
        pending.append(minute)
        Task { await drain() }
    }

    private func drain() async {
        guard !isDraining else { return }
        isDraining = true
        defer { isDraining = false }
        while let minute = pending.first {
            do {
                try await writer.save(minute)
                pending.removeFirst()
                minutesWritten += 1
                lastWritten = minute
                if case .failed = status { status = .writing }
            } catch HealthWriter.WriteError.notAuthorized {
                status = .denied
                return
            } catch {
                // Drop this minute so one bad sample can't block every later write.
                pending.removeFirst()
                status = .failed(error.localizedDescription)
            }
        }
    }
}
