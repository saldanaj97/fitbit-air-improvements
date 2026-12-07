import Foundation

/// One calendar minute of heart rate readings, reduced to a single sample.
public struct HeartRateMinute: Equatable, Codable, Sendable {
    /// Start of the calendar minute (UTC, whole minutes since 1970).
    public let minuteStart: Date
    public let firstReading: Date
    public let lastReading: Date
    public let averageBPM: Double
    public let minBPM: Int
    public let maxBPM: Int
    public let readingCount: Int

    /// Stable per minute, so re-saving the same minute never creates a duplicate.
    public var syncIdentifier: String {
        "ferry.heartRate.\(Int(minuteStart.timeIntervalSince1970))"
    }

    /// A later write of the same minute with more readings replaces an earlier, partial one.
    public var syncVersion: Int { readingCount }
}

/// Buckets live readings into calendar minutes and emits each minute once it is complete.
public struct HeartRateMinuteAggregator: Sendable {
    private var minuteStart: Date?
    private var first: Date?
    private var last: Date?
    private var values: [Int] = []

    public init() {}

    /// Adds a reading. Returns the previous minute when this reading starts a new one.
    /// Readings older than the current minute are ignored.
    public mutating func add(bpm: Int, at date: Date) -> HeartRateMinute? {
        let bucket = Self.minuteStart(of: date)
        var completed: HeartRateMinute?
        if let current = minuteStart {
            if bucket < current { return nil }
            if bucket > current { completed = flush() }
        }
        if minuteStart == nil {
            minuteStart = bucket
            first = date
        }
        last = date
        values.append(bpm)
        return completed
    }

    /// Emits the minute in progress, even if partial, and resets.
    public mutating func flush() -> HeartRateMinute? {
        defer {
            minuteStart = nil
            first = nil
            last = nil
            values = []
        }
        return snapshot()
    }

    /// The minute in progress without resetting it. When the minute completes, it is
    /// emitted again with more readings and a higher sync version, replacing this one.
    public func snapshot() -> HeartRateMinute? {
        guard let minuteStart, let first, let last, let minBPM = values.min(), let maxBPM = values.max() else {
            return nil
        }
        return HeartRateMinute(
            minuteStart: minuteStart,
            firstReading: first,
            lastReading: last,
            averageBPM: Double(values.reduce(0, +)) / Double(values.count),
            minBPM: minBPM,
            maxBPM: maxBPM,
            readingCount: values.count
        )
    }

    static func minuteStart(of date: Date) -> Date {
        Date(timeIntervalSince1970: (date.timeIntervalSince1970 / 60).rounded(.down) * 60)
    }
}
