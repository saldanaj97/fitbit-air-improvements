import Foundation

/// Minutes waiting to be written to Apple Health, kept on disk so they survive the app being
/// suspended or terminated before HealthKit confirms the write.
public struct PendingMinuteStore: Sendable {
    public let url: URL

    public init(url: URL) {
        self.url = url
    }

    /// `Application Support/pending-heart-rate.json`.
    public static func defaultURL() -> URL {
        URL.applicationSupportDirectory.appending(path: "pending-heart-rate.json")
    }

    /// Returns an empty list when the file is missing or unreadable.
    public func load() -> [HeartRateMinute] {
        guard let data = try? Data(contentsOf: url) else { return [] }
        return (try? JSONDecoder().decode([HeartRateMinute].self, from: data)) ?? []
    }

    public func save(_ minutes: [HeartRateMinute]) throws {
        try FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        var options: Data.WritingOptions = [.atomic]
        #if os(iOS)
            // Writable after the first unlock, so background writes work while the phone is locked.
            options.insert(.completeFileProtectionUntilFirstUserAuthentication)
        #endif
        try JSONEncoder().encode(minutes).write(to: url, options: options)
    }

    /// Adds a minute to the queue. A minute already queued is replaced only by a fuller
    /// version of itself, so a background checkpoint never overwrites the complete minute.
    public static func merging(_ minute: HeartRateMinute, into queue: [HeartRateMinute]) -> [HeartRateMinute] {
        var queue = queue
        if let index = queue.firstIndex(where: { $0.syncIdentifier == minute.syncIdentifier }) {
            if minute.syncVersion > queue[index].syncVersion { queue[index] = minute }
        } else {
            queue.append(minute)
        }
        return queue
    }
}
