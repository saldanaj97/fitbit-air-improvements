import Foundation
import Observation

public struct ConnectionEvent: Codable, Equatable, Sendable, Identifiable {
    public let id: UUID
    public let date: Date
    public let message: String

    public init(id: UUID = UUID(), date: Date, message: String) {
        self.id = id
        self.date = date
        self.message = message
    }
}

/// A short on-disk history of connection events, newest last. It survives the app being
/// terminated, so a background relaunch by iOS can be seen afterwards.
@MainActor
@Observable
public final class ConnectionLog {
    public private(set) var events: [ConnectionEvent]

    @ObservationIgnored private let url: URL?
    @ObservationIgnored private let limit: Int

    /// `url` nil keeps the log in memory only.
    public init(url: URL?, limit: Int = 200) {
        self.url = url
        self.limit = limit
        if let url, let data = try? Data(contentsOf: url),
           let saved = try? JSONDecoder().decode([ConnectionEvent].self, from: data)
        {
            events = Array(saved.suffix(limit))
        } else {
            events = []
        }
    }

    /// `Application Support/connection-log.json`.
    public static func defaultURL() -> URL {
        URL.applicationSupportDirectory.appending(path: "connection-log.json")
    }

    public func add(_ message: String, at date: Date = .now) {
        events.append(ConnectionEvent(date: date, message: message))
        if events.count > limit { events.removeFirst(events.count - limit) }
        save()
    }

    public func clear() {
        events = []
        save()
    }

    private func save() {
        guard let url else { return }
        try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        var options: Data.WritingOptions = [.atomic]
        #if os(iOS)
            options.insert(.completeFileProtectionUntilFirstUserAuthentication)
        #endif
        try? JSONEncoder().encode(events).write(to: url, options: options)
    }
}
