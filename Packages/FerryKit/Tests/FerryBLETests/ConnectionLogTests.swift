@testable import FerryBLE
import Foundation
import Testing

@MainActor
struct ConnectionLogTests {
    let url = FileManager.default.temporaryDirectory.appending(path: "\(UUID().uuidString)/log.json")
    let t0 = Date(timeIntervalSince1970: 1_796_662_800)

    @Test func survivesARelaunch() {
        let log = ConnectionLog(url: url)
        log.add("Relaunched by iOS", at: t0)
        log.add("Connected", at: t0.addingTimeInterval(1))

        let reopened = ConnectionLog(url: url)
        #expect(reopened.events.map(\.message) == ["Relaunched by iOS", "Connected"])
        #expect(reopened.events.first?.date == t0)
    }

    @Test func keepsOnlyTheNewestEvents() {
        let log = ConnectionLog(url: nil, limit: 3)
        for i in 1 ... 5 {
            log.add("event \(i)")
        }
        #expect(log.events.map(\.message) == ["event 3", "event 4", "event 5"])
    }

    @Test func clearEmptiesTheSavedLog() {
        let log = ConnectionLog(url: url)
        log.add("Connected")
        log.clear()
        #expect(ConnectionLog(url: url).events.isEmpty)
    }
}
