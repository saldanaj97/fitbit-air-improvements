@testable import FerryHealth
import Foundation
import Testing

struct PendingMinuteStoreTests {
    let t0 = Date(timeIntervalSince1970: 1_796_662_800)

    func minute(at offset: TimeInterval, readings: Int) -> HeartRateMinute {
        HeartRateMinute(
            minuteStart: t0.addingTimeInterval(offset),
            firstReading: t0.addingTimeInterval(offset + 1),
            lastReading: t0.addingTimeInterval(offset + Double(readings)),
            averageBPM: 70,
            minBPM: 65,
            maxBPM: 75,
            readingCount: readings
        )
    }

    @Test func roundTripsThroughDisk() throws {
        let url = FileManager.default.temporaryDirectory
            .appending(path: UUID().uuidString)
            .appending(path: "pending.json")
        let store = PendingMinuteStore(url: url)
        #expect(store.load().isEmpty)

        let minutes = [minute(at: 0, readings: 50), minute(at: 60, readings: 12)]
        try store.save(minutes)
        #expect(store.load() == minutes)

        try store.save([])
        #expect(store.load().isEmpty)
    }

    @Test func unreadableFileLoadsAsEmpty() throws {
        let url = FileManager.default.temporaryDirectory.appending(path: "\(UUID().uuidString).json")
        try Data("not json".utf8).write(to: url)
        #expect(PendingMinuteStore(url: url).load().isEmpty)
    }

    @Test func fullerMinuteReplacesQueuedCheckpoint() {
        let checkpoint = minute(at: 0, readings: 20)
        let full = minute(at: 0, readings: 58)
        let queue = PendingMinuteStore.merging(full, into: [checkpoint])
        #expect(queue == [full])
    }

    @Test func checkpointNeverReplacesQueuedFullerMinute() {
        let full = minute(at: 0, readings: 58)
        let checkpoint = minute(at: 0, readings: 20)
        #expect(PendingMinuteStore.merging(checkpoint, into: [full]) == [full])
    }

    @Test func differentMinutesQueueInOrder() {
        let a = minute(at: 0, readings: 60)
        let b = minute(at: 60, readings: 60)
        #expect(PendingMinuteStore.merging(b, into: [a]) == [a, b])
    }
}
