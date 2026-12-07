@testable import FerryHealth
import Foundation
import Testing

@MainActor
final class FakeWriter: HealthSampleWriting {
    struct SaveFailed: Error {}

    var isAvailable = true
    var canWrite = true
    var saved: [HeartRateMinute] = []
    /// Errors thrown by the next saves, in order. Empty means succeed.
    var failures: [any Error] = []

    func requestAuthorization() async throws {}

    func save(_ minute: HeartRateMinute) async throws {
        if !failures.isEmpty { throw failures.removeFirst() }
        saved.append(minute)
    }
}

@MainActor
struct HealthSyncTests {
    // 2026-12-07 17:00:00 UTC, a whole minute.
    let t0 = Date(timeIntervalSince1970: 1_796_662_800)
    let writer = FakeWriter()
    let store = PendingMinuteStore(
        url: FileManager.default.temporaryDirectory.appending(path: "\(UUID().uuidString)/pending.json")
    )
    // swiftlint:disable:next force_unwrapping
    let defaults = UserDefaults(suiteName: "HealthSyncTests.\(UUID().uuidString)")!

    func makeSync() -> HealthSync {
        HealthSync(writer: writer, store: store, defaults: defaults)
    }

    func enabledSync() async -> HealthSync {
        let sync = makeSync()
        await sync.enable()
        return sync
    }

    @Test func writesEachCompletedMinuteAndEmptiesTheQueue() async {
        let sync = await enabledSync()
        sync.record(bpm: 60, at: t0.addingTimeInterval(1))
        sync.record(bpm: 80, at: t0.addingTimeInterval(30))
        sync.record(bpm: 70, at: t0.addingTimeInterval(61)) // closes the first minute
        await sync.waitForWrites()

        #expect(writer.saved.map(\.averageBPM) == [70])
        #expect(sync.minutesWritten == 1)
        #expect(sync.pendingCount == 0)
        #expect(store.load().isEmpty)
    }

    @Test func turningWritesOffStillSavesTheLastMinute() async {
        let sync = await enabledSync()
        sync.record(bpm: 64, at: t0.addingTimeInterval(5))
        sync.disable()
        await sync.waitForWrites()

        #expect(writer.saved.map(\.readingCount) == [1])
        #expect(sync.status == .off)
    }

    @Test func aWriteResultAfterTurningOffDoesNotTurnTheToggleBackOn() async {
        let sync = await enabledSync()
        writer.failures = [FakeWriter.SaveFailed()]
        sync.record(bpm: 64, at: t0.addingTimeInterval(5))
        sync.disable()
        await sync.waitForWrites()

        #expect(sync.status == .off)
        #expect(sync.isOn == false)
    }

    @Test func missingPermissionKeepsTheQueueForLater() async {
        let sync = await enabledSync()
        writer.failures = [HealthWriter.WriteError.notAuthorized]
        sync.record(bpm: 64, at: t0.addingTimeInterval(5))
        sync.checkpoint()
        await sync.waitForWrites()

        #expect(sync.status == .denied)
        #expect(writer.saved.isEmpty)
        #expect(store.load().count == 1)
    }

    @Test func aMinuteThatKeepsFailingIsDroppedSoLaterMinutesStillWrite() async {
        let sync = await enabledSync()
        writer.failures = [FakeWriter.SaveFailed(), FakeWriter.SaveFailed(), FakeWriter.SaveFailed()]
        sync.record(bpm: 60, at: t0.addingTimeInterval(1))
        sync.record(bpm: 61, at: t0.addingTimeInterval(61)) // queue minute 1: attempt 1
        await sync.waitForWrites()
        sync.record(bpm: 62, at: t0.addingTimeInterval(121)) // queue minute 2: minute 1 attempt 2
        await sync.waitForWrites()
        sync.retryPending() // minute 1 attempt 3 fails and is dropped; minute 2 writes
        await sync.waitForWrites()

        #expect(writer.saved.map(\.minuteStart) == [t0.addingTimeInterval(60)])
        #expect(sync.status == .writing)
        #expect(store.load().isEmpty)
    }

    @Test func minutesLeftOnDiskAreWrittenAtLaunch() async throws {
        var agg = HeartRateMinuteAggregator()
        _ = agg.add(bpm: 72, at: t0.addingTimeInterval(3))
        let flushed = agg.flush()
        let leftover = try #require(flushed)
        try store.save([leftover])
        defaults.set(true, forKey: "healthWritesEnabled")

        let sync = makeSync()
        #expect(sync.status == .writing)
        await sync.waitForWrites()

        #expect(writer.saved == [leftover])
        #expect(store.load().isEmpty)
    }

    @Test func checkpointIsFollowedByAFullerVersionOfTheSameMinute() async {
        let sync = await enabledSync()
        sync.record(bpm: 60, at: t0.addingTimeInterval(1))
        sync.checkpoint() // app goes to the background
        await sync.waitForWrites()
        sync.record(bpm: 80, at: t0.addingTimeInterval(2))
        sync.flush()
        await sync.waitForWrites()

        #expect(writer.saved.map(\.readingCount) == [1, 2])
        #expect(Set(writer.saved.map(\.syncIdentifier)).count == 1)
        #expect(writer.saved[1].syncVersion > writer.saved[0].syncVersion)
    }
}
