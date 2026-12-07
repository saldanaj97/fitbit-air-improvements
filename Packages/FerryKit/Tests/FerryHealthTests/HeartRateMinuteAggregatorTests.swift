@testable import FerryHealth
import Foundation
import HealthKit
import Testing

struct HeartRateMinuteAggregatorTests {
    /// 2026-12-07 17:00:00 UTC, a whole minute.
    let t0 = Date(timeIntervalSince1970: 1_796_662_800)

    @Test func emitsPreviousMinuteWhenANewMinuteStarts() throws {
        var agg = HeartRateMinuteAggregator()
        #expect(agg.add(bpm: 60, at: t0.addingTimeInterval(1)) == nil)
        #expect(agg.add(bpm: 70, at: t0.addingTimeInterval(30)) == nil)
        #expect(agg.add(bpm: 80, at: t0.addingTimeInterval(59)) == nil)

        let minuteResult = agg.add(bpm: 90, at: t0.addingTimeInterval(61))

        let minute = try #require(minuteResult)
        #expect(minute.minuteStart == t0)
        #expect(minute.firstReading == t0.addingTimeInterval(1))
        #expect(minute.lastReading == t0.addingTimeInterval(59))
        #expect(minute.averageBPM == 70)
        #expect(minute.minBPM == 60)
        #expect(minute.maxBPM == 80)
        #expect(minute.readingCount == 3)

        let nextResult = agg.flush()

        let next = try #require(nextResult)
        #expect(next.minuteStart == t0.addingTimeInterval(60))
        #expect(next.readingCount == 1)
    }

    @Test func syncIdentifierIsStablePerMinuteAndVersionGrowsWithReadings() throws {
        var a = HeartRateMinuteAggregator()
        _ = a.add(bpm: 70, at: t0.addingTimeInterval(5))
        let partialResult = a.flush()
        let partial = try #require(partialResult)

        var b = HeartRateMinuteAggregator()
        _ = b.add(bpm: 70, at: t0.addingTimeInterval(5))
        _ = b.add(bpm: 72, at: t0.addingTimeInterval(40))
        let fullerResult = b.flush()
        let fuller = try #require(fullerResult)

        #expect(partial.syncIdentifier == fuller.syncIdentifier)
        #expect(fuller.syncVersion > partial.syncVersion)
    }

    @Test func ignoresReadingsFromAnEarlierMinute() throws {
        var agg = HeartRateMinuteAggregator()
        _ = agg.add(bpm: 70, at: t0.addingTimeInterval(65))
        #expect(agg.add(bpm: 200, at: t0.addingTimeInterval(10)) == nil)
        let minuteResult = agg.flush()
        let minute = try #require(minuteResult)
        #expect(minute.readingCount == 1)
        #expect(minute.maxBPM == 70)
    }

    @Test func snapshotKeepsTheMinuteOpen() throws {
        var agg = HeartRateMinuteAggregator()
        _ = agg.add(bpm: 60, at: t0.addingTimeInterval(1))
        let early = try #require(agg.snapshot())
        _ = agg.add(bpm: 80, at: t0.addingTimeInterval(2))
        let fullResult = agg.flush()
        let full = try #require(fullResult)
        #expect(early.syncIdentifier == full.syncIdentifier)
        #expect(full.syncVersion > early.syncVersion)
        #expect(full.averageBPM == 70)
    }

    @Test func flushOnEmptyReturnsNil() {
        var agg = HeartRateMinuteAggregator()
        #expect(agg.flush() == nil)
    }

    @Test func healthKitSampleCarriesSyncMetadata() throws {
        var agg = HeartRateMinuteAggregator()
        _ = agg.add(bpm: 64, at: t0.addingTimeInterval(2))
        _ = agg.add(bpm: 66, at: t0.addingTimeInterval(3))
        let minuteResult = agg.flush()
        let minute = try #require(minuteResult)
        let sample = HealthWriter.sample(for: minute)

        #expect(sample.quantityType == HKQuantityType(.heartRate))
        #expect(sample.quantity.doubleValue(for: .count().unitDivided(by: .minute())) == 65)
        #expect(sample.metadata?[HKMetadataKeySyncIdentifier] as? String == minute.syncIdentifier)
        #expect(sample.metadata?[HKMetadataKeySyncVersion] as? Int == 2)
    }
}
