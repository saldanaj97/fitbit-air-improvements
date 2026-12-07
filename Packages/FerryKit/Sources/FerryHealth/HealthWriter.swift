import Foundation
import HealthKit

/// What `HealthSync` needs from Apple Health, so tests can substitute a fake.
@MainActor
public protocol HealthSampleWriting: AnyObject {
    var isAvailable: Bool { get }
    var canWrite: Bool { get }
    func requestAuthorization() async throws
    func save(_ minute: HeartRateMinute) async throws
}

/// Writes heart rate minutes to Apple Health.
@MainActor
public final class HealthWriter: HealthSampleWriting {
    public enum WriteError: Error, Equatable {
        case healthDataUnavailable
        case notAuthorized
    }

    private let store = HKHealthStore()
    private let heartRate = HKQuantityType(.heartRate)

    public init() {}

    public var isAvailable: Bool { HKHealthStore.isHealthDataAvailable() }

    /// True once the user has allowed Ferry to write heart rate.
    public var canWrite: Bool { store.authorizationStatus(for: heartRate) == .sharingAuthorized }

    /// Shows the Health permission sheet the first time; later calls return immediately.
    public func requestAuthorization() async throws {
        guard isAvailable else { throw WriteError.healthDataUnavailable }
        try await store.requestAuthorization(toShare: [heartRate], read: [])
    }

    public func save(_ minute: HeartRateMinute) async throws {
        guard isAvailable else { throw WriteError.healthDataUnavailable }
        guard canWrite else { throw WriteError.notAuthorized }
        try await store.save(Self.sample(for: minute))
    }

    nonisolated static func sample(for minute: HeartRateMinute) -> HKQuantitySample {
        HKQuantitySample(
            type: HKQuantityType(.heartRate),
            quantity: HKQuantity(unit: .count().unitDivided(by: .minute()), doubleValue: minute.averageBPM),
            start: minute.firstReading,
            end: minute.lastReading,
            metadata: [
                HKMetadataKeySyncIdentifier: minute.syncIdentifier,
                HKMetadataKeySyncVersion: minute.syncVersion,
                HKMetadataKeyHeartRateMotionContext: HKHeartRateMotionContext.notSet.rawValue,
                "FerryReadingCount": minute.readingCount,
                "FerryMinBPM": minute.minBPM,
                "FerryMaxBPM": minute.maxBPM,
            ]
        )
    }
}
