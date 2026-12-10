import Foundation

/// The band's current-day activity snapshot: the `LiveActivity.Activity` protobuf returned by
/// GET `/liveactivity` (schema from fitbit_air's research log and Pebble). Every field is
/// optional; an absent field stays nil rather than becoming zero.
public struct LiveActivity: Equatable, Sendable {
    public enum Field: Int, CaseIterable, Sendable {
        case timestamp = 1
        case steps
        case distance
        case calories
        case elevation
        case activeMinutes
        case heartRate
        case heartRateConfidence
        case dailyZoneMinutes
        case weeklyZoneMinutes

        public var name: String {
            switch self {
            case .timestamp: "timestamp"
            case .steps: "steps"
            case .distance: "distance"
            case .calories: "calories"
            case .elevation: "elevation"
            case .activeMinutes: "active_minutes"
            case .heartRate: "heart_rate"
            case .heartRateConfidence: "heart_rate_confidence"
            case .dailyZoneMinutes: "daily_zone_minutes"
            case .weeklyZoneMinutes: "weekly_zone_minutes"
            }
        }

        /// Plausible values for one day, used only to flag a decoding problem. Not a schema fact.
        var plausible: ClosedRange<Int64> {
            switch self {
            case .timestamp: 0 ... Int64(UInt32.max)
            case .steps: 0 ... 1_000_000
            case .distance: 0 ... 1_000_000_000
            case .calories: 0 ... 100_000
            case .elevation: 0 ... 1_000_000
            case .activeMinutes: 0 ... 1440
            case .heartRate: 0 ... 300
            case .heartRateConfidence: 0 ... 3
            case .dailyZoneMinutes: 0 ... 1440
            case .weeklyZoneMinutes: 0 ... 10080
            }
        }
    }

    public enum DecodeError: Error, Equatable, Sendable {
        case truncated
        case malformedVarint
        case unsupportedWireType(Int)
    }

    /// Decoded values by field; fields the band did not send are absent.
    public let values: [Field: Int64]

    public init(data: Data) throws {
        var reader = ProtobufReader(bytes: Array(data))
        var values: [Field: Int64] = [:]
        while !reader.isAtEnd {
            let tag = try reader.varint()
            let number = Int(tag >> 3)
            let wireType = Int(tag & 7)
            if let field = Field(rawValue: number) {
                guard wireType == 0 else {
                    // A schema change; keep the other fields rather than failing the snapshot.
                    try reader.skip(wireType: wireType)
                    continue
                }
                // int32 and enum fields; negative int32 values are sign-extended to 64 bits.
                values[field] = try Int64(Int32(truncatingIfNeeded: reader.varint()))
            } else {
                try reader.skip(wireType: wireType)
            }
        }
        self.values = values
    }

    public subscript(field: Field) -> Int64? { values[field] }

    /// True when the field is present and inside its plausible range.
    public func isPlausible(_ field: Field) -> Bool {
        values[field].map { field.plausible.contains($0) } ?? false
    }
}

struct ProtobufReader {
    private let bytes: [UInt8]
    private var index = 0

    init(bytes: [UInt8]) {
        self.bytes = bytes
    }

    var isAtEnd: Bool { index >= bytes.count }

    mutating func varint() throws -> UInt64 {
        var result: UInt64 = 0
        for shift in stride(from: 0, to: 70, by: 7) {
            guard index < bytes.count else { throw LiveActivity.DecodeError.truncated }
            let byte = bytes[index]
            index += 1
            result |= UInt64(byte & 0x7F) << UInt64(shift)
            if byte & 0x80 == 0 { return result }
        }
        throw LiveActivity.DecodeError.malformedVarint
    }

    mutating func skip(wireType: Int) throws {
        switch wireType {
        case 0: _ = try varint()
        case 1: try advance(8)
        case 2:
            let length = try varint()
            guard length <= UInt64(bytes.count - index) else { throw LiveActivity.DecodeError.truncated }
            try advance(Int(length))
        case 5: try advance(4)
        default: throw LiveActivity.DecodeError.unsupportedWireType(wireType)
        }
    }

    private mutating func advance(_ count: Int) throws {
        guard count <= bytes.count - index else { throw LiveActivity.DecodeError.truncated }
        index += count
    }
}
