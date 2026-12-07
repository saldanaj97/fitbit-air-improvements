import Foundation

/// A decoded Bluetooth SIG Heart Rate Measurement (characteristic 0x2A37).
public struct HeartRateMeasurement: Equatable, Sendable {
    public enum SensorContact: Equatable, Sendable {
        case unsupported
        case notDetected
        case detected
    }

    public enum ParseError: Error, Equatable {
        case empty
        case truncated(field: String)
    }

    public let beatsPerMinute: Int
    public let sensorContact: SensorContact
    /// Energy expended in kilojoules, when the device includes it.
    public let energyExpended: Int?
    /// RR intervals in seconds (the wire unit is 1/1024 s).
    public let rrIntervals: [TimeInterval]

    public init(
        beatsPerMinute: Int,
        sensorContact: SensorContact,
        energyExpended: Int? = nil,
        rrIntervals: [TimeInterval] = []
    ) {
        self.beatsPerMinute = beatsPerMinute
        self.sensorContact = sensorContact
        self.energyExpended = energyExpended
        self.rrIntervals = rrIntervals
    }

    /// Decodes the characteristic value as defined by the Heart Rate Service spec.
    public init(data: Data) throws(ParseError) {
        let bytes = [UInt8](data)
        guard let flags = bytes.first else { throw .empty }
        var index = 1

        func readUInt16(_ field: String) throws(ParseError) -> Int {
            guard index + 1 < bytes.count else { throw .truncated(field: field) }
            let value = Int(bytes[index]) | Int(bytes[index + 1]) << 8
            index += 2
            return value
        }

        if flags & 0x01 == 0 {
            guard index < bytes.count else { throw .truncated(field: "heartRate") }
            beatsPerMinute = Int(bytes[index])
            index += 1
        } else {
            beatsPerMinute = try readUInt16("heartRate")
        }

        switch (flags >> 1) & 0x03 {
        case 0b11: sensorContact = .detected
        case 0b10: sensorContact = .notDetected
        default: sensorContact = .unsupported
        }

        energyExpended = flags & 0x08 != 0 ? try readUInt16("energyExpended") : nil

        var intervals: [TimeInterval] = []
        if flags & 0x10 != 0 {
            while index < bytes.count {
                try intervals.append(Double(readUInt16("rrInterval")) / 1024)
            }
        }
        rrIntervals = intervals
    }
}
