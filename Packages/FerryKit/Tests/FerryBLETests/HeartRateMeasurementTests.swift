import Foundation
import Testing
@testable import FerryBLE

struct HeartRateMeasurementTests {
    @Test func uint8HeartRateWithoutContactSupport() throws {
        let m = try HeartRateMeasurement(data: Data([0x00, 72]))
        #expect(m == HeartRateMeasurement(beatsPerMinute: 72, sensorContact: .unsupported))
    }

    @Test func uint16HeartRateWithContactDetected() throws {
        // flags: UINT16 (bit0) + contact supported & detected (bits 1-2)
        let m = try HeartRateMeasurement(data: Data([0x07, 0x2C, 0x01]))
        #expect(m.beatsPerMinute == 300)
        #expect(m.sensorContact == .detected)
    }

    @Test func contactSupportedButNotDetected() throws {
        let m = try HeartRateMeasurement(data: Data([0x04, 60]))
        #expect(m.sensorContact == .notDetected)
    }

    @Test func energyAndRRIntervals() throws {
        // flags: energy (bit3) + RR (bit4); HR 65; energy 0x0102; RR 1024 and 512
        let m = try HeartRateMeasurement(data: Data([0x18, 65, 0x02, 0x01, 0x00, 0x04, 0x00, 0x02]))
        #expect(m.beatsPerMinute == 65)
        #expect(m.energyExpended == 258)
        #expect(m.rrIntervals == [1.0, 0.5])
    }

    @Test func rejectsEmptyAndTruncatedValues() {
        #expect(throws: HeartRateMeasurement.ParseError.empty) { try HeartRateMeasurement(data: Data()) }
        #expect(throws: HeartRateMeasurement.ParseError.truncated(field: "heartRate")) {
            try HeartRateMeasurement(data: Data([0x01, 0x48]))
        }
        #expect(throws: HeartRateMeasurement.ParseError.truncated(field: "rrInterval")) {
            try HeartRateMeasurement(data: Data([0x10, 70, 0x00]))
        }
    }
}
