@testable import FerryBLE
import Foundation
import Testing

struct GATTSurveyReportTests {
    @Test func neverReadsOrShowsIdentifyingCharacteristics() {
        #expect(!GATTSurveyPolicy.shouldRead("2A25"))
        #expect(!GATTSurveyPolicy.shouldRead("2a23"))
        #expect(GATTSurveyPolicy.initialValue(for: "2A25") == .redacted)

        // Even if a serial number reaches the policy, it is not passed through.
        let serial = Data("SERIAL-12345".utf8)
        #expect(GATTSurveyPolicy.value(for: "2A25", data: serial) == .redacted)

        let report = GATTSurveyReport(
            date: Date(timeIntervalSince1970: 1_796_662_800),
            bandName: "Band",
            discovery: .alreadyConnected,
            services: [.init(uuid: "180A", isPrimary: true, characteristics: [
                .init(uuid: "2A25", properties: ["read"], value: GATTSurveyPolicy.value(for: "2A25", data: serial)),
            ])],
            isComplete: true
        )
        #expect(!report.markdown().contains("SERIAL"))
        #expect(report.markdown().contains("value redacted"))
    }

    @Test func readsOnlyAllowlistedCharacteristics() {
        #expect(GATTSurveyPolicy.shouldRead("2A26"))
        #expect(GATTSurveyPolicy.shouldRead("abbafd01-e56a-484c-b832-8b17cf6cbfe8"))
        // The tracker channel and the unclassified service stay untouched.
        #expect(!GATTSurveyPolicy.shouldRead("ABBAFF02-E56A-484C-B832-8B17CF6CBFE8"))
        #expect(!GATTSurveyPolicy.shouldRead("AC2F0045-8182-4BE5-91E0-2992E6B40EBB"))
        #expect(!GATTSurveyPolicy.shouldRead("2A37"))
        #expect(GATTSurveyPolicy.value(for: "2A37", data: Data([0, 72])) == .notRead)
    }

    @Test func formatsTextAndBinaryValues() {
        #expect(GATTSurveyPolicy.value(for: "2A26", data: Data("67.20001\0".utf8)) == .text("67.20001"))
        let status = "ABBAFD02-E56A-484C-B832-8B17CF6CBFE8"
        #expect(GATTSurveyPolicy.value(for: status, data: Data([0x03, 0xFB])) == .hex("03 FB"))
    }

    @Test func namesCharacteristicProperties() {
        // read | notify | indicate encryption required
        #expect(GATTSurveyPolicy.propertyNames(0x02 | 0x10 | 0x200) == [
            "read",
            "notify",
            "indicate encryption required",
        ])
        #expect(GATTSurveyPolicy.propertyNames(0).isEmpty)
    }

    @Test func rendersMarkdown() {
        let report = GATTSurveyReport(
            date: Date(timeIntervalSince1970: 1_796_662_800),
            bandName: "Band",
            discovery: .scan(advertisedServices: ["180D", "FD62"]),
            services: [
                .init(uuid: "180D", isPrimary: true, characteristics: [
                    .init(uuid: "2A37", properties: ["notify"], value: .notRead),
                ]),
                .init(uuid: "4EEE1C00-4133-479B-8663-02C84BDC14BE", isPrimary: true, characteristics: []),
            ],
            isComplete: false
        )
        let markdown = report.markdown()
        #expect(markdown.contains("by scanning; advertised services: `180D`, `FD62`"))
        #expect(markdown.contains("Services: 2 (incomplete"))
        #expect(markdown.contains("- Service `180D` (Heart Rate)\n  - `2A37` Heart Rate Measurement: notify\n"))
        #expect(markdown.contains("`4EEE1C00-4133-479B-8663-02C84BDC14BE`\n  - no characteristics"))
    }
}
