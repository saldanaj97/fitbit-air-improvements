import Foundation

/// A read-only snapshot of the band's GATT table, rendered as Markdown for
/// docs/research-notes.md.
///
/// Redaction happens here, when the report is built, because the report leaves the phone:
/// only allowlisted characteristics carry a value, and identifying ones never do.
public struct GATTSurveyReport: Equatable, Sendable {
    public enum Discovery: Equatable, Sendable {
        /// Found with `retrieveConnectedPeripherals`, i.e. another app (Google Health) or
        /// Ferry itself already held a connection.
        case alreadyConnected
        /// Found by scanning; `advertisedServices` is what the band advertised.
        case scan(advertisedServices: [String])
    }

    public enum Value: Equatable, Sendable {
        /// Deliberately not read (not allowlisted, or the characteristic is not readable).
        case notRead
        /// Identifying data such as a serial number; never read or shown.
        case redacted
        case text(String)
        case hex(String)
        case readFailed(String)
    }

    public struct Characteristic: Equatable, Sendable {
        public let uuid: String
        public let properties: [String]
        public let value: Value

        public init(uuid: String, properties: [String], value: Value) {
            self.uuid = uuid
            self.properties = properties
            self.value = value
        }
    }

    public struct Service: Equatable, Sendable {
        public let uuid: String
        public let isPrimary: Bool
        public let characteristics: [Characteristic]

        public init(uuid: String, isPrimary: Bool, characteristics: [Characteristic]) {
            self.uuid = uuid
            self.isPrimary = isPrimary
            self.characteristics = characteristics
        }
    }

    public let date: Date
    public let bandName: String
    public let discovery: Discovery
    public let services: [Service]
    /// False when the survey timed out before every service answered.
    public let isComplete: Bool

    public init(date: Date, bandName: String, discovery: Discovery, services: [Service], isComplete: Bool) {
        self.date = date
        self.bandName = bandName
        self.discovery = discovery
        self.services = services
        self.isComplete = isComplete
    }

    public func markdown() -> String {
        var lines = [
            "### GATT survey, \(bandName), \(date.formatted(.iso8601.year().month().day()))",
            "",
            "- Found: \(discoveryDescription)",
            "- Services: \(services.count)\(isComplete ? "" : " (incomplete: the survey timed out)")",
            "",
        ]
        for service in services {
            let label = GATTNames.name(for: service.uuid).map { " (\($0))" } ?? ""
            lines.append("- Service `\(service.uuid)`\(label)\(service.isPrimary ? "" : ", secondary")")
            if service.characteristics.isEmpty { lines.append("  - no characteristics") }
            for characteristic in service.characteristics {
                let name = GATTNames.name(for: characteristic.uuid).map { " \($0)" } ?? ""
                let properties = characteristic.properties.joined(separator: ", ")
                var line = "  - `\(characteristic.uuid)`\(name): \(properties)"
                switch characteristic.value {
                case .notRead: break
                case .redacted: line += "; value redacted"
                case let .text(text): line += "; value \"\(text)\""
                case let .hex(hex): line += "; value `\(hex)`"
                case let .readFailed(message): line += "; read failed (\(message))"
                }
                lines.append(line)
            }
        }
        return lines.joined(separator: "\n") + "\n"
    }

    private var discoveryDescription: String {
        switch discovery {
        case .alreadyConnected:
            "already connected (`retrieveConnectedPeripherals`); advertisement not captured"
        case let .scan(advertised):
            "by scanning; advertised services: "
                + (advertised.isEmpty ? "none" : advertised.map { "`\($0)`" }.joined(separator: ", "))
        }
    }
}

/// Which characteristics the survey may read, and how their values are shown.
public enum GATTSurveyPolicy {
    /// Device Information fields that identify the model and firmware, not the unit,
    /// plus the link-status characteristics, which are readable without a DTLS session.
    static let readable: Set<String> = [
        "2A24", // Model Number
        "2A26", // Firmware Revision
        "2A27", // Hardware Revision
        "2A28", // Software Revision
        "2A29", // Manufacturer Name
        "2A50", // PnP ID
        "ABBAFD01-E56A-484C-B832-8B17CF6CBFE8",
        "ABBAFD02-E56A-484C-B832-8B17CF6CBFE8",
    ]

    /// Serial Number and System ID identify this particular band.
    static let identifying: Set<String> = ["2A25", "2A23"]

    static let textual: Set<String> = ["2A24", "2A26", "2A27", "2A28", "2A29"]

    public static func shouldRead(_ uuid: String) -> Bool {
        readable.contains(uuid.uppercased())
    }

    /// The value to report for a characteristic before or without reading it.
    public static func initialValue(for uuid: String) -> GATTSurveyReport.Value {
        identifying.contains(uuid.uppercased()) ? .redacted : .notRead
    }

    /// The value to report for data read from a characteristic.
    public static func value(for uuid: String, data: Data) -> GATTSurveyReport.Value {
        let uuid = uuid.uppercased()
        guard readable.contains(uuid) else { return initialValue(for: uuid) }
        if textual.contains(uuid), let text = String(data: data, encoding: .utf8) {
            return .text(text.trimmingCharacters(in: .controlCharacters))
        }
        return .hex(data.map { String(format: "%02X", $0) }.joined(separator: " "))
    }

    /// Names for `CBCharacteristicProperties` raw values, in bit order.
    public static func propertyNames(_ rawValue: UInt) -> [String] {
        let names = [
            "broadcast", "read", "write without response", "write", "notify", "indicate",
            "authenticated signed writes", "extended properties",
        ]
        var result = names.enumerated().filter { rawValue & (1 << $0.offset) != 0 }.map(\.element)
        if rawValue & 0x100 != 0 { result.append("notify encryption required") }
        if rawValue & 0x200 != 0 { result.append("indicate encryption required") }
        return result
    }
}

enum GATTNames {
    static func name(for uuid: String) -> String? {
        names[uuid.uppercased()]
    }

    private static let names = [
        "1800": "Generic Access",
        "1801": "Generic Attribute",
        "180A": "Device Information",
        "180D": "Heart Rate",
        "180F": "Battery",
        "FD62": "Golden Gate tracker, 16-bit",
        "2A23": "System ID",
        "2A24": "Model Number",
        "2A25": "Serial Number",
        "2A26": "Firmware Revision",
        "2A27": "Hardware Revision",
        "2A28": "Software Revision",
        "2A29": "Manufacturer Name",
        "2A37": "Heart Rate Measurement",
        "2A38": "Body Sensor Location",
        "2A39": "Heart Rate Control Point",
        "2A50": "PnP ID",
        "ABBAFD00-E56A-484C-B832-8B17CF6CBFE8": "link status",
        "ABBAFD01-E56A-484C-B832-8B17CF6CBFE8": "connection configuration",
        "ABBAFD02-E56A-484C-B832-8B17CF6CBFE8": "connection status",
        "ABBAFF00-E56A-484C-B832-8B17CF6CBFE8": "Golden Gate tracker",
        "ABBAFF01-E56A-484C-B832-8B17CF6CBFE8": "tracker, phone to band",
        "ABBAFF02-E56A-484C-B832-8B17CF6CBFE8": "tracker, band to phone",
        "AC2F0045-8182-4BE5-91E0-2992E6B40EBB": "Golden Gate GATT-cache confirmation",
    ]
}
