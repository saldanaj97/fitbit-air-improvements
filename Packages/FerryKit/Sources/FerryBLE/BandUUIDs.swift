import CoreBluetooth

/// Public GATT identifiers. Sources are listed in docs/research-notes.md.
public enum BandUUIDs {
    /// Standard Heart Rate Service and its measurement characteristic.
    public static var heartRateService: CBUUID { CBUUID(string: "180D") }
    public static var heartRateMeasurement: CBUUID { CBUUID(string: "2A37") }

    /// Golden Gate tracker service. Sources disagree between these two, so look for both.
    public static var trackerService: CBUUID { CBUUID(string: "ABBAFF00-E56A-484C-B832-8B17CF6CBFE8") }
    public static var trackerServiceShort: CBUUID { CBUUID(string: "FD62") }

    /// Services that identify a band already connected by another app (e.g. Google Health).
    public static var bandServices: [CBUUID] { [trackerService, trackerServiceShort, heartRateService] }
}
