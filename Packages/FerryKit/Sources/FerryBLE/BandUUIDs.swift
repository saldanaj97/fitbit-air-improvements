import CoreBluetooth

/// Public GATT identifiers. Sources are listed in docs/research-notes.md.
public enum BandUUIDs {
    /// Standard Heart Rate Service and its measurement characteristic.
    public static var heartRateService: CBUUID { CBUUID(string: "180D") }
    public static var heartRateMeasurement: CBUUID { CBUUID(string: "2A37") }

    /// Golden Gate tracker service: `ABBAFF00` in the GATT table, `FD62` in the advertisement
    /// (firmware 67.20001.253.2). Look for both, in case later firmware moves the service.
    public static var trackerService: CBUUID { CBUUID(string: "ABBAFF00-E56A-484C-B832-8B17CF6CBFE8") }
    public static var trackerServiceShort: CBUUID { CBUUID(string: "FD62") }

    /// Golden Gate tracker channel, named by direction: the phone writes `ABBAFF01` (write
    /// without response) and the band notifies on `ABBAFF02`.
    public static var trackerToBand: CBUUID { CBUUID(string: "ABBAFF01-E56A-484C-B832-8B17CF6CBFE8") }
    public static var trackerFromBand: CBUUID { CBUUID(string: "ABBAFF02-E56A-484C-B832-8B17CF6CBFE8") }

    /// Services that identify a band already connected by another app (e.g. Google Health).
    /// Heart Rate is left out: any HR strap the phone is connected to would match it.
    public static var bandServices: [CBUUID] { [trackerService, trackerServiceShort] }

    /// What to scan for. The band advertises `FD62`; other HR devices nearby also advertise
    /// `180D`, so scanning for Heart Rate can connect to the wrong device.
    public static var advertisedService: CBUUID { trackerServiceShort }
}
