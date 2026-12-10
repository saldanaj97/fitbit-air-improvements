import Foundation

/// The PSK identity the band sends in its DTLS handshake: `MD-<key ID, 8 hex>-<expiry, 8 hex>`
/// (20 ASCII bytes). It is sent in the clear and selects one of the two device keys.
public struct BandIdentity: Equatable, Sendable {
    public let keyID: UInt32
    /// The expiry field as sent. Its unit is not documented.
    public let expiryRaw: UInt32

    public init?(bytes: [UInt8]) {
        guard bytes.count == 20, let text = String(bytes: bytes, encoding: .ascii) else { return nil }
        let parts = text.split(separator: "-", omittingEmptySubsequences: false)
        guard parts.count == 3, parts[0] == "MD", parts[1].count == 8, parts[2].count == 8,
              parts[1].allSatisfy(\.isHexDigit), parts[2].allSatisfy(\.isHexDigit),
              let keyID = UInt32(parts[1], radix: 16), let expiry = UInt32(parts[2], radix: 16)
        else { return nil }
        self.keyID = keyID
        expiryRaw = expiry
    }

    /// The expiry as hex, as the band sent it.
    public var expiryHex: String { String(format: "0x%08X", expiryRaw) }

    /// The expiry read as Unix seconds. An inference: no source documents the unit.
    public var expiryIfUnixSeconds: Date { Date(timeIntervalSince1970: TimeInterval(expiryRaw)) }
}
