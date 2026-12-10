import Foundation
import Security

/// The band's two device keys (16 bytes each) and their 32-bit key IDs.
///
/// They live in the keychain on this device only. Nothing here ever logs, prints or
/// describes the key bytes or key IDs: the descriptions below are redacted.
public struct BandKeys: Sendable {
    public enum Slot: Int, Sendable {
        case primary = 0
        case secondary = 1

        public var name: String {
            switch self {
            case .primary: "primary"
            case .secondary: "secondary"
            }
        }
    }

    public enum Failure: Error, Equatable, Sendable {
        case invalid
        case keychain(OSStatus)
    }

    let ids: [UInt32]
    let keys: [UInt8]

    /// - Parameters: primary and secondary key IDs and 16-byte keys.
    init(primaryID: UInt32, primary: [UInt8], secondaryID: UInt32, secondary: [UInt8]) throws {
        guard primary.count == 16, secondary.count == 16, primaryID != secondaryID else { throw Failure.invalid }
        ids = [primaryID, secondaryID]
        keys = primary + secondary
    }

    static let service = "dev.juansaldana.ferry.band-keys"
    static let account = "band"

    /// The on-disk shape, shared by the keychain item and the debug import file. Key IDs are
    /// decimal, as the account response gives them; keys are base64.
    struct Stored: Codable {
        let primaryKey: String
        let primaryKeyId: UInt32
        let secondaryKey: String
        let secondaryKeyId: UInt32
    }

    init(stored: Stored) throws {
        guard let primary = Data(base64Encoded: stored.primaryKey),
              let secondary = Data(base64Encoded: stored.secondaryKey)
        else { throw Failure.invalid }
        try self.init(
            primaryID: stored.primaryKeyId,
            primary: Array(primary),
            secondaryID: stored.secondaryKeyId,
            secondary: Array(secondary)
        )
    }

    var stored: Stored {
        Stored(
            primaryKey: Data(keys[0 ..< 16]).base64EncodedString(),
            primaryKeyId: ids[0],
            secondaryKey: Data(keys[16 ..< 32]).base64EncodedString(),
            secondaryKeyId: ids[1]
        )
    }

    private static var baseQuery: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: false,
        ]
    }

    /// The keys from the keychain, or nil when none are stored.
    public static func load() throws -> BandKeys? {
        var query = baseQuery
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else { throw Failure.keychain(status) }
        let stored = try JSONDecoder().decode(Stored.self, from: data)
        return try BandKeys(stored: stored)
    }

    /// Stores the keys: this device only, readable after the first unlock, never synced.
    func save() throws {
        let data = try JSONEncoder().encode(stored)
        let update = SecItemUpdate(Self.baseQuery as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if update == errSecSuccess { return }
        guard update == errSecItemNotFound else { throw Failure.keychain(update) }
        var add = Self.baseQuery
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else { throw Failure.keychain(status) }
    }

    /// The slot whose key ID is `id`, if any.
    func slot(for id: UInt32) -> Slot? {
        ids.firstIndex(of: id).flatMap(Slot.init(rawValue:))
    }
}

extension BandKeys: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String { "BandKeys(<redacted>)" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: []) }
}

#if DEBUG
    public extension BandKeys {
        enum ImportOutcome: Equatable, Sendable {
            case noFile
            case imported
            case invalidFile
            case keychainFailed(OSStatus)
        }

        /// Where `scripts/load-band-keys` puts the import file: Caches, which is not backed up.
        static var importURL: URL {
            URL.cachesDirectory.appending(path: "band-keys-import.json")
        }

        /// Debug builds only: moves keys copied from the Mac into the keychain, then deletes the
        /// file whatever the outcome. Release builds have no way to load keys.
        static func importPendingFile(at url: URL = importURL) -> ImportOutcome {
            guard FileManager.default.fileExists(atPath: url.path) else { return .noFile }
            defer { try? FileManager.default.removeItem(at: url) }
            guard let data = try? Data(contentsOf: url),
                  let stored = try? JSONDecoder().decode(Stored.self, from: data),
                  let keys = try? BandKeys(stored: stored)
            else { return .invalidFile }
            do {
                try keys.save()
                return .imported
            } catch let Failure.keychain(status) {
                return .keychainFailed(status)
            } catch {
                return .invalidFile
            }
        }
    }
#endif
