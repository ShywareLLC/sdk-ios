import CryptoKit
import Foundation

/// A device's ML-DSA-65 (FIPS 204) signing key for one poll or scope, kept as
/// its 32-byte seed: the one signature scheme every Shyware ledger verifies
/// (core protocol/pqsig). The same seed gives the same key on web, Android
/// and core. Its surface mirrors CryptoKit's signing keys (rawRepresentation,
/// publicKey.rawRepresentation, signature(for:)), so callers keep one shape.
public struct VoterKey {
    /// Raw FIPS 204 public key (1952 bytes).
    public struct PublicKey {
        public let rawRepresentation: Data

        public init(rawRepresentation: Data) throws {
            _ = try MLDSA65.PublicKey(rawRepresentation: rawRepresentation)
            self.rawRepresentation = rawRepresentation
        }

        /// Whether `signature` is this key's pure ML-DSA-65 signature of `data` (empty context).
        public func isValidSignature(_ signature: Data, for data: Data) -> Bool {
            (try? MLDSA65.PublicKey(rawRepresentation: rawRepresentation).isValidSignature(signature, for: data)) ?? false
        }
    }

    /// The 32-byte seed: everything that needs storing (it is the private key).
    public let rawRepresentation: Data
    public let publicKey: PublicKey
    private let key: MLDSA65.PrivateKey

    /// A fresh key.
    public init() {
        var seed = Data(count: 32)
        let status = seed.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
        precondition(status == errSecSuccess, "SecRandomCopyBytes failed")
        // A 32-byte seed always gives a key.
        try! self.init(rawRepresentation: seed)
    }

    /// The key for a stored 32-byte seed.
    public init(rawRepresentation seed: Data) throws {
        guard seed.count == 32 else { throw CryptoKitError.incorrectKeySize }
        key = try MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: nil)
        rawRepresentation = seed
        publicKey = try PublicKey(rawRepresentation: key.publicKey.rawRepresentation)
    }

    /// Raw public key, hex (3904 characters): voter_pub_key / device_pub_key.
    public var publicKeyHex: String { publicKey.rawRepresentation.map { String(format: "%02x", $0) }.joined() }

    /// Pure ML-DSA-65, empty context (3309 bytes).
    public func signature(for data: Data) throws -> Data { try key.signature(for: data) }
}
