import CryptoKit
import Foundation

/// A device's ML-DSA-65 (FIPS 204) signing key for one poll or scope, kept as
/// its 32-byte seed: the one signature scheme every Shyware ledger verifies
/// (core protocol/pqsig). The same seed gives the same key on web, Android
/// and core. Its surface mirrors CryptoKit's signing keys (rawRepresentation,
/// publicKey.rawRepresentation, signature(for:)), so callers keep one shape.
///
/// iOS/macOS 26 sign with CryptoKit's MLDSA65; earlier versions with the
/// bundled @noble/post-quantum engine in JavaScriptCore (MLDSAJavaScript),
/// the web SDK's code. Same seed, same public key, signatures either verifies.
public struct VoterKey {
    public static let publicKeyBytes = 1952
    public static let signatureBytes = 3309

    /// Raw FIPS 204 public key (1952 bytes).
    public struct PublicKey {
        public let rawRepresentation: Data

        public init(rawRepresentation: Data) throws {
            guard rawRepresentation.count == VoterKey.publicKeyBytes else { throw CryptoKitError.incorrectKeySize }
            if #available(iOS 26.0, macOS 26.0, *) {
                _ = try MLDSA65.PublicKey(rawRepresentation: rawRepresentation)
            }
            self.rawRepresentation = rawRepresentation
        }

        /// Whether `signature` is this key's pure ML-DSA-65 signature of `data` (empty context).
        public func isValidSignature(_ signature: Data, for data: Data) -> Bool {
            guard signature.count == VoterKey.signatureBytes else { return false }
            if #available(iOS 26.0, macOS 26.0, *) {
                return (try? MLDSA65.PublicKey(rawRepresentation: rawRepresentation).isValidSignature(signature, for: data)) ?? false
            }
            return MLDSAJavaScript.shared.isValidSignature(signature, for: data, publicKey: rawRepresentation)
        }
    }

    /// The 32-byte seed: everything that needs storing (it is the private key).
    public let rawRepresentation: Data
    public let publicKey: PublicKey
    /// CryptoKit's MLDSA65.PrivateKey on 26+ (typed Any: the type doesn't
    /// exist earlier); nil means the JavaScriptCore engine signs.
    private let cryptoKitKey: Any?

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
        try self.init(seed: seed, engine: .automatic)
    }

    enum Engine { case automatic, javaScript }

    /// `engine: .javaScript` forces the pre-26 path (tests run both on 26).
    init(seed: Data, engine: Engine) throws {
        guard seed.count == 32 else { throw CryptoKitError.incorrectKeySize }
        rawRepresentation = seed
        if engine == .automatic, #available(iOS 26.0, macOS 26.0, *) {
            let key = try MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: nil)
            cryptoKitKey = key
            publicKey = try PublicKey(rawRepresentation: key.publicKey.rawRepresentation)
        } else {
            cryptoKitKey = nil
            publicKey = try PublicKey(rawRepresentation: MLDSAJavaScript.shared.publicKey(seed: seed))
        }
    }

    /// Whether this key signs with the bundled JavaScriptCore engine (below 26).
    var usesJavaScriptEngine: Bool { cryptoKitKey == nil }

    /// Raw public key, hex (3904 characters): voter_pub_key / device_pub_key.
    public var publicKeyHex: String { publicKey.rawRepresentation.map { String(format: "%02x", $0) }.joined() }

    /// Pure ML-DSA-65, empty context (3309 bytes).
    public func signature(for data: Data) throws -> Data {
        if #available(iOS 26.0, macOS 26.0, *), let key = cryptoKitKey as? MLDSA65.PrivateKey {
            return try key.signature(for: data)
        }
        return try MLDSAJavaScript.shared.signature(seed: rawRepresentation, message: data)
    }
}
