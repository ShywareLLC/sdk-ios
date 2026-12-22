import CryptoKit
import Foundation

/// Sealing this phone's delegated enclave credential to a browser it approves
/// (relay web_session.go): the browser then attests its own ballot keys under
/// this phone's verification, until the approval ends, without a scan of its
/// own. Same wire format as the web SDK's browserDelegation.js and the Android
/// SDK's BrowserDelegation:
/// base64url(ephemeral P-256 point || 12-byte nonce || AES-256-GCM ciphertext+tag),
/// key = HKDF-SHA256(ECDH x, salt = session id, info = "shyware-web-delegation-v1"),
/// aad = session id, plaintext = sorted-key JSON of the enclave's response.
///
/// v2, post-quantum: the browser's key is X-Wing (MLKEM768-X25519). Its public
/// key comes through the relay (`browser_key_xwing`), and its SHA-256 commitment
/// from the browser's QR code, so the relay can't swap it. Credential:
/// base64url(0x02 || HPKE enc (1120) || ciphertext+tag), HPKE base mode with
/// X-Wing / HKDF-SHA256 / AES-256-GCM, info "shyware-web-delegation-v2",
/// aad = session id, same plaintext. iOS 26 / macOS 26 and later.
public enum BrowserDelegation {
    public static let info = "shyware-web-delegation-v1"
    public static let infoV2 = "shyware-web-delegation-v2"

    /// base64url(SHA-256(raw X-Wing public key)): what a v2 QR code carries.
    public static func commitment(ofBrowserKey encoded: String) -> String? {
        guard let raw = Data(base64URLEncoded: encoded) else { return nil }
        return Data(SHA256.hash(data: raw)).base64URLEncodedString()
    }

    /// Whether a v2 QR code's `commitment` names the relay's `browserKeyXWing`.
    public static func browserKeyMatches(_ browserKeyXWing: String, commitment: String) -> Bool {
        guard let raw = Data(base64URLEncoded: browserKeyXWing), raw.count == 1216,
              let mine = Self.commitment(ofBrowserKey: browserKeyXWing) else { return false }
        return Data(mine.utf8) == Data(commitment.utf8)
    }

    /// Seals `credential` to a v2 browser's X-Wing key (checked first against its commitment).
    @available(iOS 26.0, macOS 26.0, *)
    public static func sealV2(browserKeyXWing encoded: String, sessionId: String, credential: [String: String]) throws -> String {
        guard let raw = Data(base64URLEncoded: encoded), raw.count == 1216 else { throw ShywareError.invalidInput("Malformed browser key") }
        let publicKey = try XWingMLKEM768X25519.PublicKey(raw, kem: .XWingMLKEM768X25519)
        var sender = try HPKE.Sender(recipientKey: publicKey, ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256, info: Data(infoV2.utf8))
        let ciphertext = try sender.seal(try plaintext(credential), authenticating: Data(sessionId.utf8))
        return (Data([2]) + sender.encapsulatedKey + ciphertext).base64URLEncodedString()
    }

    /// The browser's key from `browser_key` (base64url uncompressed point), or nil if malformed.
    public static func browserKey(_ encoded: String) -> P256.KeyAgreement.PublicKey? {
        guard let raw = Data(base64URLEncoded: encoded), raw.count == 65, raw.first == 4 else { return nil }
        return try? P256.KeyAgreement.PublicKey(x963Representation: raw)
    }

    /// Seals `credential` (device_id, secret_hex, identity_key_hex, expires_at) to the browser's key.
    public static func seal(browserKey: String, sessionId: String, credential: [String: String]) throws -> String {
        try seal(browserKey: browserKey, sessionId: sessionId, credential: credential,
                 ephemeral: P256.KeyAgreement.PrivateKey(), nonce: AES.GCM.Nonce())
    }

    /// Deterministic form for the cross-platform vector.
    static func seal(browserKey encoded: String, sessionId: String, credential: [String: String],
                     ephemeral: P256.KeyAgreement.PrivateKey, nonce: AES.GCM.Nonce) throws -> String {
        guard let peer = browserKey(encoded) else { throw ShywareError.invalidInput("Malformed browser key") }
        let shared = try ephemeral.sharedSecretFromKeyAgreement(with: peer)
        let key = shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: Data(sessionId.utf8), sharedInfo: Data(info.utf8), outputByteCount: 32)
        let box = try AES.GCM.seal(try plaintext(credential), using: key, nonce: nonce, authenticating: Data(sessionId.utf8))
        return (ephemeral.publicKey.x963Representation + Data(nonce) + box.ciphertext + box.tag).base64URLEncodedString()
    }

    /// What the browser's QR code holds: `shyware-approve:v1:<session>.<code>.<browser_key>`,
    /// or `shyware-approve:v2:<session>.<code>.<commitment>`, where `browserKey`
    /// is the commitment (43 characters); `VotingClient.approveWebSession` takes either.
    public struct ApprovalQR: Equatable, Sendable {
        public let sessionId: String
        public let code: String
        public let browserKey: String
        public var version: Int = 1
    }

    /// The browser's QR code, or nil if `text` isn't one. The key is taken
    /// from the browser's screen, never from the relay.
    public static func parseQR(_ text: String) -> ApprovalQR? {
        let version = text.hasPrefix("shyware-approve:v1:") ? 1 : text.hasPrefix("shyware-approve:v2:") ? 2 : 0
        guard version > 0 else { return nil }
        let parts = text.dropFirst("shyware-approve:v1:".count).split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 3,
              parts[0].range(of: "^[A-Za-z0-9_-]{16,64}$", options: .regularExpression) != nil,
              parts[1].range(of: "^[0-9]{2}$", options: .regularExpression) != nil else { return nil }
        if version == 1 {
            guard browserKey(parts[2]) != nil else { return nil }
        } else {
            guard parts[2].range(of: "^[A-Za-z0-9_-]{43}$", options: .regularExpression) != nil else { return nil }
        }
        return ApprovalQR(sessionId: parts[0], code: parts[1], browserKey: parts[2], version: version)
    }

    /// The browser's proof it opened the credential:
    /// HMAC-SHA256(secret, "shyware-delegation-received-v1\n<session>"), hex.
    public static func receipt(secretHex: String, sessionId: String) -> String? {
        guard let secret = Data(hexString: secretHex) else { return nil }
        return HMAC<SHA256>.authenticationCode(for: Data("shyware-delegation-received-v1\n\(sessionId)".utf8), using: SymmetricKey(data: secret))
            .map { String(format: "%02x", $0) }.joined()
    }

    /// Sorted keys, no whitespace: the same bytes on every platform.
    static func plaintext(_ credential: [String: String]) throws -> Data {
        let fields = try ["device_id", "expires_at", "identity_key_hex", "secret_hex"].map { name -> String in
            guard let value = credential[name], value.unicodeScalars.allSatisfy({ (0x20...0x7e).contains($0.value) && $0 != "\"" && $0 != "\\" }) else {
                throw ShywareError.invalidInput("Malformed delegated credential")
            }
            return "\"\(name)\":\"\(value)\""
        }
        return Data(("{" + fields.joined(separator: ",") + "}").utf8)
    }
}

extension Data {
    init?(base64URLEncoded text: String) {
        var base64 = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        base64 += String(repeating: "=", count: (4 - base64.count % 4) % 4)
        self.init(base64Encoded: base64)
    }

    func base64URLEncodedString() -> String {
        base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
