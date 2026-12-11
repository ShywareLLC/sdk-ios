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
public enum BrowserDelegation {
    public static let info = "shyware-web-delegation-v1"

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

    /// What the browser's QR code holds: `shyware-approve:v1:<session>.<code>.<browser_key>`.
    public struct ApprovalQR: Equatable, Sendable {
        public let sessionId: String
        public let code: String
        public let browserKey: String
    }

    /// The browser's QR code, or nil if `text` isn't one. The key is taken
    /// from the browser's screen, never from the relay.
    public static func parseQR(_ text: String) -> ApprovalQR? {
        let prefix = "shyware-approve:v1:"
        guard text.hasPrefix(prefix) else { return nil }
        let parts = text.dropFirst(prefix.count).split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 3,
              parts[0].range(of: "^[A-Za-z0-9_-]{16,64}$", options: .regularExpression) != nil,
              parts[1].range(of: "^[0-9]{2}$", options: .regularExpression) != nil,
              browserKey(parts[2]) != nil else { return nil }
        return ApprovalQR(sessionId: parts[0], code: parts[1], browserKey: parts[2])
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
