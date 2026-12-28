import CryptoKit
import Foundation

/// One of a person's devices hands keys to another of theirs (web
/// clients/utilities/deviceLink.js, Android DeviceLink.kt; relay
/// adapters/server/deviceLinkRoutes.cjs). For people with several devices, not
/// for lost ones: the device with the keys seals them to a key only the new
/// device holds, through a relay that can't open them. Both then hold the same
/// keys, for good.
///
/// The new device shows "shyware-link:1:<link_id>:<commitment>" as a QR code
/// (`create`); the device with the keys scans it, accepts the relay's key only
/// if it matches the commitment, and sends (`send`). Both show the same
/// six-digit confirmation. Wire format as the web SDK's (ML-KEM-768,
/// HKDF-SHA256 with the link id as salt and info "shyware-device-link-v1",
/// AES-256-GCM with the link id as AAD). ML-KEM is CryptoKit's on iOS 26 and
/// the bundled noble build below it, as for notes.
public enum DeviceLink {
    public static let info = "shyware-device-link-v1"
    static let kemPublicBytes = 1184, kemCiphertextBytes = 1088

    public struct QR: Equatable, Sendable { public let linkId: String; public let commitment: String }
    public struct Opened: @unchecked Sendable { public let payload: [String: Any]; public let confirmation: String }
    public struct Sealed: Sendable { public let sealed: String; public let confirmation: String }
    public struct Refusal: Error, LocalizedError { public let message: String; public var errorDescription: String? { message } }

    public static func commitment(publicKey: Data) -> String { Data(SHA256.hash(data: publicKey)).base64URLEncodedString() }
    public static func qr(linkId: String, commitment: String) -> String { "shyware-link:1:\(linkId):\(commitment)" }
    public static func parseQR(_ text: String) -> QR? {
        let t = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard t.range(of: "^shyware-link:1:[A-Za-z0-9_-]{16,64}:[A-Za-z0-9_-]{43}$", options: .regularExpression) != nil else { return nil }
        let parts = t.split(separator: ":").map(String.init)
        return QR(linkId: parts[2], commitment: parts[3])
    }

    public static func confirmation(sharedSecret: Data) -> String {
        let d = Data(SHA256.hash(data: Data("shyware-device-link-confirm-v1\0".utf8) + sharedSecret))
        let n = d.prefix(4).reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
        let s = String(n % 1_000_000)
        return String(repeating: "0", count: 6 - s.count) + s
    }

    private static func aesKey(_ sharedSecret: Data, _ linkId: String) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: sharedSecret), salt: Data(linkId.utf8), info: Data(info.utf8), outputByteCount: 32)
    }

    static func kemPublicKey(seed: Data) throws -> Data {
        if #available(iOS 26.0, macOS 26.0, *) { return try MLKEM768.PrivateKey(seedRepresentation: seed, publicKey: nil).publicKey.rawRepresentation }
        return try MLDSAJavaScript.shared.kemPublicKey(seed: seed)
    }

    /// Seals `payload` to a link key (raw ML-KEM-768 public key).
    public static func seal(linkKey: Data, linkId: String, payload: [String: Any]) throws -> Sealed {
        guard linkKey.count == kemPublicBytes else { throw Refusal(message: "not a link key") }
        let ct: Data, ss: Data
        if #available(iOS 26.0, macOS 26.0, *) {
            let r = try MLKEM768.PublicKey(rawRepresentation: linkKey).encapsulate()
            ct = r.encapsulated; ss = r.sharedSecret.withUnsafeBytes { Data($0) }
        } else {
            let r = try MLDSAJavaScript.shared.kemEncapsulate(publicKey: linkKey)
            ct = r.cipherText; ss = r.sharedSecret
        }
        let box = try AES.GCM.seal(try JSONSerialization.data(withJSONObject: payload), using: aesKey(ss, linkId), authenticating: Data(linkId.utf8))
        guard let combined = box.combined else { throw Refusal(message: "seal failed") }
        return Sealed(sealed: (ct + combined).base64URLEncodedString(), confirmation: confirmation(sharedSecret: ss))
    }

    /// Opens a sealed payload with the link's 64-byte ML-KEM seed.
    public static func open(kemSeed: Data, linkId: String, sealed: String) throws -> Opened {
        guard let raw = Data(base64URLEncoded: sealed), raw.count >= kemCiphertextBytes + 12 + 16 else { throw Refusal(message: "not a sealed link") }
        let ct = raw.prefix(kemCiphertextBytes)
        let ss: Data
        if #available(iOS 26.0, macOS 26.0, *) {
            ss = try MLKEM768.PrivateKey(seedRepresentation: kemSeed, publicKey: nil).decapsulate(ct).withUnsafeBytes { Data($0) }
        } else {
            ss = try MLDSAJavaScript.shared.kemDecapsulate(seed: kemSeed, cipherText: ct)
        }
        let plain = try AES.GCM.open(try AES.GCM.SealedBox(combined: raw.dropFirst(kemCiphertextBytes)), using: aesKey(ss, linkId), authenticating: Data(linkId.utf8))
        guard let payload = try JSONSerialization.jsonObject(with: plain) as? [String: Any] else { throw Refusal(message: "not a sealed link") }
        return Opened(payload: payload, confirmation: confirmation(sharedSecret: ss))
    }

    /// Where the consumer mounts deviceLinkRoutes (e.g. "https://oneway.wiki/api/notes"), with its sign-in headers.
    public final class Relay: @unchecked Sendable {
        let root: String
        let session: URLSession
        let headers: @Sendable () async -> [String: String]
        public init(base: String, session: URLSession = .shared, headers: @escaping @Sendable () async -> [String: String] = { [:] }) {
            root = base.hasSuffix("/") ? String(base.dropLast()) : base; self.session = session; self.headers = headers
        }
        func call(_ path: String, body: [String: Any]? = nil) async throws -> [String: Any] {
            guard let url = URL(string: root + path) else { throw Refusal(message: "invalid relay URL") }
            var req = URLRequest(url: url)
            for (k, v) in await headers() { req.setValue(v, forHTTPHeaderField: k) }
            if let body {
                req.httpMethod = "POST"; req.setValue("application/json", forHTTPHeaderField: "Content-Type")
                req.httpBody = try JSONSerialization.data(withJSONObject: body)
            }
            let (data, response) = try await session.data(for: req)
            let out = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
            let status = (response as? HTTPURLResponse)?.statusCode ?? 0
            guard (200..<300).contains(status) else { throw Refusal(message: out["error"] as? String ?? "HTTP \(status)") }
            return out
        }
    }

    /// The new device's link: show `qr`, then `wait()` for what the other device sends.
    public struct Pending: @unchecked Sendable {
        let relay: Relay; public let linkId: String; public let qr: String; let pickup: String; let kemSeed: Data
        public func wait(interval: Duration = .milliseconds(1500)) async throws -> Opened {
            while true {
                try Task.checkCancellation()
                let out = try await relay.call("/link/\(linkId)/pickup", body: ["pickup": pickup])
                if let sealed = out["sealed"] as? String { return try DeviceLink.open(kemSeed: kemSeed, linkId: linkId, sealed: sealed) }
                try await Task.sleep(for: interval)
            }
        }
    }

    /// The new device's half.
    public static func create(relay: Relay) async throws -> Pending {
        var seed = Data(count: 64)
        let status = seed.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 64, $0.baseAddress!) }
        guard status == errSecSuccess else { throw Refusal(message: "no randomness") }
        let pub = try kemPublicKey(seed: seed)
        let out = try await relay.call("/link", body: ["link_key": pub.base64URLEncodedString()])
        guard let id = out["link_id"] as? String, id.range(of: "^[A-Za-z0-9_-]{16,64}$", options: .regularExpression) != nil,
              let pickup = out["pickup"] as? String else { throw Refusal(message: "unexpected link response") }
        return Pending(relay: relay, linkId: id, qr: qr(linkId: id, commitment: commitment(publicKey: pub)), pickup: pickup, kemSeed: seed)
    }

    /// The device with the keys: seals `payload` to the device showing `qrText`. Returns the confirmation to show.
    public static func send(relay: Relay, qrText: String, payload: [String: Any]) async throws -> String {
        guard let qr = parseQR(qrText) else { throw Refusal(message: "not a device link code") }
        let out = try await relay.call("/link/\(qr.linkId)")
        guard let key = Data(base64URLEncoded: out["link_key"] as? String ?? ""), key.count == kemPublicBytes, commitment(publicKey: key) == qr.commitment
        else { throw Refusal(message: "the relay's key is not the one on the other device's screen") }
        let sealed = try seal(linkKey: key, linkId: qr.linkId, payload: payload)
        _ = try await relay.call("/link/\(qr.linkId)/sealed", body: ["sealed": sealed.sealed])
        return sealed.confirmation
    }
}
