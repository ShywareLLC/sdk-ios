import CryptoKit
import Foundation
import Security

// MARK: - Enclave IDV attestation client
//
// Talks to the independent OCI AMD SEV-SNP confidential-computing attestation
// service ("the enclave") that replaces the previous trust model where the
// backend/operator held the Didit-attesting Ed25519 private key directly.
// The enclave generates and retains its own Ed25519 signing keypair on first
// boot — nothing outside the enclave ever holds the private key — and
// independently re-verifies the Didit session against Didit's real session
// API before signing, rather than trusting the caller's claim that the
// session is valid.
//
// Wire contract (matches the enclave's actual deployed API):
//   POST /attest
//   Request:  {"session_id": "...", "voter_pub_key": "...", "poll_id": "..."}
//   Response: {"idv_attestation_sig": "<hex>", "identity_hash": "<hex>",
//              "voter_pub_key": "...", "poll_id": "...", "session_id": "..."}
//
// identity_hash is computed by the enclave from Didit's id_verification
// document data (document_type + issuing country + document_number) --
// Didit's real API has no "person_id" field, so this document key is the
// closest real stable-across-sessions signal it actually provides. Raw
// document data never leaves the enclave; only this one-way hash does.
// idv_attestation_sig covers sha256(voter_pub_key || poll_id ||
// identity_hash) -- bare concatenation, no separator, matching
// services/identity/didit.go's diditDeviceAttestMessage exactly. Both
// idv_attestation_sig and identity_hash must be included on the resulting
// ballot's wire data (see VotingClient.buildBallot) -- the chain has no way
// to recompute identity_hash itself, only to verify the signature over it.
public struct EnclaveAttestationResponse: Decodable, Sendable {
    public let idvAttestationSigHex: String
    public let identityHash: String
    public let voterPubKey: String
    public let pollId: String
    public let sessionId: String
    /// The enclave's ML-DSA-65 binding of a hybrid key (base64), when one was sent.
    public let idvAttestationSigPq: String?

    enum CodingKeys: String, CodingKey {
        case idvAttestationSigPq = "idv_attestation_sig_pq"
        case idvAttestationSigHex = "idv_attestation_sig"
        case identityHash = "identity_hash"
        case voterPubKey = "voter_pub_key"
        case pollId = "poll_id"
        case sessionId = "session_id"
    }
}

public enum EnclaveAttestationError: Error, LocalizedError {
    case invalidURL
    case httpError(statusCode: Int, body: String)
    case invalidSignatureHex
    case pinningFailed

    public var errorDescription: String? {
        switch self {
        case .invalidURL: return "Invalid enclave attestation URL"
        case .httpError(let code, let body): return "Enclave attestation HTTP \(code): \(body)"
        case .invalidSignatureHex: return "Enclave returned a non-hex idv_attestation_sig"
        case .pinningFailed: return "Enclave TLS certificate did not match the pinned public key"
        }
    }
}

/// Client for the IDV attestation enclave's `POST /attest` endpoint.
///
/// TLS: the enclave currently serves a self-signed certificate (documented,
/// accepted limitation of the current deployment — not something this SDK
/// works around insecurely). This client pins to that ONE certificate's
/// public key via `EnclaveCertificatePinningDelegate` rather than disabling
/// TLS validation outright. Pinning is scoped to this client's dedicated
/// `URLSession` / this one host only — it never weakens validation for any
/// other request the SDK makes (e.g. `VotingClient`'s own `URLSession.shared`
/// use for the real relay/API is untouched).
public actor EnclaveAttestationClient {
    private let baseURL: String
    private let session: URLSession
    /// Tests only: URLProtocol classes for the enclave session (nil in apps).
    nonisolated(unsafe) static var testProtocolClasses: [AnyClass]?
    /// The service's Oblivious HTTP key configuration, when pinned: every
    /// call is then sealed to it and posted to `baseURL + "/ohttp"` on the
    /// same pinned session.
    private let ohttpKeyConfig: Data?

    /// No default `baseURL` is provided deliberately: this SDK is shared
    /// across every Shyware voting-type consumer, and each deployment runs
    /// its own independent attestation service (its own enclave, its own
    /// trust boundary) -- hardcoding one deployment's endpoint here would
    /// silently route every other consumer's traffic through it. Read
    /// `identity.attestation_service_base_url` (and, if present,
    /// `identity.attestation_service_tls_pin_sha256_base64`) from this
    /// deployment's own shyconfig and pass them in explicitly.
    ///
    /// - Parameters:
    ///   - baseURL: this deployment's own attestation-service base URL.
    ///   - pinnedHost: host to apply certificate pinning to (typically the
    ///     host component of `baseURL`). Pass `nil` to skip pinning (e.g.
    ///     once the service has a CA-issued certificate).
    ///   - pinnedSPKISHA256Base64: Base64(SHA-256(SubjectPublicKeyInfo DER))
    ///     of the service's current certificate, required if `pinnedHost`
    ///     is non-nil.
    ///   - ohttpKeyConfigHex: the service's Oblivious HTTP key configuration
    ///     (`identity.attestation_service_ohttp_key_config_hex`). When set,
    ///     requests are sealed to it, with no plain fallback.
    ///   - ohttpKeyConfigsHex: the service's key configurations in preference
    ///     order (`identity.attestation_service_ohttp_key_configs_hex`). When
    ///     set, requests are sealed to the first this device supports (X-Wing,
    ///     post-quantum, from iOS 26), and `ohttpKeyConfigHex` is ignored.
    public init(baseURL: String, pinnedHost: String? = nil, pinnedSPKISHA256Base64: String? = nil, ohttpKeyConfigHex: String? = nil,
                ohttpKeyConfigsHex: [String]? = nil) {
        self.baseURL = baseURL
        // A malformed pin fails every call (badKeyConfig) rather than going out plain.
        if let list = ohttpKeyConfigsHex, !list.isEmpty {
            self.ohttpKeyConfig = ObliviousHTTP.preferredConfig(list.compactMap { Data(hexString: $0) }) ?? Data()
        } else {
            self.ohttpKeyConfig = ohttpKeyConfigHex.map { Data(hexString: $0) ?? Data() }
        }
        let config = URLSessionConfiguration.ephemeral
        if let classes = Self.testProtocolClasses { config.protocolClasses = classes }
        let delegate: URLSessionDelegate? = pinnedHost.map { host in
            EnclaveCertificatePinningDelegate(pinnedHost: host, pinnedSPKISHA256Base64: pinnedSPKISHA256Base64 ?? "")
        }
        self.session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
    }

    /// Requests the enclave's statement for a per-poll ballot key (`POST /attest`).
    /// No Didit session id is sent: the device proves it holds its enrolled
    /// secret (an HMAC over account, device, key, poll and time) and presents
    /// its identity key, which unlocks the verified document reference the
    /// enclave stored encrypted at enrollment. The enclave computes the same
    /// `identity_hash` as before and signs what the chain verifies.
    ///
    /// - Returns: the raw Ed25519 signature bytes for `idv_attestation_sig`,
    ///   and the enclave's `identity_hash` (hex) for the same transaction.
    public func attest(userId: String, deviceId: String, secretHex: String, identityKeyHex: String,
                       voterPubKeyHex: String, pollId: String) async throws -> (signature: Data, identityHash: String) {
        let a = try await attestKey(userId: userId, deviceId: deviceId, secretHex: secretHex, identityKeyHex: identityKeyHex,
                                    voterPubKeyHex: voterPubKeyHex, pollId: pollId)
        return (a.signature, a.identityHash)
    }

    /// `attest` for a key that may be hybrid: with `voterPubKeyPqHex` (its
    /// ML-DSA-65 public key) the MAC also covers that key's SHA-256, so it can't be
    /// swapped on the way in, and the enclave answers `signaturePq`, its own
    /// ML-DSA-65 binding of both keys.
    public func attestKey(userId: String, deviceId: String, secretHex: String, identityKeyHex: String,
                          voterPubKeyHex: String, pollId: String, voterPubKeyPqHex: String? = nil,
                          ledger: String? = nil) async throws -> (signature: Data, identityHash: String, signaturePq: String?) {
        guard let secret = Data(hexString: secretHex) else { throw EnclaveAttestationError.invalidSignatureHex }
        let timestamp = ISO8601DateFormatter().string(from: Date())
        var fields = ["shyware-ballot-key-request-v1", userId, deviceId, voterPubKeyHex, pollId, timestamp]
        if let voterPubKeyPqHex {
            guard let raw = Data(hexString: voterPubKeyPqHex) else { throw EnclaveAttestationError.invalidSignatureHex }
            fields.append("pq:" + SHA256.hash(data: raw).map { String(format: "%02x", $0) }.joined())
        }
        let mac = HMAC<SHA256>.authenticationCode(for: Data(fields.joined(separator: "\n").utf8), using: SymmetricKey(data: secret))
            .map { String(format: "%02x", $0) }.joined()
        var body: [String: String] = [
            "user_id": userId, "device_id": deviceId, "voter_pub_key": voterPubKeyHex, "poll_id": pollId,
            "timestamp": timestamp, "mac": mac, "identity_key": identityKeyHex,
        ]
        if let voterPubKeyPqHex { body["voter_pub_key_pq"] = voterPubKeyPqHex }
        // A tenant scope ("<tenant>/voting/<poll>") names its ledger at the enclave.
        if let ledger { body["ledger"] = ledger }
        let decoded: EnclaveAttestationResponse = try await postJSON("/attest", body)
        guard let sigBytes = Data(hexString: decoded.idvAttestationSigHex) else {
            throw EnclaveAttestationError.invalidSignatureHex
        }
        return (sigBytes, decoded.identityHash, decoded.idvAttestationSigPq)
    }

    /// Requests an "I voted" stamp (`POST /participation-stamp`): the enclave
    /// checks, from the ledger, that this account's poll participant entry is
    /// counted, then signs a statement with a fresh nonce that names neither
    /// the participant nor the ballot. Proven like `attest` (HMAC with the
    /// enrolled secret, plus the identity key). Returns nil when this account
    /// has no counted vote in the poll.
    public func participationStamp(userId: String, deviceId: String, secretHex: String, identityKeyHex: String,
                                   pollId: String) async throws -> String? {
        guard let secret = Data(hexString: secretHex) else { throw EnclaveAttestationError.invalidSignatureHex }
        let timestamp = ISO8601DateFormatter().string(from: Date())
        let message = ["shyware-participation-stamp-request-v1", userId, deviceId, pollId, timestamp].joined(separator: "\n")
        let mac = HMAC<SHA256>.authenticationCode(for: Data(message.utf8), using: SymmetricKey(data: secret))
            .map { String(format: "%02x", $0) }.joined()
        struct Stamp: Decodable { let stamp: String }
        do {
            let decoded: Stamp = try await postJSON("/participation-stamp", [
                "user_id": userId, "device_id": deviceId, "poll_id": pollId,
                "timestamp": timestamp, "mac": mac, "identity_key": identityKeyHex,
            ])
            return decoded.stamp
        } catch EnclaveAttestationError.httpError(let status, _) where status == 404 {
            return nil
        }
    }

    /// Calls `POST /device-secret/enroll` right after the person's Didit
    /// verification is Approved. The enclave re-checks the session, consumes
    /// it for good (a session id is useless to anyone afterwards), and returns
    /// a secret only this device and the enclave hold.
    ///
    /// - Throws: `EnclaveAttestationError.httpError(409, …)` when the session
    ///   was already used to enroll a device.
    public func enrollDeviceSecret(sessionId: String, userId: String, enrollmentSecretHex: String) async throws -> (deviceId: String, secretHex: String, identityKeyHex: String) {
        struct Enrolled: Decodable { let device_id: String; let secret_hex: String; let identity_key_hex: String }
        let enrolled: Enrolled = try await postJSON("/device-secret/enroll", [
            "session_id": sessionId, "user_id": userId, "enrollment_secret": enrollmentSecretHex,
        ])
        guard Data(hexString: enrolled.secret_hex)?.count == 32, Data(hexString: enrolled.identity_key_hex)?.count == 32 else {
            throw EnclaveAttestationError.invalidSignatureHex
        }
        return (enrolled.device_id, enrolled.secret_hex, enrolled.identity_key_hex)
    }

    /// Calls `POST /vote-share/attest-key`: the device proves it holds its
    /// enrolled secret (an HMAC over account, device, key and time) and the
    /// enclave vouches that `pubKeyHex` (this device's vote-sharing key) is
    /// that account's. The device then signs each vote-share grant with it.
    ///
    /// - Returns: the enclave's signature (hex) over the key statement.
    public func attestVoteShareKey(userId: String, deviceId: String, secretHex: String, pubKeyHex: String) async throws -> String {
        guard let secret = Data(hexString: secretHex) else { throw EnclaveAttestationError.invalidSignatureHex }
        let timestamp = ISO8601DateFormatter().string(from: Date())
        let message = ["shyware-vote-share-key-request-v1", userId, deviceId, pubKeyHex, timestamp].joined(separator: "\n")
        let mac = HMAC<SHA256>.authenticationCode(for: Data(message.utf8), using: SymmetricKey(data: secret))
            .map { String(format: "%02x", $0) }.joined()
        struct KeyAttestation: Decodable { let key_attestation_sig: String }
        let signature: KeyAttestation = try await postJSON("/vote-share/attest-key", [
            "user_id": userId, "device_id": deviceId, "pub_key": pubKeyHex, "timestamp": timestamp, "mac": mac,
        ])
        guard Data(hexString: signature.key_attestation_sig)?.count == 64 else { throw EnclaveAttestationError.invalidSignatureHex }
        return signature.key_attestation_sig
    }

    /// `POST /device-secret/delegate`: a credential under this device's
    /// verification for a browser it approves, ending at `expiresAt` (at most
    /// an hour away). Returns the enclave's response fields, to seal to the
    /// browser (BrowserDelegation).
    public func delegate(userId: String, deviceId: String, secretHex: String, identityKeyHex: String, expiresAt: String) async throws -> [String: String] {
        guard let secret = Data(hexString: secretHex) else { throw EnclaveAttestationError.invalidSignatureHex }
        let timestamp = ISO8601DateFormatter().string(from: Date())
        let message = ["shyware-device-delegate-request-v1", userId, deviceId, expiresAt, timestamp].joined(separator: "\n")
        let mac = HMAC<SHA256>.authenticationCode(for: Data(message.utf8), using: SymmetricKey(data: secret))
            .map { String(format: "%02x", $0) }.joined()
        let out: [String: String] = try await postJSON("/device-secret/delegate", [
            "user_id": userId, "device_id": deviceId, "identity_key": identityKeyHex,
            "expires_at": expiresAt, "timestamp": timestamp, "mac": mac,
        ])
        return out
    }

    private func send(_ request: URLRequest) async throws -> (Data, URLResponse) {
        guard let config = ohttpKeyConfig else { return try await session.data(for: request) }
        guard let gateway = URL(string: baseURL + "/ohttp") else { throw EnclaveAttestationError.invalidURL }
        return try await ObliviousHTTP.send(request, config: config, gateway: gateway, session: session)
    }

    private func postJSON<T: Decodable>(_ path: String, _ body: [String: String]) async throws -> T {
        guard let url = URL(string: baseURL + path) else {
            throw EnclaveAttestationError.invalidURL
        }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONSerialization.data(withJSONObject: body)
        let (data, response) = try await send(req)
        if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
            throw EnclaveAttestationError.httpError(statusCode: http.statusCode, body: String(decoding: data, as: UTF8.self))
        }
        return try JSONDecoder().decode(T.self, from: data)
    }

    /// Calls `POST /recovery/enroll` with an Approved Didit session_id (the
    /// original KYC session, or any other Approved session for this
    /// account) and returns the enclave's wrapping key `k`, raw bytes.
    /// Idempotent server-side: a retry (same person, already enrolled)
    /// returns the SAME k rather than minting a new one -- see
    /// idv-enclave/server.js's /recovery/enroll doc comment.
    public func enrollRecoveryKey(sessionId: String, enrollmentSecretHex: String) async throws -> Data {
        try await recoveryKeyRequest(path: "/recovery/enroll", sessionId: sessionId, enrollmentSecretHex: enrollmentSecretHex)
    }

    /// Calls `POST /recovery/release` with a Didit
    /// workflow_type=BIOMETRIC_AUTHENTICATION session_id (face scan only,
    /// matched against this person's original enrollment portrait -- no
    /// document resubmission) and returns the SAME wrapping key `k`
    /// enrollRecoveryKey minted earlier, raw bytes. Throws if this account
    /// was never enrolled (404) or the biometric check didn't pass (403).
    public func releaseRecoveryKey(sessionId: String) async throws -> Data {
        try await recoveryKeyRequest(path: "/recovery/release", sessionId: sessionId)
    }

    private func recoveryKeyRequest(path: String, sessionId: String, enrollmentSecretHex: String? = nil) async throws -> Data {
        guard let url = URL(string: baseURL + path) else {
            throw EnclaveAttestationError.invalidURL
        }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        var body = ["session_id": sessionId]
        if let enrollmentSecretHex { body["enrollment_secret"] = enrollmentSecretHex }
        req.httpBody = try JSONSerialization.data(withJSONObject: body)

        let (data, response) = try await send(req)
        if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
            throw EnclaveAttestationError.httpError(statusCode: http.statusCode, body: String(decoding: data, as: UTF8.self))
        }
        struct RecoveryKeyResponse: Decodable { let k_hex: String }
        let decoded = try JSONDecoder().decode(RecoveryKeyResponse.self, from: data)
        guard let kBytes = Data(hexString: decoded.k_hex) else {
            throw EnclaveAttestationError.invalidSignatureHex
        }
        return kBytes
    }
}

/// Pins TLS connections to one configured host to the public key of one
/// certificate somewhere in that host's presented chain, identified by
/// SHA-256(SubjectPublicKeyInfo) — checked against every certificate in the
/// chain (`chainContainsPinnedKey`), not just the leaf. This is real
/// certificate/public-key pinning — not a blanket "trust everything"
/// override — and is scoped to exactly the host it's constructed with, via
/// `URLSessionDelegate`, which is only ever attached to
/// `EnclaveAttestationClient`'s own dedicated `URLSession`.
///
/// Both the host and the pin are supplied by the caller (sourced from that
/// deployment's own shyconfig — see `EnclaveAttestationClient.init`) rather
/// than hardcoded here, since this SDK is shared across every Shyware
/// voting-type consumer and each one runs its own independent service.
///
/// Which certificate gets pinned is a deployment choice, not fixed by this
/// code: pinning the attestation service's own leaf certificate directly
/// (its original self-signed cert, or a Cloudflare-issued leaf) is the
/// tightest pin but breaks on every renewal; pinning an intermediate CA
/// certificate instead survives leaf rotation (e.g. Cloudflare's routine
/// ~90-day Universal SSL renewal) at the cost of trusting that CA's
/// intermediate generally, not just this one service.
///
/// Rotation: whichever certificate is pinned, if it's ever reissued with a
/// new key, the deployment's configured pin must be updated or every
/// request will fail closed (by design — failing closed on a pin mismatch
/// is the whole point of pinning).
final class EnclaveCertificatePinningDelegate: NSObject, URLSessionDelegate {
    /// Only this host gets pinned/self-signed-cert handling. Any other host
    /// falls through to normal system trust evaluation.
    let pinnedHost: String

    /// Base64(SHA-256(SubjectPublicKeyInfo DER)) of the pinned certificate in
    /// this deployment's attestation-service chain. Originally this was
    /// always the service's own self-signed leaf (RSA-2048). As of the
    /// Cloudflare-fronted deployment this may instead be an intermediate CA
    /// certificate's key (EC P-256, e.g. Google Trust Services' WE1) chosen
    /// specifically because it rotates far less often than Cloudflare's
    /// leaf certs -- see `matchingCertificateData` below, which checks
    /// every certificate in the chain against this pin, not just the leaf.
    let pinnedSPKISHA256Base64: String

    init(pinnedHost: String, pinnedSPKISHA256Base64: String) {
        self.pinnedHost = pinnedHost
        self.pinnedSPKISHA256Base64 = pinnedSPKISHA256Base64
    }

    /// Standard SPKI ASN.1 header for a 2048-bit RSA public key (rsaEncryption
    /// OID + BIT STRING wrapper), prepended to the raw PKCS#1 key bytes that
    /// `SecKeyCopyExternalRepresentation` returns for RSA keys, to reconstruct
    /// the full SubjectPublicKeyInfo DER before hashing. Matches the
    /// attestation enclave's own original self-signed cert.
    private static let rsa2048SPKIHeader: [UInt8] = [
        0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
        0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00,
    ]

    /// Standard SPKI ASN.1 header for an EC P-256 (prime256v1/secp256r1)
    /// public key (id-ecPublicKey + prime256v1 OIDs + BIT STRING wrapper),
    /// prepended to the raw 65-byte uncompressed point (0x04 || X || Y) that
    /// `SecKeyCopyExternalRepresentation` returns for P-256 keys. Needed
    /// because Cloudflare's Universal SSL certificates (and the Google
    /// Trust Services intermediates that issue them) are EC P-256, not RSA.
    private static let ecdsaSecp256r1SPKIHeader: [UInt8] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
        0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
        0x42, 0x00,
    ]

    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let serverTrust = challenge.protectionSpace.serverTrust
        else {
            completionHandler(.performDefaultHandling, nil)
            return
        }

        guard challenge.protectionSpace.host == pinnedHost else {
            // Not this deployment's attestation service — defer to normal
            // system trust evaluation. (This delegate is only ever attached
            // to EnclaveAttestationClient's own URLSession, so in practice
            // this host is always pinnedHost, but the guard keeps the intent
            // explicit and safe if that changes.)
            completionHandler(.performDefaultHandling, nil)
            return
        }

        guard Self.chainContainsPinnedKey(serverTrust, pin: pinnedSPKISHA256Base64) else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }

        completionHandler(.useCredential, URLCredential(trust: serverTrust))
    }

    /// Checks every certificate in the presented chain (leaf through root)
    /// against the pin, not just the leaf -- required to support pinning an
    /// intermediate CA certificate instead of the frequently-rotated leaf.
    private static func chainContainsPinnedKey(_ trust: SecTrust, pin: String) -> Bool {
        guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate] else { return false }
        for certificate in chain {
            guard let publicKey = SecCertificateCopyKey(certificate),
                  let externalRepresentation = SecKeyCopyExternalRepresentation(publicKey, nil) as Data?,
                  let attributes = SecKeyCopyAttributes(publicKey) as? [CFString: Any],
                  let keyType = attributes[kSecAttrKeyType] as? String,
                  let keySizeInBits = attributes[kSecAttrKeySizeInBits] as? Int
            else { continue }

            guard let spkiHash = spkiSHA256Base64(
                rawPublicKeyRepresentation: externalRepresentation,
                keyType: keyType,
                keySizeInBits: keySizeInBits
            ) else { continue }

            if spkiHash == pin { return true }
        }
        return false
    }

    /// Reconstructs the full SubjectPublicKeyInfo DER from the raw key
    /// representation `SecKeyCopyExternalRepresentation` returns (which
    /// omits the AlgorithmIdentifier header, so it must be re-added before
    /// hashing) and returns Base64(SHA-256(SPKI DER)). Returns nil for any
    /// key type/size this pinning implementation doesn't recognize, rather
    /// than guessing -- an unrecognized combination should fail the pin
    /// check, not silently produce a hash that can never match anything.
    private static func spkiSHA256Base64(
        rawPublicKeyRepresentation: Data,
        keyType: String,
        keySizeInBits: Int
    ) -> String? {
        let header: [UInt8]
        switch (keyType as CFString, keySizeInBits) {
        case (kSecAttrKeyTypeRSA, 2048):
            header = rsa2048SPKIHeader
        case (kSecAttrKeyTypeECSECPrimeRandom, 256):
            header = ecdsaSecp256r1SPKIHeader
        default:
            return nil
        }
        var full = Data(header)
        full.append(rawPublicKeyRepresentation)
        let digest = SHA256.hash(data: full)
        return Data(digest).base64EncodedString()
    }
}

// MARK: - Hex decoding helper

extension Data {
    /// Decodes a hex string (even length, no "0x" prefix expected) into bytes.
    init?(hexString: String) {
        let chars = Array(hexString)
        guard chars.count % 2 == 0 else { return nil }
        var bytes = [UInt8]()
        bytes.reserveCapacity(chars.count / 2)
        var i = 0
        while i < chars.count {
            guard let byte = UInt8(String(chars[i...i+1]), radix: 16) else { return nil }
            bytes.append(byte)
            i += 2
        }
        self = Data(bytes)
    }
}
