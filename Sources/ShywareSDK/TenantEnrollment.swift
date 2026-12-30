// TenantEnrollment.swift -- a device's enrollment on a community-ledger
// tenant: the Swift half of the web SDK's clients/enrollment,
// clients/credentialRecovery and clients/identusPresentation.
//
//   1. Didit: EnrollmentSecretStore.commitment(for:) before the scan, your
//      server opens the Didit session, then enrollDeviceSecret trades the
//      approved session (once) for a DiditDevice. DiditDeviceStore keeps it.
//   2. attestScope: the enclave signs a device key for one scope
//      ("tenant/voting/<poll>", "tenant/store/<id>", "tenant/recovery/holder").
//   3. Credentials (identus tenants): CredentialRecoveryClient asks the
//      tenant's server for a membership credential offer, or revokes it.
//   4. Presenting it: requestPresentation / awaitPresentation; the person's
//      holder (ShywareIdentusHolder, or a wallet app) answers the request.
//
// The enclave statement is the same everywhere:
//   idv_attestation_sig = ML-DSA-65_enclave( sha256(device_pub || signed_scope || identity_hash) )
// No UI here.

import CryptoKit
import Foundation
import Security

/// The Didit device credential the enclave enrolled for this device.
public struct DiditDevice: Codable, Sendable, Equatable {
    public let userId: String
    public let deviceId: String
    public let secretHex: String
    public let identityKeyHex: String

    public init(userId: String, deviceId: String, secretHex: String, identityKeyHex: String) {
        self.userId = userId
        self.deviceId = deviceId
        self.secretHex = secretHex
        self.identityKeyHex = identityKeyHex
    }
}

/// What the enclave signed for one device key and scope.
public struct ScopeAttestation: Sendable, Equatable {
    public let identityHash: String
    public let signatureHex: String
    /// The scope the signature covers (the full "tenant/core/id").
    public let signedScope: String?
    /// On a weighted poll, the weight the enrollment binds (from the tenant's grant).
    public var weight: Int? = nil
    /// Base64, as the chain takes it.
    public var signatureBase64: String { (Data(hexString: signatureHex) ?? Data()).base64EncodedString() }
}

/// A refusal from the enclave or the tenant's server, with its machine-readable code.
public struct EnrollmentRefusal: Error, LocalizedError, Sendable {
    public let status: Int
    /// e.g. device_not_enrolled, credential_not_yours, revoked, expired, holder_mismatch,
    /// challenge_mismatch, not_verified, no_credential, session_used, commitment_mismatch
    public let code: String?
    public let message: String
    public var errorDescription: String? { message }
}

public enum TenantEnrollment {
    /// The tenant's scope a membership credential is issued under.
    public static func recoveryScope(_ tenant: String) -> String { "\(tenant)/recovery/holder" }

    /// The device's proof for one request: an HMAC with its credential over the
    /// key and scope (`shyware-ballot-key-request-v1`), fresh at the enclave.
    public static func deviceProof(device: DiditDevice, devicePubHex: String, scope: String, now: Date = Date()) throws -> [String: String] {
        guard let secret = Data(hexString: device.secretHex) else { throw EnclaveAttestationError.invalidSignatureHex }
        let timestamp = ISO8601DateFormatter.withFractions.string(from: now)
        let message = ["shyware-ballot-key-request-v1", device.userId, device.deviceId, devicePubHex, scope, timestamp].joined(separator: "\n")
        let mac = HMAC<SHA256>.authenticationCode(for: Data(message.utf8), using: SymmetricKey(data: secret))
            .map { String(format: "%02x", $0) }.joined()
        return ["user_id": device.userId, "device_id": device.deviceId, "timestamp": timestamp, "mac": mac, "identity_key": device.identityKeyHex]
    }

    /// A fresh ML-DSA-65 device key and its public key (hex), for one scope.
    public static func newDeviceKey() -> (key: VoterKey, pubHex: String) {
        let key = VoterKey()
        return (key, key.publicKey.rawRepresentation.map { String(format: "%02x", $0) }.joined())
    }
}

extension ISO8601DateFormatter {
    static let withFractions: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f
    }()
}

/// A Didit session a consumer's server opened (the SDK's adapters/server/diditSession route).
public struct DiditSession: Sendable, Equatable {
    public let sessionId: String
    public let userId: String
    public let url: URL
    public init(sessionId: String, userId: String, url: URL) { self.sessionId = sessionId; self.userId = userId; self.url = url }
}

/// The client half of the SDK's server route `POST /api/identity/didit-session`
/// {deviceCommitment, platform}: the signed-in person's one Didit verification,
/// bound to EnrollmentSecretStore.commitment. `serverBase` is the consumer's own
/// server; `headers` carries its sign-in. The twin of sdk-android's DiditSessionClient.
public struct DiditSessionClient: Sendable {
    private let url: URL?
    private let session: URLSession
    private let headers: @Sendable () async throws -> [String: String]

    public init(serverBase: String, session: URLSession = .shared, headers: @escaping @Sendable () async throws -> [String: String] = { [:] }) {
        url = URL(string: (serverBase.hasSuffix("/") ? String(serverBase.dropLast()) : serverBase) + "/api/identity/didit-session")
        self.session = session
        self.headers = headers
    }

    public func start(deviceCommitment: String, platform: String = "ios") async throws -> DiditSession {
        guard let url else { throw EnclaveAttestationError.invalidURL }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        for (k, v) in try await headers() { request.setValue(v, forHTTPHeaderField: k) }
        request.httpBody = try JSONSerialization.data(withJSONObject: ["deviceCommitment": deviceCommitment, "platform": platform])
        let (data, response) = try await session.data(for: request)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        let body = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        guard status == 200, let id = body["sessionId"] as? String, let link = (body["url"] as? String).flatMap(URL.init(string:)) else {
            throw EnrollmentRefusal(status: status, code: body["code"] as? String, message: body["error"] as? String ?? "Verification couldn't start. Try again.")
        }
        return DiditSession(sessionId: id, userId: body["userId"] as? String ?? "", url: link)
    }
}

/// The enclave calls, for every config. Every call is sealed with Oblivious HTTP (EnclaveTransport):
/// to ohttpKeyConfigsHex when given, to the shared enclave's pins on its host.
public actor TenantEnrollmentClient {
    private let gateBase: String
    private let session: URLSession
    private let ohttpConfig: Data?

    /// - Parameter gateBase: the enrollment authority (enclave) URL, e.g. https://attest.thumbprint.us:8443
    /// - Parameter ohttpKeyConfigsHex: the enclave's pins (shyconfig identity.attestation_service_ohttp_key_configs_hex).
    public init(gateBase: String, session: URLSession = .shared, ohttpKeyConfigsHex: [String]? = nil) {
        self.gateBase = gateBase.hasSuffix("/") ? String(gateBase.dropLast()) : gateBase
        self.session = session
        self.ohttpConfig = EnclaveTransport.config(gateBase: gateBase, configsHex: ohttpKeyConfigsHex)
    }

    /// Trades an approved Didit session, once, for this device's credential.
    /// `userId` is the id the tenant's server opened the session for (e.g. "bigglom:<uid>").
    /// `idToken`: the account's sign-in ID token, required when the tenant's manifest names a
    /// sign-in (auth.oidc); the enclave checks its subject is the account in `userId` (403 account_unproven).
    public func enrollDeviceSecret(sessionId: String, userId: String, enrollmentSecretHex: String, idToken: String? = nil) async throws -> DiditDevice {
        var body = ["session_id": sessionId, "user_id": userId, "enrollment_secret": enrollmentSecretHex]
        if let idToken, !idToken.isEmpty { body["id_token"] = idToken }
        let out = try await post("/device-secret/enroll", body)
        guard let deviceId = out["device_id"] as? String, let secret = out["secret_hex"] as? String, let identity = out["identity_key_hex"] as? String,
              Data(hexString: secret)?.count == 32, Data(hexString: identity)?.count == 32
        else { throw EnrollmentRefusal(status: 200, code: nil, message: "unexpected enrollment response") }
        return DiditDevice(userId: userId, deviceId: deviceId, secretHex: secret, identityKeyHex: identity)
    }

    /// The enclave's statement for one device key and scope (Didit tenants, and the
    /// recovery scope on identus tenants). streamNonce: required for a cam scope (one
    /// enrollment per stream, so a creator's streams aren't linkable), refused otherwise.
    public func attestScope(device: DiditDevice, devicePubHex: String, scope: String, ledger: String?, streamNonce: String? = nil) async throws -> ScopeAttestation {
        let proof = try TenantEnrollment.deviceProof(device: device, devicePubHex: devicePubHex, scope: scope)
        var body: [String: String] = ["user_id": proof["user_id"]!, "device_id": proof["device_id"]!, "voter_pub_key": devicePubHex, "poll_id": scope,
                                      "timestamp": proof["timestamp"]!, "mac": proof["mac"]!, "identity_key": proof["identity_key"]!]
        if let ledger { body["ledger"] = ledger }
        if let streamNonce { body["stream_nonce"] = streamNonce }
        return try attestation(from: try await post("/attest", body))
    }

    /// The enclave's statement, per entry, that it is this Didit holder's (POST /entry/owner), for
    /// entries enrolled over their own id (cam streams, chat messages): a new phone finds its own
    /// with a fresh scan and nothing stored. Up to 256 ids; entries not theirs are left out. Each
    /// statement is signed for 5 minutes, for a tenant server to check (adapters/server/entryOwner).
    public func entryOwner(device: DiditDevice, devicePubHex: String, scope: String, ledger: String, submissionIds: [String]) async throws -> [EntryOwnership] {
        try checkIds(submissionIds)
        var body: [String: Any] = try TenantEnrollment.deviceProof(device: device, devicePubHex: devicePubHex, scope: scope)
        body["voter_pub_key"] = devicePubHex
        return try await owned(body, scope: scope, ledger: ledger, submissionIds: submissionIds)
    }

    /// The same, on sign-in tenants (identity.provider none, auth.oidc: store-family configs):
    /// proven with the account's ID token, so signing in again on any device finds one's own.
    public func entryOwner(idToken: String, scope: String, ledger: String, submissionIds: [String]) async throws -> [EntryOwnership] {
        try checkIds(submissionIds)
        return try await owned(["id_token": idToken], scope: scope, ledger: ledger, submissionIds: submissionIds)
    }

    /// Enrolls one device key for one scope from the signed-in account (POST /enroll/oidc), on
    /// sign-in tenants. messageNonce: a chat message's or cam stream's own public id, required for
    /// chat and cam scopes (one enrollment per entry), refused otherwise.
    public func enrollWithAccount(idToken: String, devicePubHex: String, scope: String, ledger: String, messageNonce: String? = nil) async throws -> ScopeAttestation {
        var body: [String: Any] = ["ledger": ledger, "scope": scope, "device_pub_key": devicePubHex, "id_token": idToken]
        if let messageNonce { body["message_nonce"] = messageNonce }
        let (status, out) = try await postRaw("/enroll/oidc", body)
        guard (200..<300).contains(status) else { throw refusal(status, out) }
        guard let hash = out["identity_hash"] as? String, hash.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil,
              let sig = out["idv_attestation_sig"] as? String, !sig.isEmpty
        else { throw EnrollmentRefusal(status: 200, code: nil, message: "unexpected enrollment response") }
        return ScopeAttestation(identityHash: hash, signatureHex: sig, signedScope: nil, weight: out["weight"] as? Int)
    }

    private func checkIds(_ ids: [String]) throws {
        guard !ids.isEmpty, ids.count <= 256, ids.allSatisfy({ $0.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil })
        else { throw EnrollmentRefusal(status: 0, code: nil, message: "submission ids must be 32 bytes of hex (at most 256)") }
    }

    private func owned(_ proof: [String: Any], scope: String, ledger: String, submissionIds: [String]) async throws -> [EntryOwnership] {
        var body = proof
        body["ledger"] = ledger; body["scope"] = scope; body["submission_ids"] = submissionIds
        let (status, out) = try await postRaw("/entry/owner", body)
        guard (200..<300).contains(status) else { throw refusal(status, out) }
        return ((out["owned"] as? [[String: Any]]) ?? []).compactMap { o in
            guard let id = o["submission_id"] as? String, let st = o["statement"] as? String, let sig = o["signature"] as? String else { return nil }
            return EntryOwnership(submissionId: id, statement: st, signature: sig)
        }
    }

    /// Asks the enclave for a proof request for one scope (identus tenants).
    /// - Returns: the presentation id and the DIDComm out-of-band request for the holder.
    public func requestPresentation(ledger: String, scope: String, devicePubHex: String) async throws -> (presentationId: String, invitationURL: String) {
        let out = try await post("/identus/presentation-request", ["ledger": ledger, "scope": scope, "voter_pub_key": devicePubHex])
        guard let id = out["presentation_id"] as? String, let url = out["invitation_url"] as? String
        else { throw EnrollmentRefusal(status: 200, code: nil, message: "unexpected presentation request") }
        return (id, url)
    }

    /// Checks once whether the holder's presentation was verified: nil while pending.
    /// `grant`: the tenant authority's grant for this poll (OrgClient.fetchGrant), on tenants that publish authority keys.
    public func checkPresentation(ledger: String, scope: String, device: DiditDevice, devicePubHex: String, presentationId: String,
                                  grant: [String: Any]? = nil) async throws -> ScopeAttestation? {
        var body: [String: Any] = try TenantEnrollment.deviceProof(device: device, devicePubHex: devicePubHex, scope: scope)
        if let grant { body["grant"] = grant }
        body["ledger"] = ledger
        body["scope"] = scope
        body["voter_pub_key"] = devicePubHex
        body["presentation_id"] = presentationId
        let (status, out) = try await postRaw("/identus/attest", body)
        if status == 202 { return nil }
        guard (200..<300).contains(status) else { throw refusal(status, out) }
        return try attestation(from: out)
    }

    /// Polls checkPresentation until the holder answers (default every 2 s, up to 60 s).
    public func awaitPresentation(ledger: String, scope: String, device: DiditDevice, devicePubHex: String, presentationId: String,
                                  interval: Duration = .seconds(2), timeout: Duration = .seconds(60), grant: [String: Any]? = nil) async throws -> ScopeAttestation {
        let deadline = ContinuousClock.now + timeout
        while true {
            try Task.checkCancellation()
            if let out = try await checkPresentation(ledger: ledger, scope: scope, device: device, devicePubHex: devicePubHex, presentationId: presentationId, grant: grant) { return out }
            if ContinuousClock.now + interval > deadline { throw EnrollmentRefusal(status: 0, code: "timeout", message: "The credential wasn't presented in time.") }
            try await Task.sleep(for: interval)
        }
    }

    // MARK: -

    private func attestation(from out: [String: Any]) throws -> ScopeAttestation {
        guard let ih = out["identity_hash"] as? String, let sig = out["idv_attestation_sig"] as? String, Data(hexString: sig) != nil
        else { throw EnrollmentRefusal(status: 200, code: nil, message: "unexpected attestation response") }
        return ScopeAttestation(identityHash: ih, signatureHex: sig, signedScope: out["signed_scope"] as? String, weight: out["weight"] as? Int)
    }

    private func post(_ path: String, _ body: [String: String]) async throws -> [String: Any] {
        let (status, out) = try await postRaw(path, body)
        guard (200..<300).contains(status) else { throw refusal(status, out) }
        return out
    }

    /// The enclave's identity approval of a recovery update after an erase
    /// (/recovery/tenant/authorize), proven with the Didit device credential for
    /// the new key. Returns {payload, identity_signature}.
    public func authorizeRecovery(ledger: String, tenant: String, device: DiditDevice, data: [String: Any]) async throws -> [String: Any] {
        guard let pollId = data["scoping_id"] as? String, let pub = data["voter_pub_key"] as? String else { throw EnrollmentRefusal(status: 0, code: nil, message: "invalid recovery data") }
        let scope = try TenantBallot.scope(tenant: tenant, pollId: pollId)
        var body: [String: Any] = try TenantEnrollment.deviceProof(device: device, devicePubHex: pub, scope: scope)
        body["ledger"] = ledger; body["scope"] = scope; body["voter_pub_key"] = pub; body["data"] = data
        let (status, out) = try await postRaw("/recovery/tenant/authorize", body)
        guard (200..<300).contains(status) else { throw refusal(status, out) }
        return out
    }

    /// The same approval for a two-list core (store, chat, cam) on a sign-in tenant, proven with the
    /// account's ID token (web twoListClient recoverAndReplace). `data` is the replace or withdraw
    /// envelope's data; the approval binds that exact write. Returns the approval for the RA's co-sign.
    public func authorizeTwoListRecovery(idToken: String, ledger: String, scope: String, op: String, devicePubHex: String, data: [String: Any]) async throws -> [String: Any] {
        guard op == "replace" || op == "withdraw" else { throw EnrollmentRefusal(status: 0, code: nil, message: "recovery replaces or withdraws") }
        let body: [String: Any] = ["ledger": ledger, "scope": scope, "op": op, "voter_pub_key": devicePubHex, "data": data, "id_token": idToken]
        let (status, out) = try await postRaw("/recovery/tenant/authorize", body)
        guard (200..<300).contains(status) else { throw refusal(status, out) }
        return out
    }

    private func postRaw(_ path: String, _ body: [String: Any]) async throws -> (Int, [String: Any]) {
        guard let url = URL(string: gateBase + path) else { throw EnclaveAttestationError.invalidURL }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONSerialization.data(withJSONObject: body)
        let (data, response) = try await EnclaveTransport.send(req, gateBase: gateBase, config: ohttpConfig, session: session)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        return (status, (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:])
    }

    private func refusal(_ status: Int, _ out: [String: Any]) -> EnrollmentRefusal {
        EnrollmentRefusal(status: status, code: out["code"] as? String, message: out["error"] as? String ?? "Enclave HTTP \(status)")
    }
}

/// One entry the enclave says is the holder's: its statement and signature, as a tenant server takes them.
public struct EntryOwnership: Sendable, Equatable {
    public let submissionId: String, statement: String, signature: String
    public init(submissionId: String, statement: String, signature: String) {
        self.submissionId = submissionId; self.statement = statement; self.signature = signature
    }
    /// {submission_id, statement, signature}, the JSON a tenant server's media or listing route takes.
    public var json: [String: String] { ["submission_id": submissionId, "statement": statement, "signature": signature] }
}

/// The device's half of the tenant server's credential routes
/// (`mountCredentialRecovery`: `POST <prefix>/issue` and `<prefix>/revoke`).
/// Each request carries a fresh enclave statement for the recovery scope and
/// the device key's signature over `credential-<issue|revoke>:<scope>:<ms>:<nonce>`.
public struct CredentialRecoveryClient: Sendable {
    public let apiBase: String
    public let prefix: String
    public let headers: @Sendable () async -> [String: String]

    /// - Parameters:
    ///   - apiBase: the tenant's server, e.g. https://quorum.bigglom.com/api
    ///   - prefix: default "/api/credentials"
    ///   - headers: e.g. the tenant's sign-in header, fetched per request
    public init(apiBase: String, prefix: String = "/api/credentials", headers: @escaping @Sendable () async -> [String: String] = { [:] }) {
        self.apiBase = apiBase.hasSuffix("/") ? String(apiBase.dropLast()) : apiBase
        self.prefix = prefix
        self.headers = headers
    }

    public struct Offer: Sendable {
        public let recordId: String
        /// The DIDComm out-of-band credential offer for the holder.
        public let invitationURL: String?
        /// True when an earlier credential for this person was revoked.
        public let replaced: Bool
    }

    public func requestCredential(enclave: TenantEnrollmentClient, ledger: String, tenant: String, device: DiditDevice) async throws -> Offer {
        let out = try await signedPost(enclave: enclave, ledger: ledger, tenant: tenant, device: device, path: "/issue", verb: "issue")
        return Offer(recordId: out["recordId"] as? String ?? "", invitationURL: out["invitationUrl"] as? String, replaced: out["replaced"] as? Bool ?? false)
    }

    /// Revokes the person's credential and drops the issuer's record. Needs the
    /// device credential, so call it before a wipe. Returns false when there was nothing to revoke.
    @discardableResult
    public func revokeCredential(enclave: TenantEnrollmentClient, ledger: String, tenant: String, device: DiditDevice) async throws -> Bool {
        let out = try await signedPost(enclave: enclave, ledger: ledger, tenant: tenant, device: device, path: "/revoke", verb: "revoke")
        return out["revoked"] as? Bool ?? false
    }

    private func signedPost(enclave: TenantEnrollmentClient, ledger: String, tenant: String, device: DiditDevice, path: String, verb: String) async throws -> [String: Any] {
        let scope = TenantEnrollment.recoveryScope(tenant)
        let (key, pubHex) = TenantEnrollment.newDeviceKey()
        let attestation = try await enclave.attestScope(device: device, devicePubHex: pubHex, scope: scope, ledger: ledger)
        let timestamp = Int64(Date().timeIntervalSince1970 * 1000)
        var nonceBytes = [UInt8](repeating: 0, count: 16)
        _ = SecRandomCopyBytes(kSecRandomDefault, nonceBytes.count, &nonceBytes)
        let nonce = nonceBytes.map { String(format: "%02x", $0) }.joined()
        let signature = try key.signature(for: Data("credential-\(verb):\(scope):\(timestamp):\(nonce)".utf8))
        guard let url = URL(string: apiBase + prefix + path) else { throw EnclaveAttestationError.invalidURL }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        for (k, v) in await headers() { req.setValue(v, forHTTPHeaderField: k) }
        req.httpBody = try JSONSerialization.data(withJSONObject: [
            "device_pub_key": pubHex, "identity_hash": attestation.identityHash, "idv_attestation_sig": attestation.signatureBase64,
            "timestamp": timestamp, "nonce": nonce, "device_sig": signature.base64EncodedString(),
        ] as [String: Any])
        let (data, response) = try await URLSession.shared.data(for: req)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        let out = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        guard (200..<300).contains(status) else {
            throw EnrollmentRefusal(status: status, code: out["code"] as? String, message: out["error"] as? String ?? "credential request failed (HTTP \(status))")
        }
        return out
    }
}

/// Keeps the Didit device credential in the Keychain, this device only
/// (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, never synced).
/// `ShywareWipe.erase` removes every item under `service(appId:)`.
public enum DiditDeviceStore {
    public static func service(appId: String) -> String { "com.shyware.didit-device.\(appId)" }

    public static func save(_ device: DiditDevice, appId: String, account: String) throws {
        let data = try JSONEncoder().encode(device)
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service(appId: appId), kSecAttrAccount as String: account]
        SecItemDelete(query as CFDictionary)
        var add = query
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess else { throw EnrollmentRefusal(status: Int(status), code: "keychain", message: "Couldn't save the device credential (\(status)).") }
    }

    public static func load(appId: String, account: String) -> DiditDevice? {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service(appId: appId),
                                    kSecAttrAccount as String: account, kSecReturnData as String: true, kSecMatchLimit as String: kSecMatchLimitOne]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let data = item as? Data else { return nil }
        return try? JSONDecoder().decode(DiditDevice.self, from: data)
    }

    public static func delete(appId: String, account: String? = nil) {
        var query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service(appId: appId)]
        if let account { query[kSecAttrAccount as String] = account }
        SecItemDelete(query as CFDictionary)
    }
}
