// SealedVault.swift -- the phone side of @shyware/sdk adapters/server/sealedVault (web
// clients/sealedVault, Android SealedVault.kt): one account's sealed vault in a store bucket, on a
// sign-in config.
//
// No key is stored. Each run of the app makes a fresh device key in memory and enrolls it from the
// sign-in (POST /enroll/oidc). A key that holds no entry yet takes the account's entry over through
// the shared recovery (the RA names it by id only, the enclave approves from the ID token, the RA
// co-signs), keeping the commitment it names, and then opens the vault. Every save seals the vault
// on the phone under the store's default sealer, a key split between the enclave and the server's
// RA (SplitKey, scope "<tenant>/store/<bucket>/seal"; fetched after sign-in, kept in memory), so
// neither alone reads a vault; the server keeps the ciphertext and the entry names its commitment.
// The ledger sees a commitment, never the vault, the account or the key's owner.
//
//   let vault = SealedVault(tenant: "shybrowser-demo", bucket: "vault-1", domain: "browser",
//                           apiBase: "https://search.theoretical.click", idToken: { try await auth.idToken() })
//   try await vault.load()   -> the vault, or nil (nothing saved yet)
//   try await vault.save(v)  -> the new content commitment
//   try await vault.erase()  -> drops the vault and withdraws the entry

import CryptoKit
import Foundation

public struct SealedVaultError: Error, LocalizedError, Sendable {
    public let status: Int
    public let code: String?
    public let message: String
    public var errorDescription: String? { message }
}

public actor SealedVault {
    public nonisolated let tenant: String
    public nonisolated let bucket: String
    public nonisolated let domain: String
    public nonisolated let scope: String
    private let root: String
    private let items: String
    private let ledger: String
    private let idToken: @Sendable () async throws -> String?
    private let enclave: TenantEnrollmentClient
    private let sealedEnclave: NotesClient.Enclave
    private var sealKey: Data?
    private let submitter: TwoListSubmitter
    private let session: URLSession
    private let publishTries: Int
    private let waitNanos: UInt64

    private struct Device { let key: VoterKey; let enrollment: ScopeAttestation }
    private var device: Device?
    private var owns = false

    public init(tenant: String, bucket: String, domain: String, apiBase: String,
                idToken: @escaping @Sendable () async throws -> String?,
                items: String = "vault", gateBase: String = "https://attest.thumbprint.us:8443", ledger: String = "community",
                session: URLSession = .shared, publishTries: Int = 20, waitSeconds: Double = 1.5,
                ohttpKeyConfigsHex: [String]? = nil) throws {
        self.tenant = tenant; self.bucket = bucket; self.domain = domain; self.items = items; self.ledger = ledger
        self.scope = "\(tenant)/store/\(bucket)"
        self.root = (apiBase.hasSuffix("/") ? String(apiBase.dropLast()) : apiBase) + "/api"
        self.idToken = idToken
        self.enclave = TenantEnrollmentClient(gateBase: gateBase, session: session, ohttpKeyConfigsHex: ohttpKeyConfigsHex)
        // Sealed to the pins (the shared enclave's by default); a host with no pins as it is (tests).
        let gate = gateBase.hasSuffix("/") ? String(gateBase.dropLast()) : gateBase
        let config = EnclaveTransport.config(gateBase: gateBase, configsHex: ohttpKeyConfigsHex)
        self.sealedEnclave = { path, body in
            guard let url = URL(string: gate + path) else { throw EnclaveAttestationError.invalidURL }
            var req = URLRequest(url: url)
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = try JSONSerialization.data(withJSONObject: body)
            let (data, response) = try await EnclaveTransport.send(req, gateBase: gate, config: config, session: session)
            return ((response as? HTTPURLResponse)?.statusCode ?? 0, (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:])
        }
        self.submitter = try TwoListSubmitter(ledgerBase: root + "/ledger", core: "store", session: session)
        self.session = session
        self.publishTries = publishTries
        self.waitNanos = UInt64(waitSeconds * 1_000_000_000)
    }

    /// The account's vault, or nil when it has saved nothing yet.
    public func load() async throws -> [String: Any]? {
        guard try await takeOver() != nil else { return nil }
        return try await opened(try await call("open", try await signed("open")))
    }

    /// The vault this run's key owns now, without taking anything over (nil: this key holds no entry).
    public func peek() async throws -> [String: Any]? {
        do { return try await opened(try await call("open", try await signed("open"))) }
        catch let e as SealedVaultError where e.code == "no_entry" { return nil }
    }

    /// Seals and saves the vault; returns its content commitment.
    @discardableResult
    public func save(_ vault: [String: Any]) async throws -> String {
        let d = try await enrolled()
        let previous = owns ? Self.commitment(of: try await ownEntry(d)) : try await takeOver()
        let sealed = try Self.sealVault(key: try await keyOf(), scope: scope, vault: vault)
        let ts = Self.now()
        let sig = try d.key.signature(for: Self.sealMessage(domain: domain, tenant: tenant, bucket: bucket, timestamp: ts, commitment: Self.commitment(ofSealed: sealed), replaces: previous))
        var body: [String: Any] = ["sealed": sealed, "device_pub_key": d.key.publicKeyHex, "identity_hash": d.enrollment.identityHash,
                                   "idv_attestation_sig": d.enrollment.signatureHex, "timestamp": ts, "signature": sig.base64EncodedString()]
        if let previous { body["replaces"] = previous }
        guard let commitment = try await call("seal", body)["content_commitment"] as? String else {
            throw SealedVaultError(status: 502, code: nil, message: "unexpected seal response")
        }
        let own = try await ownEntry(d)
        let env = try MessengerCrypto.twoListEnvelope(op: own != nil ? "replace" : "submit", scope: scope, scopingId: bucket, key: d.key,
                                                      enrollment: d.enrollment, beacon: try await beacon(),
                                                      payloadJSON: Self.payloadJSON(commitment), oldSubmissionId: own?["submission_id"] as? String)
        _ = try await submitter.submit(env.envelope)
        try await published(d, env.submissionId)
        owns = true
        return commitment
    }

    /// Drops the vault and withdraws the account's entry; false when there was nothing to erase.
    @discardableResult
    public func erase() async throws -> Bool {
        if try await takeOver() == nil, !owns { return false }
        let d = try await enrolled()
        _ = try await call("erase", try await signed("erase"))
        if let own = try await ownEntry(d), let old = own["submission_id"] as? String {
            let env = try MessengerCrypto.twoListEnvelope(op: "withdraw", scope: scope, scopingId: bucket, key: d.key,
                                                          enrollment: d.enrollment, beacon: try await beacon(), oldSubmissionId: old)
            _ = try await submitter.submit(env.envelope)
            try await published(d, nil)
        }
        owns = false
        return true
    }

    /// Forgets this run's key (sign-out).
    public func forget() { device = nil; owns = false; sealKey = nil }

    // MARK: - internals

    /// The account's seal key from the enclave's half and the RA's.
    private func keyOf() async throws -> Data {
        if let sealKey { return sealKey }
        let root = self.root
        let halves = try await SplitKey.fetchHalves(enclave: sealedEnclave, ledger: ledger, tenant: tenant,
                                                    scope: SplitKey.storeSealScope(tenant: tenant, bucket: bucket), proof: ["id_token": try await token()]) { ticket in
            try await self.post(root + "/ledger/wire-half", ["ticket": ticket])
        }
        let k = try SplitKey.key(label: SplitKey.storeSealLabel, halves)
        sealKey = k
        return k
    }

    private func opened(_ out: [String: Any]) async throws -> [String: Any]? {
        guard let sealed = out["sealed"] as? String, !sealed.isEmpty else { return nil }
        return try Self.openVault(key: try await keyOf(), scope: scope, sealed: sealed)
    }

    private func token() async throws -> String {
        guard let t = try await idToken(), !t.isEmpty else { throw SealedVaultError(status: 401, code: "signed_out", message: "Sign in first.") }
        return t
    }

    private func enrolled() async throws -> Device {
        if let device { return device }
        let key = VoterKey()
        let d = Device(key: key, enrollment: try await enclave.enrollWithAccount(idToken: try await token(), devicePubHex: key.publicKeyHex, scope: scope, ledger: ledger))
        device = d
        return d
    }

    /// Makes this run's key the owner of the account's entry, if it has one; returns its commitment or nil.
    private func takeOver() async throws -> String? {
        let d = try await enrolled()
        if let own = try await ownEntry(d) { owns = true; return Self.commitment(of: own) }
        do {
            let ts = Self.now()
            let targetSig = try d.key.signature(for: Data(Self.recoveryTargetMessage(scope: scope, identityHash: d.enrollment.identityHash, timestamp: ts).utf8))
            let target = try await post(root + "/ledger/recovery/target", [
                "scoping_id": bucket, "identity_hash": d.enrollment.identityHash, "device_pub_key": d.key.publicKeyHex,
                "idv_attestation_sig": d.enrollment.signatureHex, "timestamp": ts, "device_sig": targetSig.base64EncodedString()])
            guard let oldId = target["old_submission_id"] as? String, !oldId.isEmpty,
                  let kept = Self.commitment(of: try await submissions().first(where: { $0["submission_id"] as? String == oldId }))
            else { return nil }
            var env = try MessengerCrypto.twoListEnvelope(op: "replace", scope: scope, scopingId: bucket, key: d.key, enrollment: d.enrollment,
                                                          beacon: try await beacon(), payloadJSON: Self.payloadJSON(kept), oldSubmissionId: oldId)
            var data = env.envelope["data"] as? [String: Any] ?? [:]
            let approval = try await enclave.authorizeTwoListRecovery(idToken: try await token(), ledger: ledger, scope: scope, op: "replace",
                                                                      devicePubHex: d.key.publicKeyHex, data: data)
            let co = try await post(root + "/ledger/recovery/cosign", approval)
            var auth = approval
            auth["reconciliation_signature"] = co["reconciliation_signature"]
            if let chain = co["chain_reconciliation_signature"], !(chain is NSNull) { auth["chain_reconciliation_signature"] = chain }
            data["recovery_authorization"] = auth
            env = MessengerCrypto.Envelope(envelope: ["op": "replace", "data": data], submissionId: env.submissionId)
            _ = try await submitter.submit(env.envelope)
            try await published(d, env.submissionId)
            owns = true
            return kept
        } catch let e as SealedVaultError where e.status == 404 {
            return nil // nothing saved by this account yet
        } catch let e as EnrollmentRefusal where e.status == 404 {
            return nil
        }
    }

    private func signed(_ op: String) async throws -> [String: Any] {
        let d = try await enrolled()
        let ts = Self.now()
        let sig = try d.key.signature(for: Data(Self.keyMessage(domain: domain, op: op, tenant: tenant, bucket: bucket, timestamp: ts).utf8))
        return ["device_pub_key": d.key.publicKeyHex, "timestamp": ts, "signature": sig.base64EncodedString()]
    }

    private func beacon() async throws -> TenantBallot.Beacon {
        let b = try await submitter.beacon()
        guard let hash = b["hash"] as? String else { throw SealedVaultError(status: 502, code: nil, message: "no beacon") }
        let height = (b["height"] as? NSNumber)?.int64Value ?? Int64(b["height"] as? String ?? "") ?? 0
        return TenantBallot.Beacon(hash: hash, height: height)
    }

    private func submissions() async throws -> [[String: Any]] {
        let out = try await get(root + "/ledger/records/" + (bucket.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? bucket))
        var records: [String: Any] = [:]
        if let s = out["records"] as? String, let d = s.data(using: .utf8) { records = (try? JSONSerialization.jsonObject(with: d)) as? [String: Any] ?? [:] }
        else if let o = out["records"] as? [String: Any] { records = o }
        return records["submissions"] as? [[String: Any]] ?? []
    }

    private func ownEntry(_ d: Device) async throws -> [String: Any]? {
        let owner = Self.ownerHash(devicePubHex: d.key.publicKeyHex, scope: scope)
        return try await submissions().first { $0["owner_hash"] as? String == owner }
    }

    /// Waits until the gate has published this key's write (or, with nil, its withdrawal).
    private func published(_ d: Device, _ submissionId: String?) async throws {
        for _ in 0..<publishTries {
            try await Task.sleep(nanoseconds: waitNanos)
            let own = try await ownEntry(d)
            if let submissionId { if own?["submission_id"] as? String == submissionId { return } } else if own == nil { return }
        }
        throw SealedVaultError(status: 504, code: "not_published", message: "The ledger has not published this yet")
    }

    private func call(_ path: String, _ body: [String: Any]) async throws -> [String: Any] { try await post("\(root)/\(items)/\(path)", body) }

    private func post(_ url: String, _ body: [String: Any]) async throws -> [String: Any] {
        guard let u = URL(string: url) else { throw EnclaveAttestationError.invalidURL }
        var req = URLRequest(url: u)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONSerialization.data(withJSONObject: body)
        return try await send(req)
    }

    private func get(_ url: String) async throws -> [String: Any] {
        guard let u = URL(string: url) else { throw EnclaveAttestationError.invalidURL }
        return try await send(URLRequest(url: u))
    }

    private func send(_ req: URLRequest) async throws -> [String: Any] {
        let (data, response) = try await session.data(for: req)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        let out = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        guard (200..<300).contains(status) else {
            throw SealedVaultError(status: status, code: out["code"] as? String, message: out["error"] as? String ?? "HTTP \(status)")
        }
        return out
    }

    // MARK: - messages (shared with the web and Android)

    static func now() -> Int64 { Int64(Date().timeIntervalSince1970) }

    static func payloadJSON(_ commitment: String) -> String { "{\"content_commitment\":\(SealedProgram.jsString(commitment))}" }

    static func commitment(of entry: [String: Any]?) -> String? {
        var p = entry?["payload"] as? [String: Any]
        if p == nil, let s = entry?["payload"] as? String, let d = s.data(using: .utf8) { p = (try? JSONSerialization.jsonObject(with: d)) as? [String: Any] }
        guard let c = p?["content_commitment"] as? String, c.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil else { return nil }
        return c
    }

    /// sealedVault.sealMessage: SHA-256 of the seal statement (it names the sealed vault's commitment), which the key signs.
    public static func sealMessage(domain: String, tenant: String, bucket: String, timestamp: Int64, commitment: String, replaces: String?) -> Data {
        let statement = "\(domain)-vault-seal-v2\0\(tenant)\0\(bucket)\0\(timestamp)\0\(replaces ?? "")\0\(commitment)"
        return Data(SHA256.hash(data: Data(statement.utf8)))
    }

    /// sealedVault.commitmentOfSealed: sha256 of the sealed text, the commitment the entry names.
    public static func commitment(ofSealed sealed: String) -> String {
        SHA256.hash(data: Data(sealed.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    /// AES-256-GCM under the seal key: base64(iv(12) || ciphertext || tag), bound to the vault's scope (web sealVault).
    public static func sealVault(key: Data, scope: String, vault: [String: Any]) throws -> String {
        let box = try AES.GCM.seal(Data(try SealedProgram.canonicalValue(vault).utf8), using: SymmetricKey(data: key), authenticating: Data("vault:\(scope)".utf8))
        return (Data(box.nonce) + box.ciphertext + box.tag).base64EncodedString()
    }

    public static func openVault(key: Data, scope: String, sealed: String) throws -> [String: Any] {
        guard let b = Data(base64Encoded: sealed), b.count >= 28 else { throw SealedVaultError(status: 0, code: "not_openable", message: "not a sealed vault") }
        do {
            let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: b.prefix(12)), ciphertext: b.dropFirst(12).dropLast(16), tag: b.suffix(16))
            let plain = try AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: Data("vault:\(scope)".utf8))
            guard let v = try JSONSerialization.jsonObject(with: plain) as? [String: Any] else { throw SealedVaultError(status: 0, code: "not_openable", message: "not a vault") }
            return v
        } catch let e as SealedVaultError { throw e } catch {
            throw SealedVaultError(status: 0, code: "not_openable", message: "This vault was not sealed under this account's key")
        }
    }

    /// sealedVault.keyMessage: what the key signs to open or erase.
    public static func keyMessage(domain: String, op: String, tenant: String, bucket: String, timestamp: Int64) -> String {
        "\(domain)-vault-\(op)-v1:\(tenant):\(bucket):\(timestamp)"
    }

    /// twoListClient.ownerHash: the owner_hash on the key's List 1 entry.
    public static func ownerHash(devicePubHex: String, scope: String) -> String {
        SHA256.hash(data: Data("two-list-owner:\(devicePubHex):\(scope)".utf8)).map { String(format: "%02x", $0) }.joined()
    }

    /// twoListClient.recoveryTargetMessage.
    public static func recoveryTargetMessage(scope: String, identityHash: String, timestamp: Int64) -> String {
        "shyware-recovery-target:v1:\(scope):\(identityHash):\(timestamp)"
    }
}
