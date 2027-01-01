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
// factor (PasskeyFactor.platform(rpId: <the site's apex>)) adds the owner factor, as on the web: the
// key becomes sha256(label || split key || F), F wrapped per passkey at the RA, so an enclave and an
// RA together still can't read the vault. A vault sealed before the factor opens with the split key
// once and is re-sealed with the factor.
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
    private var splitOnly: Data?
    private var resealed = false
    private let factor: PasskeyFactor?
    private let submitter: TwoListSubmitter
    private let session: URLSession
    private let publishTries: Int
    private let waitNanos: UInt64
    private let recipient: Bool

    private struct Device { let key: VoterKey; let enrollment: ScopeAttestation }
    private var device: Device?
    private var owns = false
    private var item: Item?

    public init(tenant: String, bucket: String, domain: String, apiBase: String,
                idToken: @escaping @Sendable () async throws -> String?,
                items: String = "vault", gateBase: String = "https://attest.thumbprint.us:8443", ledger: String = "community",
                session: URLSession = .shared, publishTries: Int = 20, waitSeconds: Double = 1.5,
                ohttpKeyConfigsHex: [String]? = nil, recipient: Bool = false, factor: PasskeyFactor? = nil, device: TenantDevice? = nil) throws {
        self.tenant = tenant; self.bucket = bucket; self.domain = domain; self.items = items; self.ledger = ledger
        self.scope = "\(tenant)/store/\(bucket)"
        self.root = (apiBase.hasSuffix("/") ? String(apiBase.dropLast()) : apiBase) + "/api"
        self.idToken = idToken
        self.enclave = TenantEnrollmentClient(gateBase: gateBase, session: session, ohttpKeyConfigsHex: ohttpKeyConfigsHex)
        self.sealedEnclave = EnclaveTransport.enclave(gateBase: gateBase, configsHex: ohttpKeyConfigsHex, session: session)
        self.submitter = try TwoListSubmitter(ledgerBase: root + "/ledger", core: "store", session: session, device: device)
        self.session = session
        self.publishTries = publishTries
        self.waitNanos = UInt64(waitSeconds * 1_000_000_000)
        self.recipient = recipient
        self.factor = factor
    }

    /// The account's vault, or nil when it has saved nothing yet.
    public func load() async throws -> [String: Any]? {
        recipientNotice = nil
        guard let commitment = try await takeOver() else { return nil }
        let v = try await opened(try await call("open", try await signed("open")))
        if resealed, let v { resealed = false; try await save(v); return v } // now under the owner factor (and granted)
        if recipient, v != nil, item != nil { recipientNotice = await regrant(commitment) }
        return v
    }

    /// Recipient class, after load() (web recipientNotice): nil when the recipient's grant was already current.
    public enum RecipientNotice: String, Sendable {
        /// The recipient changed its key since the last save; this load granted the entry to the new key.
        case reshared
        /// That grant couldn't be made: the recipient can't read the entry until the account saves it again.
        case saveAgain = "save_again"
    }
    public private(set) var recipientNotice: RecipientNotice?

    private func regrant(_ commitment: String) async -> RecipientNotice? {
        do { return try await grantRecipient(commitment) ? nil : .reshared } catch { return .saveAgain }
    }

    /// Adds another passkey (another ecosystem's) for this account's owner factor; its credential id.
    @discardableResult
    public func addPasskey() async throws -> String {
        guard let factor else { throw SealedVaultError(status: 0, code: nil, message: "This vault has no owner factor") }
        _ = try await keyOf() // unlocks, with a fresh ticket for the new wrap
        return try await factor.addPasskey()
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
        let sealed = try await sealedFor(vault, previous: previous)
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
        if recipient { try await grantRecipient(commitment) }
        return commitment
    }

    /// Drops the vault and withdraws the account's entry; false when there was nothing to erase.
    @discardableResult
    public func erase() async throws -> Bool {
        if try await takeOver() == nil, !owns { return false }
        let d = try await enrolled()
        _ = try await call("erase", try await signed("erase"))
        item = nil
        if let own = try await ownEntry(d), let old = own["submission_id"] as? String {
            let env = try MessengerCrypto.twoListEnvelope(op: "withdraw", scope: scope, scopingId: bucket, key: d.key,
                                                          enrollment: d.enrollment, beacon: try await beacon(), oldSubmissionId: old)
            _ = try await submitter.submit(env.envelope)
            try await published(d, nil)
        }
        owns = false
        return true
    }

    /// One of the recipient's answers, opened on this device.
    public struct Reply: Sendable { public let id: String; public let text: String; public let at: String }

    /// The recipient's answers to this account (recipient class), opened here.
    public func replies() async throws -> [Reply] {
        guard recipient else { throw SealedVaultError(status: 0, code: nil, message: "replies are for the recipient class") }
        if item == nil {
            guard try await takeOver() != nil else { return [] }
            _ = try await opened(try await call("open", try await signed("open")))
        }
        guard let it = item else { return [] }
        let list = (try await get("\(root)/\(items)/answers/\(it.id)"))["answers"] as? [[String: Any]] ?? []
        return list.compactMap { r in
            guard let sealed = r["sealed"] as? String, let m = try? Self.openVault(key: it.key, scope: Self.answerScope(scope, itemId: it.id), sealed: sealed),
                  let text = m["text"] as? String else { return nil }
            return Reply(id: r["id"] as? String ?? "", text: text, at: (m["at"] as? String) ?? (r["at"] as? String) ?? "")
        }
    }

    /// Forgets this run's key (sign-out).
    public func forget() async { device = nil; owns = false; sealKey = nil; splitOnly = nil; item = nil; await factor?.forget() }

    // MARK: - internals

    /// The account's seal key from the enclave's half and the RA's (and the owner factor, when set).
    private func keyOf() async throws -> Data {
        if let sealKey { return sealKey }
        let session = self.session
        let k = try await SplitKey.ownerKeys(enclave: sealedEnclave, raHalfURL: root + "/ledger/wire-half", ledger: ledger, tenant: tenant,
                                             scope: SplitKey.storeSealScope(tenant: tenant, bucket: bucket), proof: ["id_token": try await token()],
                                             factor: factor) { url, body in try await Self.post(session, url, body) }
        sealKey = k.key
        splitOnly = k.key == k.splitKey ? nil : k.splitKey
        return k.key
    }

    private func opened(_ out: [String: Any]) async throws -> [String: Any]? {
        guard let sealed = out["sealed"] as? String, !sealed.isEmpty else { return nil }
        let key = try await keyOf()
        do { return try openWith(key, sealed) } catch let e as SealedVaultError where e.code == "not_openable" {
            // Sealed before the owner factor: opens with the split key alone, and the next save re-seals it.
            guard let splitOnly else { throw e }
            let v = try openWith(splitOnly, sealed)
            resealed = true
            return v
        }
    }

    private func openWith(_ key: Data, _ sealed: String) throws -> [String: Any] {
        guard recipient else { return try Self.openVault(key: key, scope: scope, sealed: sealed) }
        let own = try Self.openOwnItem(ownerKey: key, scope: scope, sealed: sealed)
        item = own.item
        return own.entry
    }

    private func recipientKem() async throws -> String {
        guard let kemPub = (try await get("\(root)/\(items)/recipient"))["kem_pub"] as? String, kemPub.count == 2368, Data(hexString: kemPub) != nil else {
            throw SealedVaultError(status: 404, code: "no_recipient", message: "The recipient has no key yet")
        }
        return kemPub
    }

    private func sealedFor(_ vault: [String: Any], previous: String?) async throws -> String {
        guard recipient else { return try Self.sealVault(key: try await keyOf(), scope: scope, vault: vault) }
        _ = try await recipientKem()
        if item == nil, previous != nil { _ = try await opened(try await call("open", try await signed("open"))) }
        let it = item ?? Self.newItem()
        item = it
        return try Self.sealItem(ownerKey: try await keyOf(), scope: scope, item: it, entry: vault)
    }

    /// Grants the recipient this thread (the server keeps one live grant per item and grantee); true when it already had one.
    @discardableResult
    private func grantRecipient(_ commitment: String) async throws -> Bool {
        guard let it = item else { return true }
        let grant = try Self.makeGrant(ownerKey: try await keyOf(), scope: scope, item: it, granteeKemPubHex: try await recipientKem(), purpose: "recipient")
        return (try await call("grants", ["grant": grant, "content_commitment": commitment]))["already"] as? Bool == true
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

    private func post(_ url: String, _ body: [String: Any]) async throws -> [String: Any] { try await Self.post(session, url, body) }

    private static func post(_ session: URLSession, _ url: String, _ body: [String: Any]) async throws -> [String: Any] {
        guard let u = URL(string: url) else { throw EnclaveAttestationError.invalidURL }
        var req = URLRequest(url: u)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONSerialization.data(withJSONObject: body)
        return try await send(session, req)
    }

    private func get(_ url: String) async throws -> [String: Any] {
        guard let u = URL(string: url) else { throw EnclaveAttestationError.invalidURL }
        return try await Self.send(session, URLRequest(url: u))
    }

    private static func send(_ session: URLSession, _ req: URLRequest) async throws -> [String: Any] {
        let (data, response) = try await session.data(for: req)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        let out = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        guard (200..<300).contains(status) else {
            throw SealedVaultError(status: status, code: out["code"] as? String, message: out["error"] as? String ?? "HTTP \(status)")
        }
        return out
    }

    // MARK: - messages (shared with the web and Android)

    public static func now() -> Int64 { Int64(Date().timeIntervalSince1970) }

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
    public static let itemContract = "shystore-item-v1"
    public static let grantContract = "shyware-grant-v1"
    public static let mailContract = "shymail-v1"

    /// An ML-KEM-768 key from its 64-byte seed (d || z), as web mailKeysFromSeed (CryptoKit on 26+, JavaScriptCore below).
    public struct MailKeys: Sendable {
        public let seed: Data
        public let kemPublicKey: Data
        public var kemPubHex: String { Notes.hex(kemPublicKey) }
        public init(seed: Data) throws {
            guard seed.count == 64 else { throw CryptoKitError.incorrectKeySize }
            self.seed = seed
            kemPublicKey = try Notes.oneTimeKemPublicKey(seed: seed)
        }
        public func decapsulate(_ cipherText: Data) throws -> Data {
            if #available(iOS 26.0, macOS 26.0, *) {
                return try MLKEM768.PrivateKey(seedRepresentation: seed, publicKey: nil).decapsulate(cipherText).withUnsafeBytes { Data($0) }
            }
            return try MLDSAJavaScript.shared.kemDecapsulate(seed: seed, cipherText: cipherText)
        }
    }
    /// A sealed item's id and key (web grants newItem).
    public struct Item: Sendable { public let id: String; public let key: Data }
    public struct OwnItem { public let item: Item; public let entry: [String: Any] }

    private static func sha256Hex(_ d: Data) -> String { Notes.hex(Data(SHA256.hash(data: d))) }
    private static func digest(_ s: String) -> Data { Data(SHA256.hash(data: Data(s.utf8))) }
    private static func random(_ n: Int) -> Data {
        var d = Data(count: n)
        let status = d.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, n, $0.baseAddress!) }
        precondition(status == errSecSuccess, "SecRandomCopyBytes failed")
        return d
    }

    /// web grants.grantSigner: the owner's grant-signing key, from its own key.
    public static func grantSigner(ownerKey: Data) throws -> VoterKey {
        try VoterKey(rawRepresentation: Data(SHA512.hash(data: Data("shyware-grant-signer-v1\0".utf8) + ownerKey)).prefix(32))
    }
    /// web grants.addressOf: sha256 of the ML-KEM-768 public key, hex.
    public static func addressOf(kemPubHex: String) -> String { sha256Hex(Data(hexString: kemPubHex) ?? Data()) }
    public static func itemScope(_ scope: String) -> String { "\(scope)/item" }
    public static func itemKeyScope(_ scope: String, itemId: String) -> String { "\(scope)/item-key/\(itemId)" }
    public static func grantScope(_ scope: String, itemId: String) -> String { "\(scope)/grant/\(itemId)" }
    public static func answerScope(_ scope: String, itemId: String) -> String { "\(scope)/answer/\(itemId)" }
    public static func newItem() -> Item { Item(id: Notes.hex(random(32)), key: random(32)) }

    /// web grants.sealItem: the entry sealed once, its key wrapped for the owner, the signer named.
    public static func sealItem(ownerKey: Data, scope: String, item: Item, entry: [String: Any]) throws -> String {
        let body: [String: Any] = ["v": itemContract, "item_id": item.id, "signer": try grantSigner(ownerKey: ownerKey).publicKeyHex,
                                   "ct": try sealVault(key: item.key, scope: itemScope(scope), vault: entry),
                                   "key": try sealVault(key: ownerKey, scope: itemKeyScope(scope, itemId: item.id), vault: ["item_key": Notes.hex(item.key)])]
        return try JSONSerialization.data(withJSONObject: body).base64EncodedString()
    }
    /// web grants.itemOf: the item's outer fields, or nil.
    public static func itemOf(_ sealed: String) -> [String: Any]? {
        guard let d = Data(base64Encoded: sealed), let o = (try? JSONSerialization.jsonObject(with: d)) as? [String: Any], o["v"] as? String == itemContract,
              let id = o["item_id"] as? String, id.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil else { return nil }
        return o
    }
    /// web grants.openOwnItem.
    public static func openOwnItem(ownerKey: Data, scope: String, sealed: String) throws -> OwnItem {
        guard let o = itemOf(sealed), let id = o["item_id"] as? String, let wrapped = o["key"] as? String, let ct = o["ct"] as? String else {
            throw SealedVaultError(status: 0, code: "not_openable", message: "This entry is not a sealed item")
        }
        guard let keyHex = try openVault(key: ownerKey, scope: itemKeyScope(scope, itemId: id), sealed: wrapped)["item_key"] as? String, let key = Data(hexString: keyHex) else {
            throw SealedVaultError(status: 0, code: "not_openable", message: "This item's key is not wrapped for this account")
        }
        return OwnItem(item: Item(id: id, key: key), entry: try openVault(key: key, scope: itemScope(scope), sealed: ct))
    }

    /// web grants.grantMessage: the bytes a grant's signature covers.
    public static func grantMessage(_ g: [String: Any]) -> Data {
        let issued = (g["issued_at"] as? Int64).map(String.init) ?? (g["issued_at"] as? Int).map(String.init) ?? "\(g["issued_at"] ?? "")"
        let parts = [grantContract, g["grant_id"] as? String ?? "", g["scope"] as? String ?? "", g["item_id"] as? String ?? "", g["grantee"] as? String ?? "",
                     g["purpose"] as? String ?? "", issued, sha256Hex(Data((g["wrap"] as? String ?? "").utf8))]
        return digest(parts.joined(separator: "\0"))
    }
    /// web grants.makeGrant: the item granted to the holder of granteeKemPubHex.
    public static func makeGrant(ownerKey: Data, scope: String, item: Item, granteeKemPubHex: String, purpose: String, issuedAt: Int64 = now()) throws -> [String: Any] {
        let signer = try grantSigner(ownerKey: ownerKey)
        let wrap = try JSONSerialization.data(withJSONObject: try sealMail(kemPubHex: granteeKemPubHex, scope: grantScope(scope, itemId: item.id),
                                                                             message: ["text": Notes.hex(item.key)])).base64EncodedString()
        var g: [String: Any] = ["v": grantContract, "grant_id": Notes.hex(random(16)), "scope": scope, "item_id": item.id,
                                "grantee": addressOf(kemPubHex: granteeKemPubHex), "purpose": String(purpose.prefix(80)), "issued_at": issuedAt,
                                "wrap": wrap, "signer": signer.publicKeyHex]
        g["sig"] = try signer.signature(for: grantMessage(g)).base64EncodedString()
        return g
    }
    /// web grants.openGrant: the item key, with the grantee's directory keys.
    public static func openGrant(keys: MailKeys, grant g: [String: Any]) throws -> Data {
        guard let w = Data(base64Encoded: g["wrap"] as? String ?? ""), let payload = (try? JSONSerialization.jsonObject(with: w)) as? [String: Any],
              let m = openMail(keys: keys, scope: grantScope(g["scope"] as? String ?? "", itemId: g["item_id"] as? String ?? ""), payload: payload),
              let k = m["text"] as? String, k.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil, let key = Data(hexString: k) else {
            throw SealedVaultError(status: 0, code: "not_openable", message: "This grant was not sealed to this key")
        }
        return key
    }
    /// web grants.directoryMessage: what a grantee's directory owner key signs to publish its key.
    public static func directoryMessage(scope: String, kemPubHex: String, ownerPubHex: String, timestamp: Int64) -> Data {
        digest("shyware-grant-directory-v1\0\(scope)\0\(kemPubHex)\0\(ownerPubHex)\0\(timestamp)")
    }
    /// A grantee's directory keys from its own key (web sealedVault recipientKeys): the ML-KEM-768
    /// key grants are sealed to, the ML-DSA-65 key that signs directory and access requests, and
    /// the address (sha256 of the KEM public key).
    public struct RecipientKeys: @unchecked Sendable {
        public let kem: MailKeys
        public let owner: VoterKey
        public var ownerPubHex: String { owner.publicKeyHex }
        public var address: String { SealedVault.addressOf(kemPubHex: kem.kemPubHex) }
    }
    public static func recipientKeys(sealKey: Data) throws -> RecipientKeys {
        let kemSeed = Data(SHA512.hash(data: Data("shyware-store-recipient-kem-v1\0".utf8) + sealKey))
        let ownerSeed = Data(SHA512.hash(data: Data("shyware-store-recipient-owner-v1\0".utf8) + sealKey)).prefix(32)
        return RecipientKeys(kem: try MailKeys(seed: kemSeed), owner: try VoterKey(rawRepresentation: Data(ownerSeed)))
    }
    public static func revokeMessage(scope: String, grantId: String, timestamp: Int64) -> Data { digest("shyware-grant-revoke-v1\0\(scope)\0\(grantId)\0\(timestamp)") }
    public static func accessMessage(scope: String, address: String, timestamp: Int64) -> Data { digest("shyware-grant-access-v1\0\(scope)\0\(address)\0\(timestamp)") }
    public static func answerMessage(scope: String, itemId: String, sealed: String, timestamp: Int64) -> Data {
        digest("shyware-grant-answer-v1\0\(scope)\0\(itemId)\0\(sha256Hex(Data(sealed.utf8)))\0\(timestamp)")
    }

    private static func mailKey(_ secret: Data, scope: String) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: secret), salt: Data(), info: Data("shymail-key-v1\0\(scope)".utf8), outputByteCount: 32)
    }

    /// web sealMail: a fresh encapsulation to the key, AES-256-GCM under HKDF of the secret, bound to the scope.
    public static func sealMail(kemPubHex: String, scope: String, message: [String: Any]) throws -> [String: Any] {
        guard let pub = Data(hexString: kemPubHex) else { throw CryptoKitError.incorrectKeySize }
        let (ct, secret) = try Notes.encapsulate(pub)
        let box = try AES.GCM.seal(try JSONSerialization.data(withJSONObject: message), using: mailKey(secret, scope: scope), authenticating: Data(scope.utf8))
        return ["v": mailContract, "kem_ct": ct.base64EncodedString(), "iv": Data(box.nonce).base64EncodedString(),
                "ct": (box.ciphertext + box.tag).base64EncodedString()]
    }

    /// web openMail: the message, or nil when it isn't for these keys.
    public static func openMail(keys: MailKeys, scope: String, payload: [String: Any]) -> [String: Any]? {
        guard payload["v"] as? String == mailContract, let ct = Data(base64Encoded: payload["kem_ct"] as? String ?? ""),
              let iv = Data(base64Encoded: payload["iv"] as? String ?? ""), let box = Data(base64Encoded: payload["ct"] as? String ?? ""), box.count >= 16,
              let secret = try? keys.decapsulate(ct), let nonce = try? AES.GCM.Nonce(data: iv),
              let sealedBox = try? AES.GCM.SealedBox(nonce: nonce, ciphertext: box.dropLast(16), tag: box.suffix(16)),
              let plain = try? AES.GCM.open(sealedBox, using: mailKey(secret, scope: scope), authenticating: Data(scope.utf8)),
              let m = (try? JSONSerialization.jsonObject(with: plain)) as? [String: Any], m["text"] is String else { return nil }
        return m
    }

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
