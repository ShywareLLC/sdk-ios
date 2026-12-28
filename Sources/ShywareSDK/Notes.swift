import CryptoKit
import Foundation
import ShywareMembershipFFI

// Wire notes (core domain/state/shynotes): the Swift half of the web SDK's
// clients/notes and Android's Notes.kt. Callers only, no UI.
//
// Money as two lists: each note is a List 1 entry {amount, kem_ct} under a
// one-time owner commitment; List 2 holds one holder hash per note that only
// the admission gate can derive. Payer initiated:
//
//   1. NoteKeys: an ML-DSA-65 device key and an ML-KEM-768 receive key, kept
//      as their seeds (store both in the Keychain). The device key's seed also
//      gives the spend secret, whose spend point the address publishes.
//   2. Enroll the device key for Notes.receiveScope(tenant) like any scope,
//      then NotesClient.requestReceiveAddress: a reusable address the enclave
//      signs, with the payee's identity sealed to it. Share it with payers.
//   3. Notes.payTo encapsulates to the receive key: the shared secret gives a
//      one-time tag; the note's owner is Poseidon2(spend point || tag);
//      Notes.findMine finds the notes these keys can spend by trial
//      decapsulation, on the device.
//   4. Notes.buildPay proves knowledge of every input's spend secret and tag in
//      zero knowledge (zk/membership notes.rs), checked by the chain, which
//      never sees a spend key or point; the tenant authority signs mints
//      (buildMint) and co-signs burns (signAsAuthority).

/// A payee's receive keys. The same seeds give the same keys on web and Android.
public struct NoteKeys {
    public static let kemPublicKeyBytes = 1184
    public static let kemCiphertextBytes = 1088

    /// The ML-DSA-65 spend key (its 32-byte seed is `spend.rawRepresentation`).
    public let spend: VoterKey
    /// The ML-KEM-768 seed (64 bytes, d || z): the receive key's private half.
    public let kemSeed: Data
    /// The receive key (1184 bytes).
    public let kemPublicKey: Data
    private let cryptoKitKEM: Any?

    /// Fresh keys.
    public init() {
        var seed = Data(count: 64)
        let status = seed.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 64, $0.baseAddress!) }
        precondition(status == errSecSuccess, "SecRandomCopyBytes failed")
        try! self.init(spendSeed: VoterKey().rawRepresentation, kemSeed: seed)
    }

    public init(spendSeed: Data, kemSeed: Data) throws {
        try self.init(spendSeed: spendSeed, kemSeed: kemSeed, engine: .automatic)
    }

    /// `engine: .javaScript` forces the pre-26 path (tests run both on 26).
    init(spendSeed: Data, kemSeed: Data, engine: VoterKey.Engine) throws {
        guard kemSeed.count == 64 else { throw CryptoKitError.incorrectKeySize }
        spend = try VoterKey(seed: spendSeed, engine: engine)
        self.kemSeed = kemSeed
        if engine == .automatic, #available(iOS 26.0, macOS 26.0, *) {
            let key = try MLKEM768.PrivateKey(seedRepresentation: kemSeed, publicKey: nil)
            cryptoKitKEM = key
            kemPublicKey = key.publicKey.rawRepresentation
        } else {
            cryptoKitKEM = nil
            kemPublicKey = try MLDSAJavaScript.shared.kemPublicKey(seed: kemSeed)
        }
    }

    public var spendPubHex: String { spend.publicKeyHex }
    /// The spend secret (never leaves the device).
    var spendSecret: Data { Data(SHA256.hash(data: Data("shynotes-spend-secret-v1\0".utf8) + spend.rawRepresentation)) }
    /// The public spend point a receive address carries.
    public var spendPointHex: String { Notes.hex(NoteSpend.point(spendSecret)) }
    public var kemPubHex: String { Notes.hex(kemPublicKey) }

    /// The shared secret for a note's ciphertext (a wrong key gives a wrong secret).
    public func decapsulate(_ cipherText: Data) throws -> Data {
        if #available(iOS 26.0, macOS 26.0, *), let key = cryptoKitKEM as? MLKEM768.PrivateKey {
            return try key.decapsulate(cipherText).withUnsafeBytes { Data($0) }
        }
        return try MLDSAJavaScript.shared.kemDecapsulate(seed: kemSeed, cipherText: cipherText)
    }
}

public enum Notes {
    public struct Beacon: Sendable { public let hash: String; public let height: Int64
        public init(hash: String, height: Int64) { self.hash = hash; self.height = height } }
    public struct Envelope: @unchecked Sendable { public let envelope: [String: Any]; public let noteIds: [String] }
    /// A note these keys can spend: the published note and its tag. On a
    /// committed asset, `opened` is the amount read from the masked amount and
    /// checked against the commitment, and `blind` its opening.
    public struct Owned: @unchecked Sendable {
        public let note: [String: Any]; public let tag: String
        public var opened: Int64? = nil; public var blind: String? = nil
        public var amount: Int64 { opened ?? ((note["payload"] as? [String: Any])?["amount"] as? NSNumber)?.int64Value ?? 0 }
        public var noteId: String { note["submission_id"] as? String ?? "" }
    }
    /// An owned note with the keys and address that own it, ready to spend.
    public struct Spendable { public let owned: Owned; public let keys: NoteKeys; public let address: [String: Any]
        public init(owned: Owned, keys: NoteKeys, address: [String: Any]) { self.owned = owned; self.keys = keys; self.address = address } }

    public struct Refusal: Error, LocalizedError { public let message: String; public var errorDescription: String? { message } }

    public static func receiveScope(tenant: String) -> String { "\(tenant)/notes/receive" }
    public static let maxInputs = 8
    public static func addressRequestMessage(tenant: String, kemPubHex: String, spendPointHex: String) -> String {
        "shynotes-address-request-v2:\(tenant):\(kemPubHex):\(spendPointHex)"
    }

    static func hex<S: Sequence>(_ bytes: S) -> String where S.Element == UInt8 { bytes.map { String(format: "%02x", $0) }.joined() }
    private static func sha256(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }
    private static func sha256Hex(_ s: String) -> String { hex(sha256(Data(s.utf8))) }
    private static func randomHex() -> String { hex((0..<32).map { _ in UInt8.random(in: 0...255) }) }
    private static func str(_ d: [String: Any], _ k: String) -> String { d[k] as? String ?? "" }

    public static func addressId(_ a: [String: Any]) -> String {
        sha256Hex("shynotes-address-v2\0\(str(a, "tenant"))\0\(str(a, "kem_pub"))\0\(str(a, "spend_pub"))\0\(str(a, "spend_point"))\0\(str(a, "holder"))")
    }
    /// A note's owner: Poseidon2(spend point || tag), as the chain's spend proof sees it ("" if malformed).
    public static func noteOwner(spendPointHex: String, tagHex: String) -> String {
        guard let p = Data(hexString: spendPointHex), p.count == 32, let t = Data(hexString: tagHex), t.count == 32, let o = NoteSpend.owner(point: p, tag: t) else { return "" }
        return hex(o)
    }
    public static func tag(fromSecret secret: Data) -> String { hex(sha256(Data("shynotes-tag-v1\0".utf8) + secret)) }
    public static func noteId(beaconHex: String, nonceHex: String, index: Int) -> String {
        var i = UInt32(index).bigEndian
        return hex(sha256((Data(hexString: beaconHex) ?? Data()) + (Data(hexString: nonceHex) ?? Data()) + Data(bytes: &i, count: 4)))
    }

    private static func amount(_ v: Any?) -> Int64 { (v as? NSNumber)?.int64Value ?? 0 }

    /// What a transfer fixes about its outputs (core shynotes.OutputsHash; the chain recomputes it).
    public static func outputsHash(_ outputs: [[String: Any]]) -> String {
        sha256Hex(outputs.map { o in
            let k = sha256Hex(str(o, "kem_ct"))
            return o["commitment"] != nil ? "\(str(o, "owner_hash")):\(str(o, "commitment")):\(str(o, "amount_ct")):\(k)"
                : "\(str(o, "owner_hash")):\(amount(o["amount"])):\(k)"
        }.joined(separator: "\n"))
    }

    /// A committed asset's note commitment (core `shynotes.AmountCommitment`).
    public static func amountCommitment(assetId: String, amount: Int64, blindHex: String) -> String {
        sha256Hex("shynotes-amount-v1\0\(assetId)\0\(amount)\0\(blindHex)")
    }

    /// The blind and amount mask payer and payee derive from a committed note's KEM shared secret.
    public static func amountKeys(secret: Data) -> (blind: String, mask: Data) {
        (hex(sha256(Data("shynotes-blind-v1\0".utf8) + secret)), sha256(Data("shynotes-amount-mask-v1\0".utf8) + secret).prefix(8))
    }

    static func maskAmount(_ amount: Int64, mask: Data) -> String {
        var be = UInt64(amount).bigEndian
        let b = Data(bytes: &be, count: 8)
        return Data(zip(b, mask).map { $0 ^ $1 }).base64EncodedString()
    }

    static func unmaskAmount(_ amountCt: String, mask: Data) -> Int64? {
        guard let b = Data(base64Encoded: amountCt), b.count == 8 else { return nil }
        let v = zip(b, mask).map { $0 ^ $1 }.reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
        return v >= 1 && v <= UInt64(Int64.max) ? Int64(v) : nil
    }

    /// The 32 bytes a payment's spend proof is bound to (core shynotes.PayMessage).
    public static func payMessage(envelope: [String: Any]) -> Data {
        let d = envelope["data"] as? [String: Any] ?? [:]
        let inputs = (d["inputs"] as? [[String: Any]] ?? []).map { str($0, "note_id") }.joined(separator: ",")
        return sha256(Data("shynotes-pay-v2\0\(str(d, "scoping_id"))\0\(str(d, "submission_nonce"))\0\(str(d, "beacon_block_hash"))\0\(str(d, "burn"))\0\(inputs)\0\(outputsHash(d["outputs"] as? [[String: Any]] ?? []))".utf8))
    }

    /// The 32 bytes the tenant authority signs on a mint or a burning payment (to the gate).
    public static func message(tenant: String, envelope: [String: Any]) -> Data {
        let op = envelope["op"] as? String ?? ""
        let d = envelope["data"] as? [String: Any] ?? [:]
        let issuance = op == "mint" ? str(d, "issuance_id") : str(d, "burn")
        let inputs = (d["inputs"] as? [[String: Any]] ?? []).map { str($0, "note_id") }.joined(separator: ",")
        return sha256(Data("shynotes-\(op)-authority-v2\0\(tenant)\0\(str(d, "scoping_id"))\0\(str(d, "submission_nonce"))\0\(str(d, "beacon_block_hash"))\0\(issuance)\0\(inputs)\0\(outputsHash(d["outputs"] as? [[String: Any]] ?? []))".utf8))
    }

    private static func encapsulate(_ kemPub: Data) throws -> (Data, Data) {
        if #available(iOS 26.0, macOS 26.0, *) {
            let r = try MLKEM768.PublicKey(rawRepresentation: kemPub).encapsulate()
            return (r.encapsulated, r.sharedSecret.withUnsafeBytes { Data($0) })
        }
        let r = try MLDSAJavaScript.shared.kemEncapsulate(publicKey: kemPub)
        return (r.cipherText, r.sharedSecret)
    }

    /// One output paying `amount` to `address` (the payer's half; the tag goes
    /// to the gate, never the ledger). committedAsset: the asset is committed;
    /// the output also carries the commitment and masked amount the ledger
    /// keeps, and the blind only the gate sees.
    public static func payTo(address: [String: Any], amount: Int64, committedAsset: String? = nil) throws -> [String: Any] {
        guard amount >= 1 else { throw Refusal(message: "an amount is a positive integer in the asset's smallest unit") }
        guard let kemPub = Data(hexString: str(address, "kem_pub")), kemPub.count == NoteKeys.kemPublicKeyBytes, str(address, "spend_pub").count == 3904,
              str(address, "spend_point").range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil
        else { throw Refusal(message: "not a receive address") }
        let (ct, secret) = try encapsulate(kemPub)
        let t = tag(fromSecret: secret)
        var out: [String: Any] = ["amount": amount, "kem_ct": ct.base64EncodedString(), "owner_hash": noteOwner(spendPointHex: str(address, "spend_point"), tagHex: t), "tag": t, "address": address]
        guard let committedAsset else { return out }
        guard committedAsset.range(of: "^[a-z0-9][a-z0-9._-]{0,63}$", options: .regularExpression) != nil else { throw Refusal(message: "a committed output names its asset") }
        let k = amountKeys(secret: secret)
        out["blind"] = k.blind
        out["commitment"] = amountCommitment(assetId: committedAsset, amount: amount, blindHex: k.blind)
        out["amount_ct"] = maskAmount(amount, mask: k.mask)
        return out
    }

    /// The notes in an asset's records these keys can spend (one decapsulation each, on the device).
    public static func findMine(records: [String: Any], keys: NoteKeys) -> [Owned] {
        (records["submissions"] as? [[String: Any]] ?? []).compactMap { note in
            guard let ct = Data(base64Encoded: str(note["payload"] as? [String: Any] ?? [:], "kem_ct")), ct.count == NoteKeys.kemCiphertextBytes,
                  let secret = try? keys.decapsulate(ct) else { return nil }
            let t = tag(fromSecret: secret)
            guard str(note, "owner_hash") == noteOwner(spendPointHex: keys.spendPointHex, tagHex: t) else { return nil }
            let payload = note["payload"] as? [String: Any] ?? [:]
            guard let commitment = payload["commitment"] as? String else { return Owned(note: note, tag: t) }
            // A committed note: open it; one whose opening doesn't match can't be spent.
            let assetId = str(records["period"] as? [String: Any] ?? [:], "period_id")
            let k = amountKeys(secret: secret)
            guard let opened = unmaskAmount(str(payload, "amount_ct"), mask: k.mask),
                  amountCommitment(assetId: assetId, amount: opened, blindHex: k.blind) == commitment else { return nil }
            return Owned(note: note, tag: t, opened: opened, blind: k.blind)
        }
    }

    private static func base(assetId: String, beacon: Beacon) throws -> [String: Any] {
        guard assetId.range(of: "^[a-z0-9][a-z0-9._-]{0,63}$", options: .regularExpression) != nil else { throw Refusal(message: "invalid asset id") }
        let hash = beacon.hash.lowercased()
        guard hash.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil else { throw Refusal(message: "a beacon hash is 32 bytes of hex") }
        return ["scoping_id": assetId, "submission_nonce": randomHex(), "beacon_block_hash": hash, "beacon_block_height": beacon.height]
    }

    /// What a device signs to ask the RA which of its person's notes to recover.
    public static func recoveryTargetMessage(tenant: String, assetId: String, identityHash: String, timestamp: Int64) -> String {
        "shyware-recovery-target:v1:\(tenant)/notes/\(assetId):\(identityHash):\(timestamp)"
    }

    /// A recovery of a lost phone's notes (op "recover"): `inputs` (live note ids the RA named)
    /// into one note for `address` (this device's new one). NotesClient.recoverNotes adds
    /// data.recovery_authorization once the enclave and the RA approve it.
    public static func buildRecover(assetId: String, beacon: Beacon, inputs: [String], amount: Int64, address: [String: Any]) throws -> Envelope {
        guard !inputs.isEmpty, inputs.count <= 32, inputs.allSatisfy({ $0.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil }) else { throw Refusal(message: "a recovery moves 1 to 32 notes") }
        var d = try base(assetId: assetId, beacon: beacon)
        d["inputs"] = inputs
        d["outputs"] = [try payTo(address: address, amount: amount)]
        return withIds(["op": "recover", "data": d])
    }

    private static func withIds(_ envelope: [String: Any]) -> Envelope {
        let d = envelope["data"] as? [String: Any] ?? [:]
        let count = (d["outputs"] as? [Any])?.count ?? 0
        return Envelope(envelope: envelope, noteIds: (0..<count).map { noteId(beaconHex: str(d, "beacon_block_hash"), nonceHex: str(d, "submission_nonce"), index: $0) })
    }

    /// A payment: spends `spend` (1 to 8 notes, one spend proof), pays `outputs` (from payTo);
    /// `burn` names a pending burn issuance (then signAsAuthority).
    public static func buildPay(tenant: String, assetId: String, beacon: Beacon, spend: [Spendable], outputs: [[String: Any]], burn: String? = nil) throws -> Envelope {
        guard !spend.isEmpty else { throw Refusal(message: "a payment spends at least one note") }
        guard spend.count <= maxInputs else { throw Refusal(message: "a payment spends at most 8 notes; pay yourself first to combine them") }
        var d = try base(assetId: assetId, beacon: beacon)
        d["inputs"] = spend.map { s -> [String: Any] in
            var i: [String: Any] = ["note_id": s.owned.noteId, "tag": s.owned.tag, "address": s.address]
            if let blind = s.owned.blind { i["amount"] = s.owned.amount; i["blind"] = blind }
            return i
        }
        d["outputs"] = outputs
        if let burn {
            guard burn.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil else { throw Refusal(message: "burn is a pending issuance id") }
            d["burn"] = burn
        }
        let m = payMessage(envelope: ["op": "pay", "data": d])
        let tags = try spend.map { s -> Data in guard let t = Data(hexString: s.owned.tag), t.count == 32 else { throw Refusal(message: "invalid tag") }; return t }
        guard let proof = NoteSpend.prove(secrets: spend.map { $0.keys.spendSecret }, tags: tags, message: m) else { throw Refusal(message: "invalid spend") }
        d["proof"] = proof.base64EncodedString()
        return withIds(["op": "pay", "data": d])
    }

    /// A pending mint issuance placed into outputs; `sign` is a tenant authority key's ML-DSA-65 signer.
    public static func buildMint(tenant: String, assetId: String, beacon: Beacon, issuanceId: String, outputs: [[String: Any]], sign: (Data) throws -> Data) throws -> Envelope {
        guard issuanceId.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil else { throw Refusal(message: "issuanceId is a pending issuance id") }
        guard !outputs.isEmpty else { throw Refusal(message: "a mint places its issuance into at least one note") }
        var d = try base(assetId: assetId, beacon: beacon)
        d["issuance_id"] = issuanceId; d["outputs"] = outputs
        return try signAsAuthority(tenant: tenant, envelope: ["op": "mint", "data": d], sign: sign)
    }

    /// The tenant authority's signature on a mint or a burning payment.
    public static func signAsAuthority(tenant: String, envelope: [String: Any], sign: (Data) throws -> Data) throws -> Envelope {
        var d = envelope["data"] as? [String: Any] ?? [:]
        d["authority_sig"] = try sign(message(tenant: tenant, envelope: envelope)).base64EncodedString()
        var out = envelope; out["data"] = d
        return withIds(out)
    }

    /// Picks notes (largest first) to pay `amount` to `payee`, with change to
    /// `changeAddress`. On a committed asset pass committedAsset. A committed
    /// redemption burns whole notes: pay yourself the exact amount first, then
    /// burn that note once it is on the ledger.
    public static func planPayment(mine: [Spendable], amount: Int64, payee: [String: Any], changeAddress: [String: Any],
                                   committedAsset: String? = nil) throws -> (spend: [Spendable], outputs: [[String: Any]]) {
        guard amount >= 1 else { throw Refusal(message: "an amount is a positive integer") }
        var spend: [Spendable] = []; var total: Int64 = 0
        for m in mine.sorted(by: { $0.owned.amount > $1.owned.amount }) { if total >= amount || spend.count == maxInputs { break }; spend.append(m); total += m.owned.amount }
        guard total >= amount else {
            throw Refusal(message: mine.reduce(0) { $0 + $1.owned.amount } >= amount ? "more than 8 notes needed: pay yourself first to combine them" : "insufficient funds")
        }
        var outputs = [try payTo(address: payee, amount: amount, committedAsset: committedAsset)]
        if total > amount { outputs.append(try payTo(address: changeAddress, amount: total - amount, committedAsset: committedAsset)) }
        return (spend, outputs)
    }
}

/// The enclave's /notes/address and the consumer server's notes routes
/// (twoListRoutes core "notes": beacon, assets, records, issuances, submit).
public final class NotesClient: @unchecked Sendable {
    private let base: String
    private let prefix: String
    private let session: URLSession
    private let headers: @Sendable () async -> [String: String]

    public init(apiBase: String, prefix: String = "/api/notes", session: URLSession = .shared, headers: @escaping @Sendable () async -> [String: String] = { [:] }) {
        self.base = apiBase.hasSuffix("/") ? String(apiBase.dropLast()) : apiBase
        self.prefix = prefix; self.session = session; self.headers = headers
    }

    /// A reusable receive address; `enrollment` is for Notes.receiveScope(tenant) and keys.spendPubHex.
    public func requestReceiveAddress(gateBase: String, ledger: String, tenant: String, keys: NoteKeys, enrollment: ScopeAttestation) async throws -> [String: Any] {
        let proof = try keys.spend.signature(for: Data(Notes.addressRequestMessage(tenant: tenant, kemPubHex: keys.kemPubHex, spendPointHex: keys.spendPointHex).utf8)).base64EncodedString()
        let gate = gateBase.hasSuffix("/") ? String(gateBase.dropLast()) : gateBase
        let (status, out) = try await send(URL(string: gate + "/notes/address"), body: [
            "ledger": ledger, "tenant": tenant, "kem_pub": keys.kemPubHex, "spend_pub": keys.spendPubHex, "spend_point": keys.spendPointHex,
            "identity_hash": enrollment.identityHash, "idv_attestation_sig": enrollment.signatureBase64, "proof": proof,
        ], authorized: false)
        guard (200..<300).contains(status), let address = out as? [String: Any] else { throw Notes.Refusal(message: (out as? [String: Any])?["error"] as? String ?? "Enclave HTTP \(status)") }
        guard address["spend_pub"] as? String == keys.spendPubHex, address["spend_point"] as? String == keys.spendPointHex, address["kem_pub"] as? String == keys.kemPubHex else { throw Notes.Refusal(message: "unexpected address response") }
        return address
    }

    private func send(_ url: URL?, body: Any? = nil, authorized: Bool = true) async throws -> (Int, Any?) {
        guard let url else { throw EnclaveAttestationError.invalidURL }
        var req = URLRequest(url: url)
        if authorized { for (k, v) in await headers() { req.setValue(v, forHTTPHeaderField: k) } }
        if let body {
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = try JSONSerialization.data(withJSONObject: body)
        }
        let (data, response) = try await session.data(for: req)
        return ((response as? HTTPURLResponse)?.statusCode ?? 0, try? JSONSerialization.jsonObject(with: data))
    }

    private func call(_ path: String, body: Any? = nil) async throws -> Any? {
        let (status, out) = try await send(URL(string: base + prefix + path), body: body)
        guard (200..<300).contains(status) else { throw Notes.Refusal(message: (out as? [String: Any])?["error"] as? String ?? "HTTP \(status)") }
        return out
    }
    private func id(_ s: String) -> String { s.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? s }

    public func beacon() async throws -> Notes.Beacon {
        let o = try await call("/beacon") as? [String: Any] ?? [:]
        let height = (o["height"] as? NSNumber)?.int64Value ?? Int64(o["height"] as? String ?? "") ?? 0
        return Notes.Beacon(hash: o["hash"] as? String ?? "", height: height)
    }
    public func assets() async throws -> [[String: Any]] { try await call("/assets") as? [[String: Any]] ?? [] }
    /// The asset's records ({period, submissions, participants}).
    public func records(assetId: String) async throws -> [String: Any] {
        let o = try await call("/records/\(id(assetId))") as? [String: Any] ?? [:]
        if let s = o["records"] as? String { return (try? JSONSerialization.jsonObject(with: Data(s.utf8))) as? [String: Any] ?? [:] }
        return o["records"] as? [String: Any] ?? [:]
    }
    public func issuances(assetId: String) async throws -> [[String: Any]] { try await call("/issuances/\(id(assetId))") as? [[String: Any]] ?? [] }
    public func submit(_ envelope: [String: Any]) async throws -> [String: Any] { try await call("/submit", body: envelope) as? [String: Any] ?? [:] }
    /// This device's notes of an asset.
    public func mine(assetId: String, keys: NoteKeys) async throws -> [Notes.Owned] { Notes.findMine(records: try await records(assetId: assetId), keys: keys) }

    /// Registers a receive address with the tenant's reconciling authority (mounted at this
    /// prefix), so notes paid to it can be recovered after a lost phone. Once per address,
    /// with the enrollment it was issued from.
    @discardableResult
    public func registerAddress(_ address: [String: Any], enrollment: ScopeAttestation) async throws -> [String: Any] {
        try await call("/recovery/address", body: ["address": address, "identity_hash": enrollment.identityHash, "idv_attestation_sig": enrollment.signatureBase64]) as? [String: Any] ?? [:]
    }

    public struct Recovered: Sendable { public let noteIds: [String]; public let inputs: [String]; public let amount: Int64 }

    /// After a lost phone: moves the person's notes of `assetId` to `address` (this device's,
    /// issued from `enrollment` for the same identity). The RA names the notes by id, the
    /// enclave approves the exact move after the Didit credential proves the person, the RA
    /// co-signs, and the gate and the chain check both. Public assets only. Nil when nothing
    /// is linked.
    public func recoverNotes(gateBase: String, ledger: String, tenant: String, assetId: String, device: DiditDevice,
                             keys: NoteKeys, address: [String: Any], enrollment: ScopeAttestation) async throws -> Recovered? {
        guard address["spend_pub"] as? String == keys.spendPubHex else { throw Notes.Refusal(message: "the address isn't these keys'") }
        let ts = Int64(Date().timeIntervalSince1970)
        let sig = try keys.spend.signature(for: Data(Notes.recoveryTargetMessage(tenant: tenant, assetId: assetId, identityHash: enrollment.identityHash, timestamp: ts).utf8)).base64EncodedString()
        let (tStatus, tOut) = try await send(URL(string: base + prefix + "/recovery/target"), body: [
            "scoping_id": assetId, "identity_hash": enrollment.identityHash, "device_pub_key": keys.spendPubHex,
            "idv_attestation_sig": enrollment.signatureBase64, "timestamp": ts, "device_sig": sig] as [String: Any])
        if tStatus == 404 { return nil }
        guard (200..<300).contains(tStatus), let target = tOut as? [String: Any] else { throw Notes.Refusal(message: (tOut as? [String: Any])?["error"] as? String ?? "HTTP \(tStatus)") }
        let recs = try await records(assetId: assetId)
        let notes = recs["submissions"] as? [[String: Any]] ?? []
        var live: [String: [String: Any]] = [:]
        for n in notes { if let id = n["submission_id"] as? String { live[id] = n } }
        // Notes this phone already holds stay where they are (a person's other phones aren't lost).
        let held = Set(Notes.findMine(records: recs, keys: keys).compactMap { $0.note["submission_id"] as? String })
        let inputs = Array(((target["note_ids"] as? [String]) ?? []).filter { live[$0] != nil && !held.contains($0) }.prefix(32))
        if inputs.isEmpty { return nil }
        var amount: Int64 = 0
        for id in inputs {
            guard let a = ((live[id]?["payload"] as? [String: Any])?["amount"] as? NSNumber)?.int64Value else { throw Notes.Refusal(message: "only a public asset's notes can be recovered") }
            amount += a
        }
        let built = try Notes.buildRecover(assetId: assetId, beacon: try await beacon(), inputs: inputs, amount: amount, address: address)
        var envelope = built.envelope
        var d = envelope["data"] as? [String: Any] ?? [:]
        let scope = "\(tenant)/notes/\(assetId)"
        var body: [String: Any] = try TenantEnrollment.deviceProof(device: device, devicePubHex: keys.spendPubHex, scope: scope)
        body["ledger"] = ledger; body["scope"] = scope; body["op"] = "recover"; body["voter_pub_key"] = keys.spendPubHex
        body["data"] = ["scoping_id": assetId, "identity_hash": enrollment.identityHash, "inputs": inputs,
                        "submission_nonce": d["submission_nonce"] ?? "", "beacon_block_hash": d["beacon_block_hash"] ?? "",
                        "outputs_hash": Notes.outputsHash(d["outputs"] as? [[String: Any]] ?? [])] as [String: Any]
        let gate = gateBase.hasSuffix("/") ? String(gateBase.dropLast()) : gateBase
        let (aStatus, aOut) = try await send(URL(string: gate + "/recovery/tenant/authorize"), body: body, authorized: false)
        guard (200..<300).contains(aStatus), var approval = aOut as? [String: Any] else { throw Notes.Refusal(message: (aOut as? [String: Any])?["error"] as? String ?? "Enclave HTTP \(aStatus)") }
        let co = try await call("/recovery/cosign", body: approval) as? [String: Any] ?? [:]
        approval["reconciliation_signature"] = co["reconciliation_signature"]
        approval["chain_reconciliation_signature"] = co["chain_reconciliation_signature"]
        d["recovery_authorization"] = approval
        envelope["data"] = d
        _ = try await submit(envelope)
        return Recovered(noteIds: built.noteIds, inputs: inputs, amount: amount)
    }
}

/// Keeps a payee's receive keys (both seeds) and its public receive address in
/// this device's Keychain, one set per tenant (the iOS twin of Android's
/// ReceiveKeyStore). Not part of ShywareWipe: the seeds are the money, and
/// notes held under forgotten keys become unspendable.
public struct KeychainNoteKeyStore: Sendable {
    let service: String

    public init(appId: String) { service = "com.comission.shyware.\(appId).notekeys" }

    /// This tenant's keys, created and kept on first use.
    public func keys(tenant: String) throws -> NoteKeys {
        if let k = existing(tenant: tenant) { return k }
        let k = NoteKeys()
        try put("keys:\(tenant)", Data((Notes.hex(k.spend.rawRepresentation) + ":" + Notes.hex(k.kemSeed)).utf8))
        return k
    }

    public func existing(tenant: String) -> NoteKeys? {
        guard let raw = get("keys:\(tenant)").flatMap({ String(data: $0, encoding: .utf8) }) else { return nil }
        let parts = raw.split(separator: ":").map(String.init)
        guard parts.count == 2, let s = Data(hexString: parts[0]), let k = Data(hexString: parts[1]) else { return nil }
        return try? NoteKeys(spendSeed: s, kemSeed: k)
    }

    /// The receive address for these keys, kept with them (it is public).
    public func saveAddress(_ address: [String: Any], tenant: String) throws {
        try put("address:\(tenant)", try JSONSerialization.data(withJSONObject: address))
    }

    public func address(tenant: String) -> [String: Any]? {
        get("address:\(tenant)").flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }
    }

    /// Forgets the keys and address; notes still held under them become unspendable.
    public func forget(tenant: String) {
        for a in ["keys:\(tenant)", "address:\(tenant)"] {
            SecItemDelete([kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: a] as CFDictionary)
        }
    }

    private func put(_ account: String, _ data: Data) throws {
        SecItemDelete([kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: account] as CFDictionary)
        let status = SecItemAdd([kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: account,
                                 kSecValueData: data, kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly] as CFDictionary, nil)
        guard status == errSecSuccess else { throw Notes.Refusal(message: "Keychain write failed (\(status))") }
    }

    private func get(_ account: String) -> Data? {
        var item: CFTypeRef?
        guard SecItemCopyMatching([kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: account,
                                   kSecReturnData: true, kSecMatchLimit: kSecMatchLimitOne] as CFDictionary, &item) == errSecSuccess else { return nil }
        return item as? Data
    }
}

/// Note spend proofs (zk/membership notes.rs, the ShywareMembership xcframework).
enum NoteSpend {
    private static func u(_ b: UnsafeRawBufferPointer) -> UnsafePointer<UInt8>? { b.bindMemory(to: UInt8.self).baseAddress }

    static func point(_ secret: Data) -> Data {
        var out = Data(count: 32)
        secret.withUnsafeBytes { s in out.withUnsafeMutableBytes { o in shy_note_point(u(s), o.bindMemory(to: UInt8.self).baseAddress) } }
        return out
    }

    static func owner(point: Data, tag: Data) -> Data? {
        var out = Data(count: 32)
        let rc = point.withUnsafeBytes { p in tag.withUnsafeBytes { t in out.withUnsafeMutableBytes { o in shy_note_owner(u(p), u(t), o.bindMemory(to: UInt8.self).baseAddress) } } }
        return rc == 0 ? out : nil
    }

    static func prove(secrets: [Data], tags: [Data], message: Data) -> Data? {
        let s = secrets.reduce(Data(), +), t = tags.reduce(Data(), +)
        let seed = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
        let proof: Data = s.withUnsafeBytes { sp in t.withUnsafeBytes { tp in message.withUnsafeBytes { mp in seed.withUnsafeBytes { dp in
            guard let out = shy_note_prove(u(sp), u(tp), secrets.count, u(mp), message.count, u(dp)) else { return Data() }
            let n = Int(UInt32(out[0]) | UInt32(out[1]) << 8 | UInt32(out[2]) << 16 | UInt32(out[3]) << 24)
            let d = Data(bytes: out + 4, count: n)
            shy_free(out, 4 + n)
            return d } } } }
        return proof.isEmpty ? nil : proof
    }

    static func verify(proof: Data, owners: [Data], message: Data) -> Bool {
        let o = owners.reduce(Data(), +)
        return proof.withUnsafeBytes { p in o.withUnsafeBytes { op in message.withUnsafeBytes { m in
            shy_note_verify(u(p), proof.count, u(op), owners.count, u(m), message.count) == 1 } } }
    }
}
