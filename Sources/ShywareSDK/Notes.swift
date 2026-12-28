import CryptoKit
import Foundation
import ShywareMembershipFFI

// Wire notes (core domain/state/shynotes): the Swift half of the web SDK's
// clients/notes and Android's Notes.kt. Callers only, no UI.
//
// Money as two lists: each note is a List 1 entry {commitment, amount_ct,
// kem_ct} under a one-time owner commitment; List 2 holds one holder hash per
// note that only the admission gate can derive. Every amount is hidden:
// commitment = Poseidon2(amount limbs, blind), amount_ct the amount masked,
// both from the KEM shared secret, so only payer and payee read it. Payer
// initiated:
//
//   1. NoteKeys: an ML-DSA-65 device key and an ML-KEM-768 receive key, kept
//      as their seeds (store both in the Keychain). The device key's seed also
//      gives the spend secret, whose spend point the address publishes.
//   2. Enroll the device key for Notes.receiveScope(tenant) like any scope,
//      then NotesClient.requestReceiveAddress: a reusable address the enclave
//      signs, with the payee's identity sealed to it. Share it with payers.
//   3. Notes.payTo encapsulates to the receive key: the shared secret gives a
//      one-time tag, the blind and the amount mask; Notes.findMine finds and
//      opens the notes these keys can spend, on the device.
//   4. Notes.buildPay makes one zero-knowledge transfer proof (zk/membership
//      notes.rs): the payer holds every input's spend secret and tag, and
//      inputs = outputs + burn. The chain checks it and never sees a spend
//      key, point or amount. The tenant authority proves and signs mints
//      (buildMint) and co-signs burns (signAsAuthority); their amounts are
//      public, so supply is.
//
// A person's devices share one set of receive keys (DeviceLink,
// Notes.linkPayload); there is no recovery path for notes.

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
    /// A note these keys can spend: the published note, its tag, and its opening (amount, blind).
    public struct Owned: @unchecked Sendable {
        public let note: [String: Any]; public let tag: String; public let amount: Int64; public let blind: String
        public var noteId: String { note["submission_id"] as? String ?? "" }
    }
    /// An owned note with the keys and address that own it, ready to spend.
    public struct Spendable { public let owned: Owned; public let keys: NoteKeys; public let address: [String: Any]
        public init(owned: Owned, keys: NoteKeys, address: [String: Any]) { self.owned = owned; self.keys = keys; self.address = address } }
    /// One output: `output` goes in the envelope; the opening (amount, blind) stays with the payer to prove with.
    public struct Paid: @unchecked Sendable { public let output: [String: Any]; public let amount: Int64; public let blind: String }

    public struct Refusal: Error, LocalizedError { public let message: String; public var errorDescription: String? { message } }

    public static func receiveScope(tenant: String) -> String { "\(tenant)/notes/receive" }
    public static let maxInputs = 8
    public static let maxOutputs = 8
    /// The largest amount one note holds (the transfer circuit's range).
    public static let maxAmount: Int64 = (1 << 48) - 1
    public static func addressRequestMessage(tenant: String, kemPubHex: String, spendPointHex: String) -> String {
        "shynotes-address-request-v2:\(tenant):\(kemPubHex):\(spendPointHex)"
    }

    static func hex<S: Sequence>(_ bytes: S) -> String where S.Element == UInt8 { bytes.map { String(format: "%02x", $0) }.joined() }
    private static func sha256(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }
    private static func sha256Hex(_ s: String) -> String { hex(sha256(Data(s.utf8))) }
    private static func randomHex() -> String { hex((0..<32).map { _ in UInt8.random(in: 0...255) }) }
    private static func str(_ d: [String: Any], _ k: String) -> String { d[k] as? String ?? "" }
    private static func isHex32(_ s: String) -> Bool { s.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil }

    public static func addressId(_ a: [String: Any]) -> String {
        sha256Hex("shynotes-address-v2\0\(str(a, "tenant"))\0\(str(a, "kem_pub"))\0\(str(a, "spend_pub"))\0\(str(a, "spend_point"))\0\(str(a, "holder"))")
    }
    /// A note's owner: Poseidon2(spend point || tag), as the chain's transfer proof sees it ("" if malformed).
    public static func noteOwner(spendPointHex: String, tagHex: String) -> String {
        guard let p = Data(hexString: spendPointHex), p.count == 32, let t = Data(hexString: tagHex), t.count == 32, let o = NoteSpend.owner(point: p, tag: t) else { return "" }
        return hex(o)
    }
    /// A note's value commitment (core zkmembership.NoteValue); "" if out of range.
    public static func noteValue(amount: Int64, blindHex: String) -> String {
        guard amount >= 0, amount <= maxAmount, let b = Data(hexString: blindHex), b.count == 32, let v = NoteSpend.value(amount: UInt64(amount), blind: b) else { return "" }
        return hex(v)
    }
    public static func tag(fromSecret secret: Data) -> String { hex(sha256(Data("shynotes-tag-v1\0".utf8) + secret)) }
    public static func noteId(beaconHex: String, nonceHex: String, index: Int) -> String {
        var i = UInt32(index).bigEndian
        return hex(sha256((Data(hexString: beaconHex) ?? Data()) + (Data(hexString: nonceHex) ?? Data()) + Data(bytes: &i, count: 4)))
    }

    /// What a transfer fixes about its outputs (core shynotes.OutputsHash; the chain recomputes it).
    public static func outputsHash(_ outputs: [[String: Any]]) -> String {
        sha256Hex(outputs.map { o in "\(str(o, "owner_hash")):\(str(o, "commitment")):\(str(o, "amount_ct")):\(sha256Hex(str(o, "kem_ct")))" }.joined(separator: "\n"))
    }

    /// The blind and amount mask payer and payee derive from a note's KEM shared secret.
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
        return v <= UInt64(maxAmount) ? Int64(v) : nil
    }

    private static func bound(_ kind: String, tenant: String?, envelope: [String: Any]) -> Data {
        let op = envelope["op"] as? String ?? ""
        let d = envelope["data"] as? [String: Any] ?? [:]
        let issuance = op == "mint" ? str(d, "issuance_id") : str(d, "burn")
        let inputs = (d["inputs"] as? [[String: Any]] ?? []).map { str($0, "note_id") }.joined(separator: ",")
        let t = tenant.map { "\($0)\0" } ?? ""
        return sha256(Data("shynotes-\(op)-\(kind)\0\(t)\(str(d, "scoping_id"))\0\(str(d, "submission_nonce"))\0\(str(d, "beacon_block_hash"))\0\(issuance)\0\(inputs)\0\(outputsHash(d["outputs"] as? [[String: Any]] ?? []))".utf8))
    }
    /// The 32 bytes a transfer's proof is bound to (core shynotes.TransferMessage).
    public static func transferMessage(envelope: [String: Any]) -> Data { bound("v3", tenant: nil, envelope: envelope) }
    /// The 32 bytes the tenant authority signs on a mint or a burning payment (to the gate).
    public static func message(tenant: String, envelope: [String: Any]) -> Data { bound("authority-v3", tenant: tenant, envelope: envelope) }

    private static func encapsulate(_ kemPub: Data) throws -> (Data, Data) {
        if #available(iOS 26.0, macOS 26.0, *) {
            let r = try MLKEM768.PublicKey(rawRepresentation: kemPub).encapsulate()
            return (r.encapsulated, r.sharedSecret.withUnsafeBytes { Data($0) })
        }
        let r = try MLDSAJavaScript.shared.kemEncapsulate(publicKey: kemPub)
        return (r.cipherText, r.sharedSecret)
    }

    /// One output paying `amount` to `address` (the tag goes to the gate, never the ledger).
    public static func payTo(address: [String: Any], amount: Int64) throws -> Paid {
        guard amount >= 0, amount <= maxAmount else { throw Refusal(message: "an amount is an integer from 0 to 2^48-1 in the asset's smallest unit") }
        guard let kemPub = Data(hexString: str(address, "kem_pub")), kemPub.count == NoteKeys.kemPublicKeyBytes, str(address, "spend_pub").count == 3904,
              isHex32(str(address, "spend_point"))
        else { throw Refusal(message: "not a receive address") }
        let (ct, secret) = try encapsulate(kemPub)
        let t = tag(fromSecret: secret)
        let k = amountKeys(secret: secret)
        let out: [String: Any] = ["commitment": noteValue(amount: amount, blindHex: k.blind), "amount_ct": maskAmount(amount, mask: k.mask),
                                  "kem_ct": ct.base64EncodedString(), "owner_hash": noteOwner(spendPointHex: str(address, "spend_point"), tagHex: t), "tag": t, "address": address]
        return Paid(output: out, amount: amount, blind: k.blind)
    }

    /// The notes in an asset's records these keys can spend, opened (one decapsulation each, on the device).
    public static func findMine(records: [String: Any], keys: NoteKeys) -> [Owned] {
        (records["submissions"] as? [[String: Any]] ?? []).compactMap { note in
            let payload = note["payload"] as? [String: Any] ?? [:]
            guard let ct = Data(base64Encoded: str(payload, "kem_ct")), ct.count == NoteKeys.kemCiphertextBytes, isHex32(str(payload, "commitment")),
                  let secret = try? keys.decapsulate(ct) else { return nil }
            let t = tag(fromSecret: secret)
            guard str(note, "owner_hash") == noteOwner(spendPointHex: keys.spendPointHex, tagHex: t) else { return nil }
            // A note whose masked amount doesn't open its commitment can't be spent: skipped.
            let k = amountKeys(secret: secret)
            guard let amount = unmaskAmount(str(payload, "amount_ct"), mask: k.mask), noteValue(amount: amount, blindHex: k.blind) == str(payload, "commitment") else { return nil }
            return Owned(note: note, tag: t, amount: amount, blind: k.blind)
        }
    }

    private static func base(assetId: String, beacon: Beacon) throws -> [String: Any] {
        guard assetId.range(of: "^[a-z0-9][a-z0-9._-]{0,63}$", options: .regularExpression) != nil else { throw Refusal(message: "invalid asset id") }
        let hash = beacon.hash.lowercased()
        guard isHex32(hash) else { throw Refusal(message: "a beacon hash is 32 bytes of hex") }
        return ["scoping_id": assetId, "submission_nonce": randomHex(), "beacon_block_hash": hash, "beacon_block_height": beacon.height]
    }
    private static func withIds(_ envelope: [String: Any]) -> Envelope {
        let d = envelope["data"] as? [String: Any] ?? [:]
        let count = (d["outputs"] as? [Any])?.count ?? 0
        return Envelope(envelope: envelope, noteIds: (0..<count).map { noteId(beaconHex: str(d, "beacon_block_hash"), nonceHex: str(d, "submission_nonce"), index: $0) })
    }

    private static func u64(_ v: Int64) -> Data { var le = UInt64(v).littleEndian; return Data(bytes: &le, count: 8) }
    private static func prove(_ inputs: [Spendable], _ outputs: [Paid], mint: Int64, burn: Int64, message: Data) throws -> String {
        var ins = Data()
        for s in inputs {
            guard let t = Data(hexString: s.owned.tag), t.count == 32, let b = Data(hexString: s.owned.blind), b.count == 32 else { throw Refusal(message: "invalid note opening") }
            ins += s.keys.spendSecret + t + u64(s.owned.amount) + b
        }
        var outs = Data()
        for p in outputs {
            guard let b = Data(hexString: p.blind), b.count == 32 else { throw Refusal(message: "invalid output opening") }
            outs += u64(p.amount) + b
        }
        guard let proof = NoteSpend.prove(inputs: ins, inputCount: inputs.count, outputs: outs, outputCount: outputs.count, mint: UInt64(mint), burn: UInt64(burn), message: message)
        else { throw Refusal(message: "these notes don't balance") }
        return proof.base64EncodedString()
    }

    /// A payment: spends `spend` (1 to 8 notes), pays `outputs` (from payTo, 1 to 8) with one
    /// transfer proof; `burn` names a pending burn issuance of `burnAmount` (then signAsAuthority).
    public static func buildPay(assetId: String, beacon: Beacon, spend: [Spendable], outputs: [Paid], burn: String? = nil, burnAmount: Int64 = 0) throws -> Envelope {
        guard (1...maxInputs).contains(spend.count) else { throw Refusal(message: "a payment spends 1 to 8 notes; pay yourself first to combine them") }
        guard (1...maxOutputs).contains(outputs.count) else { throw Refusal(message: "a payment makes 1 to 8 notes") }
        var d = try base(assetId: assetId, beacon: beacon)
        d["inputs"] = spend.map { s -> [String: Any] in ["note_id": s.owned.noteId, "tag": s.owned.tag, "address": s.address] }
        d["outputs"] = outputs.map { $0.output }
        if let burn {
            guard isHex32(burn), burnAmount >= 1 else { throw Refusal(message: "burn is a pending issuance id and burnAmount its amount") }
            d["burn"] = burn
        } else if burnAmount != 0 { throw Refusal(message: "burnAmount needs its burn issuance") }
        d["proof"] = try prove(spend, outputs, mint: 0, burn: burnAmount, message: transferMessage(envelope: ["op": "pay", "data": d]))
        return withIds(["op": "pay", "data": d])
    }

    /// A pending mint issuance placed into outputs (totalling it), proven; `sign` is a tenant authority key's ML-DSA-65 signer.
    public static func buildMint(tenant: String, assetId: String, beacon: Beacon, issuanceId: String, outputs: [Paid], sign: (Data) throws -> Data) throws -> Envelope {
        guard isHex32(issuanceId) else { throw Refusal(message: "issuanceId is a pending issuance id") }
        guard (1...maxOutputs).contains(outputs.count) else { throw Refusal(message: "a mint places its issuance into 1 to 8 notes") }
        var d = try base(assetId: assetId, beacon: beacon)
        d["issuance_id"] = issuanceId; d["outputs"] = outputs.map { $0.output }
        d["proof"] = try prove([], outputs, mint: outputs.reduce(0) { $0 + $1.amount }, burn: 0, message: transferMessage(envelope: ["op": "mint", "data": d]))
        return try signAsAuthority(tenant: tenant, envelope: ["op": "mint", "data": d], sign: sign)
    }

    /// The tenant authority's signature on a mint or a burning payment.
    public static func signAsAuthority(tenant: String, envelope: [String: Any], sign: (Data) throws -> Data) throws -> Envelope {
        var d = envelope["data"] as? [String: Any] ?? [:]
        d["authority_sig"] = try sign(message(tenant: tenant, envelope: envelope)).base64EncodedString()
        var out = envelope; out["data"] = d
        return withIds(out)
    }

    private static func pick(_ mine: [Spendable], _ amount: Int64) throws -> ([Spendable], Int64) {
        var spend: [Spendable] = []; var total: Int64 = 0
        for m in mine.sorted(by: { $0.owned.amount > $1.owned.amount }) { if total >= amount || spend.count == maxInputs { break }; spend.append(m); total += m.owned.amount }
        guard total >= amount else {
            throw Refusal(message: mine.reduce(0) { $0 + $1.owned.amount } >= amount ? "more than 8 notes needed: pay yourself first to combine them" : "insufficient funds")
        }
        return (spend, total)
    }

    /// Picks notes (largest first) to pay `amount` to `payee`, with change to `changeAddress`.
    public static func planPayment(mine: [Spendable], amount: Int64, payee: [String: Any], changeAddress: [String: Any]) throws -> (spend: [Spendable], outputs: [Paid]) {
        guard amount >= 1 else { throw Refusal(message: "an amount is a positive integer") }
        let (spend, total) = try pick(mine, amount)
        var outputs = [try payTo(address: payee, amount: amount)]
        if total > amount { outputs.append(try payTo(address: changeAddress, amount: total - amount)) }
        return (spend, outputs)
    }

    /// Picks notes to burn `amount` (a redemption): the change, a zero note when nothing is left. Pass burnAmount: amount to buildPay.
    public static func planRedemption(mine: [Spendable], amount: Int64, changeAddress: [String: Any]) throws -> (spend: [Spendable], outputs: [Paid]) {
        guard amount >= 1 else { throw Refusal(message: "an amount is a positive integer") }
        let (spend, total) = try pick(mine, amount)
        return (spend, [try payTo(address: changeAddress, amount: total - amount)])
    }

    /// What one device sends another of the same person's (DeviceLink.send): the receive seeds and their address.
    public static func linkPayload(tenant: String, keys: NoteKeys, address: [String: Any]) throws -> [String: Any] {
        guard str(address, "tenant") == tenant, str(address, "spend_pub") == keys.spendPubHex, str(address, "kem_pub") == keys.kemPubHex else { throw Refusal(message: "the address isn't these keys'") }
        return ["kind": "shynotes-keys-v1", "tenant": tenant, "spend_seed": hex(keys.spend.rawRepresentation), "kem_seed": hex(keys.kemSeed), "address": address]
    }

    /// The new device's half: the keys and address from a link payload, checked against each other.
    public static func fromLink(_ payload: [String: Any], tenant: String) throws -> (keys: NoteKeys, address: [String: Any]) {
        guard str(payload, "kind") == "shynotes-keys-v1", str(payload, "tenant") == tenant,
              let s = Data(hexString: str(payload, "spend_seed")), s.count == 32, let k = Data(hexString: str(payload, "kem_seed")), k.count == 64,
              let a = payload["address"] as? [String: Any] else { throw Refusal(message: "not this app's notes keys") }
        let keys = try NoteKeys(spendSeed: s, kemSeed: k)
        guard str(a, "tenant") == tenant, str(a, "spend_pub") == keys.spendPubHex, str(a, "kem_pub") == keys.kemPubHex, str(a, "spend_point") == keys.spendPointHex
        else { throw Refusal(message: "the address isn't these keys'") }
        return (keys, a)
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

    /// Keeps keys and their address another of the person's devices sent (Notes.fromLink).
    public func adopt(keys: NoteKeys, address: [String: Any], tenant: String) throws {
        try put("keys:\(tenant)", Data((Notes.hex(keys.spend.rawRepresentation) + ":" + Notes.hex(keys.kemSeed)).utf8))
        try saveAddress(address, tenant: tenant)
    }

    /// Forgets the keys and address; notes still held under them become unspendable unless another device holds them.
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

    static func value(amount: UInt64, blind: Data) -> Data? {
        var out = Data(count: 32)
        let rc = blind.withUnsafeBytes { b in out.withUnsafeMutableBytes { o in shy_note_value(amount, u(b), o.bindMemory(to: UInt8.self).baseAddress) } }
        return rc == 0 ? out : nil
    }

    /// inputs: secret32 | tag32 | amount u64 LE | blind32 each; outputs: amount u64 LE | blind32 each.
    static func prove(inputs: Data, inputCount: Int, outputs: Data, outputCount: Int, mint: UInt64, burn: UInt64, message: Data) -> Data? {
        let seed = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
        let proof: Data = inputs.withUnsafeBytes { ip in outputs.withUnsafeBytes { op in message.withUnsafeBytes { mp in seed.withUnsafeBytes { dp in
            guard let out = shy_transfer_prove(u(ip), inputCount, u(op), outputCount, mint, burn, u(mp), message.count, u(dp)) else { return Data() }
            let n = Int(UInt32(out[0]) | UInt32(out[1]) << 8 | UInt32(out[2]) << 16 | UInt32(out[3]) << 24)
            let d = Data(bytes: out + 4, count: n)
            shy_free(out, 4 + n)
            return d } } } }
        return proof.isEmpty ? nil : proof
    }

    /// owners, ins: 32 bytes per input; outs: 32 bytes per output.
    static func verify(proof: Data, owners: Data, ins: Data, inputCount: Int, outs: Data, outputCount: Int, mint: UInt64, burn: UInt64, message: Data) -> Bool {
        proof.withUnsafeBytes { p in owners.withUnsafeBytes { o in ins.withUnsafeBytes { i in outs.withUnsafeBytes { x in message.withUnsafeBytes { m in
            shy_transfer_verify(u(p), proof.count, u(o), u(i), inputCount, u(x), outputCount, mint, burn, u(m), message.count) == 1 } } } } }
    }
}
