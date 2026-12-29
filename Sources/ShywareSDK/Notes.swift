import CryptoKit
import Foundation
import ShywareMembershipFFI

// Wire notes (core domain/state/shynotes): the Swift half of the web SDK's
// clients/notes and Android's Notes.kt. Callers only, no UI.
//
// Money as two lists: each note is a List 1 entry {commitment, amount_ct,
// kem_ct} under a one-time owner; List 2 holds one holder hash per note that
// only the admission gate can derive; both lists only grow. Every amount is
// hidden.
//
//   1. A person's wire key W comes from two halves, the enclave's and the
//      reconciling authority's, each released on the tenant's identity check
//      (sign-in, or Didit where the config asks) and never stored
//      (NotesClient.fetchWireKey). From W (WireKeys): the spend point, the
//      ML-KEM-768 receive key and the address key, the same on every device of
//      the person: one address, one balance.
//   2. Each device keeps its own registered secret (KeychainNoteDeviceStore, a
//      credential: lost, a new one is registered) and registers
//      Notes.deviceLeaf in the tenant's member registry
//      (Membership.registration with pointHex). Suspending it there stops it
//      spending.
//   3. Enroll the address key for Notes.receiveScope(tenant), then
//      NotesClient.requestReceiveAddress: the enclave signs it, with the
//      person's identity sealed to it. Share it with payers.
//   4. Notes.payTo encapsulates to the receive key; Notes.findMine finds and
//      opens the person's unspent notes, on the device.
//   5. Notes.buildPay makes one zero-knowledge transfer proof (zk/membership
//      notes.rs v4): a registered device of the person who owns every input
//      spends them under the chain's note tree, and inputs + mint = outputs +
//      burn. The chain sees nullifiers and roots, never which note was spent:
//      no spend graph.
//
// Residual: the enclave and the RA together can derive W (as voting's
// recovery, T25).

/// Everything a device needs from the person's wire key W (32 bytes). Keep it in
/// memory; derive it again after the next sign-in. Same W, same keys on web and Android.
public struct WireKeys: @unchecked Sendable {
    public static let kemPublicKeyBytes = 1184
    public static let kemCiphertextBytes = 1088

    let wireKey: Data
    /// The key that asks for the address (what the receive scope enrolls).
    public let addressKey: VoterKey
    /// The ML-KEM-768 seed (64 bytes, d || z) derived from W.
    let kemSeed: Data
    /// The receive key (1184 bytes).
    public let kemPublicKey: Data
    private let cryptoKitKEM: Any?

    public init(wireKey: Data) throws { try self.init(wireKey: wireKey, engine: .automatic) }

    /// `engine: .javaScript` forces the pre-26 path (tests run both on 26).
    init(wireKey: Data, engine: VoterKey.Engine) throws {
        guard wireKey.count == 32 else { throw CryptoKitError.incorrectKeySize }
        self.wireKey = wireKey
        addressKey = try VoterKey(seed: Data(SHA256.hash(data: Data("shynotes-address-key-v1\0".utf8) + wireKey)), engine: engine)
        kemSeed = Data(SHA512.hash(data: Data("shynotes-receive-kem-v1\0".utf8) + wireKey))
        if engine == .automatic, #available(iOS 26.0, macOS 26.0, *) {
            let key = try MLKEM768.PrivateKey(seedRepresentation: kemSeed, publicKey: nil)
            cryptoKitKEM = key
            kemPublicKey = key.publicKey.rawRepresentation
        } else {
            cryptoKitKEM = nil
            kemPublicKey = try MLDSAJavaScript.shared.kemPublicKey(seed: kemSeed)
        }
    }

    public var addressPubHex: String { addressKey.publicKeyHex }
    /// The person's spend point Poseidon2(W || 3), what the address publishes.
    public var spendPointHex: String { Notes.hex(NoteSpend.point(wireKey)) }
    public var kemPubHex: String { Notes.hex(kemPublicKey) }
    /// A note's nullifier Poseidon2(nk || tag) ("" if malformed).
    func nullifier(tagHex: String) -> String {
        guard let t = Data(hexString: tagHex), t.count == 32, let n = NoteSpend.hash32(shy_note_nullifier, wireKey, t) else { return "" }
        return Notes.hex(n)
    }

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
    /// A note the person can spend: the published note, its tag, its opening (amount, blind),
    /// its place in the note tree and its nullifier.
    public struct Owned: @unchecked Sendable {
        public let note: [String: Any]; public let tag: String; public let amount: Int64; public let blind: String
        public let index: Int; public let nullifier: String
        public var noteId: String { note["submission_id"] as? String ?? "" }
    }
    /// One output: `output` goes in the envelope; the opening (amount, blind) stays with the payer to prove with.
    public struct Paid: @unchecked Sendable { public let output: [String: Any]; public let amount: Int64; public let blind: String }

    public struct Refusal: Error, LocalizedError { public let message: String; public var errorDescription: String? { message } }

    public static func receiveScope(tenant: String) -> String { "\(tenant)/notes/receive" }
    public static let maxInputs = 8
    public static let maxOutputs = 8
    /// The largest amount one note holds (the transfer circuit's range).
    public static let maxAmount: Int64 = (1 << 48) - 1
    public static func addressRequestMessage(tenant: String, kemPubHex: String, spendPointHex: String) -> String {
        "shynotes-address-request-v4:\(tenant):\(kemPubHex):\(spendPointHex)"
    }

    static func hex<S: Sequence>(_ bytes: S) -> String where S.Element == UInt8 { bytes.map { String(format: "%02x", $0) }.joined() }
    private static func sha256(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }
    private static func sha256Hex(_ s: String) -> String { hex(sha256(Data(s.utf8))) }
    private static func randomHex() -> String { hex((0..<32).map { _ in UInt8.random(in: 0...255) }) }
    private static func str(_ d: [String: Any], _ k: String) -> String { d[k] as? String ?? "" }
    private static func isHex32(_ s: String) -> Bool { s.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil }

    public static func addressId(_ a: [String: Any]) -> String {
        sha256Hex("shynotes-address-v4\0\(str(a, "tenant"))\0\(str(a, "kem_pub"))\0\(str(a, "spend_point"))\0\(str(a, "holder"))")
    }
    /// W = sha256("shynotes-wire-key-v1\0" || enclave half || RA half).
    public static func wireKey(enclaveHalfHex: String, raHalfHex: String) throws -> Data {
        guard let e = Data(hexString: enclaveHalfHex), e.count == 32, let r = Data(hexString: raHalfHex), r.count == 32 else { throw Refusal(message: "each half is 32 bytes") }
        return sha256(Data("shynotes-wire-key-v1\0".utf8) + e + r)
    }
    /// This device's registry leaf for the person: Poseidon2(d || 1 || 1 || P) ("" if malformed).
    public static func deviceLeaf(deviceSecretHex: String, keys: WireKeys) -> String {
        guard let d = Data(hexString: deviceSecretHex), d.count == 32, let p = Data(hexString: keys.spendPointHex), let l = NoteSpend.hash32(shy_device_leaf, d, p) else { return "" }
        return hex(l)
    }
    /// A note's leaf in the chain's note tree: Poseidon2(owner || value) ("" if malformed).
    public static func noteLeaf(ownerHex: String, valueHex: String) -> String {
        guard let o = Data(hexString: ownerHex), o.count == 32, let v = Data(hexString: valueHex), v.count == 32, let l = NoteSpend.hash32(shy_note_leaf, o, v) else { return "" }
        return hex(l)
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
        let nullifiers = (d["nullifiers"] as? [String] ?? []).joined(separator: ",")
        let outs = outputsHash(d["outputs"] as? [[String: Any]] ?? [])
        if let tenant {
            return sha256(Data("shynotes-\(op)-\(kind)\0\(tenant)\0\(str(d, "scoping_id"))\0\(str(d, "submission_nonce"))\0\(str(d, "beacon_block_hash"))\0\(issuance)\0\(nullifiers)\0\(outs)".utf8))
        }
        return sha256(Data("shynotes-\(op)-\(kind)\0\(str(d, "scoping_id"))\0\(str(d, "submission_nonce"))\0\(str(d, "beacon_block_hash"))\0\(issuance)\0\(nullifiers)\0\(str(d, "notes_root"))\0\(str(d, "registry_root"))\0\(outs)".utf8))
    }
    /// The 32 bytes a transfer's proof is bound to (core shynotes.TransferMessage v4).
    public static func transferMessage(envelope: [String: Any]) -> Data { bound("v4", tenant: nil, envelope: envelope) }
    /// The 32 bytes the tenant authority signs on a mint or a burning payment (to the gate).
    public static func message(tenant: String, envelope: [String: Any]) -> Data { bound("authority-v4", tenant: tenant, envelope: envelope) }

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
        guard let kemPub = Data(hexString: str(address, "kem_pub")), kemPub.count == WireKeys.kemPublicKeyBytes, isHex32(str(address, "spend_point"))
        else { throw Refusal(message: "not a receive address") }
        let (ct, secret) = try encapsulate(kemPub)
        let t = tag(fromSecret: secret)
        let k = amountKeys(secret: secret)
        let out: [String: Any] = ["commitment": noteValue(amount: amount, blindHex: k.blind), "amount_ct": maskAmount(amount, mask: k.mask),
                                  "kem_ct": ct.base64EncodedString(), "owner_hash": noteOwner(spendPointHex: str(address, "spend_point"), tagHex: t), "tag": t, "address": address]
        return Paid(output: out, amount: amount, blind: k.blind)
    }

    /// The person's unspent notes of an asset, opened (one decapsulation each, on the device).
    /// tree: the note tree's leaves (/tree/<asset>); spent: the spent nullifiers (/nullifiers/<asset>).
    public static func findMine(records: [String: Any], keys: WireKeys, tree: [String], spent: Set<String>) -> [Owned] {
        var at: [String: Int] = [:]
        for (i, l) in tree.enumerated() where at[l] == nil { at[l] = i }
        return (records["submissions"] as? [[String: Any]] ?? []).compactMap { note in
            let payload = note["payload"] as? [String: Any] ?? [:]
            guard let ct = Data(base64Encoded: str(payload, "kem_ct")), ct.count == WireKeys.kemCiphertextBytes, isHex32(str(payload, "commitment")),
                  let secret = try? keys.decapsulate(ct) else { return nil }
            let t = tag(fromSecret: secret)
            guard str(note, "owner_hash") == noteOwner(spendPointHex: keys.spendPointHex, tagHex: t) else { return nil }
            let nf = keys.nullifier(tagHex: t)
            guard !spent.contains(nf), let index = at[noteLeaf(ownerHex: str(note, "owner_hash"), valueHex: str(payload, "commitment"))] else { return nil }
            // A note whose masked amount doesn't open its commitment can't be spent: skipped.
            let k = amountKeys(secret: secret)
            guard let amount = unmaskAmount(str(payload, "amount_ct"), mask: k.mask), noteValue(amount: amount, blindHex: k.blind) == str(payload, "commitment") else { return nil }
            return Owned(note: note, tag: t, amount: amount, blind: k.blind, index: index, nullifier: nf)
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
    private static func u32(_ v: Int) -> Data { var le = UInt32(v).littleEndian; return Data(bytes: &le, count: 4) }
    private static func flat(_ leaves: [String]) throws -> Data {
        try leaves.reduce(into: Data()) { acc, l in guard let b = Data(hexString: l), b.count == 32 else { throw Refusal(message: "a leaf is 32 bytes") }; acc += b }
    }
    struct Spender { let wireKey: Data; let device: Data; let registry: [String]; let registryIndex: Int; let notes: [String] }
    private static func prove(_ spender: Spender?, _ inputs: [Owned], _ outputs: [Paid], mint: Int64, burn: Int64, message: Data) throws -> String {
        var ins = Data()
        for s in inputs {
            guard let t = Data(hexString: s.tag), t.count == 32, let b = Data(hexString: s.blind), b.count == 32 else { throw Refusal(message: "invalid note opening") }
            ins += t + u64(s.amount) + b + u32(s.index)
        }
        var outs = Data()
        for p in outputs {
            guard let b = Data(hexString: p.blind), b.count == 32 else { throw Refusal(message: "invalid output opening") }
            outs += u64(p.amount) + b
        }
        let zero = Data(count: 32)
        guard let proof = NoteSpend.prove(wireKey: spender?.wireKey ?? zero, device: spender?.device ?? zero, registry: try flat(spender?.registry ?? []),
                                          registryCount: spender?.registry.count ?? 0, registryIndex: spender?.registryIndex ?? 0,
                                          notes: try flat(spender?.notes ?? []), noteCount: spender?.notes.count ?? 0,
                                          inputs: ins, inputCount: inputs.count, outputs: outs, outputCount: outputs.count, mint: UInt64(mint), burn: UInt64(burn), message: message)
        else { throw Refusal(message: "no proof: a device not registered for this person, notes not theirs, or values that don't balance") }
        return proof.base64EncodedString()
    }

    /// Thrown when this device's leaf isn't in the registry (never registered, or suspended).
    public struct NotRegistered: Error, LocalizedError { public var errorDescription: String? { "this device isn't registered (or was suspended)" } }

    /// A payment: this device (deviceSecretHex, registered in `registry`) spends `spend` (1 to 8 of
    /// the person's notes, from findMine against `tree`) and pays `outputs` (from payTo, 1 to 8) with
    /// one transfer proof; `burn` names a pending burn issuance of `burnAmount` (then signAsAuthority).
    /// The envelope names nullifiers and roots, never the notes spent.
    public static func buildPay(assetId: String, beacon: Beacon, keys: WireKeys, deviceSecretHex: String, registry: [String], tree: [String],
                                spend: [Owned], outputs: [Paid], burn: String? = nil, burnAmount: Int64 = 0) throws -> Envelope {
        guard (1...maxInputs).contains(spend.count) else { throw Refusal(message: "a payment spends 1 to 8 notes; pay yourself first to combine them") }
        guard (1...maxOutputs).contains(outputs.count) else { throw Refusal(message: "a payment makes 1 to 8 notes") }
        guard let device = Data(hexString: deviceSecretHex), device.count == 32 else { throw Refusal(message: "a device secret is 32 bytes") }
        guard let index = registry.firstIndex(of: deviceLeaf(deviceSecretHex: deviceSecretHex, keys: keys)) else { throw NotRegistered() }
        var d = try base(assetId: assetId, beacon: beacon)
        d["nullifiers"] = spend.map { $0.nullifier }
        d["notes_root"] = try Membership.root(leaves: tree)
        d["registry_root"] = try Membership.root(leaves: registry)
        d["outputs"] = outputs.map { $0.output }
        if let burn {
            guard isHex32(burn), burnAmount >= 1 else { throw Refusal(message: "burn is a pending issuance id and burnAmount its amount") }
            d["burn"] = burn
        } else if burnAmount != 0 { throw Refusal(message: "burnAmount needs its burn issuance") }
        d["proof"] = try prove(Spender(wireKey: keys.wireKey, device: device, registry: registry, registryIndex: index, notes: tree), spend, outputs,
                               mint: 0, burn: burnAmount, message: transferMessage(envelope: ["op": "pay", "data": d]))
        return withIds(["op": "pay", "data": d])
    }

    /// A pending mint issuance placed into outputs (totalling it), proven; `sign` is a tenant authority key's ML-DSA-65 signer.
    public static func buildMint(tenant: String, assetId: String, beacon: Beacon, issuanceId: String, outputs: [Paid], sign: (Data) throws -> Data) throws -> Envelope {
        guard isHex32(issuanceId) else { throw Refusal(message: "issuanceId is a pending issuance id") }
        guard (1...maxOutputs).contains(outputs.count) else { throw Refusal(message: "a mint places its issuance into 1 to 8 notes") }
        var d = try base(assetId: assetId, beacon: beacon)
        d["issuance_id"] = issuanceId; d["outputs"] = outputs.map { $0.output }
        d["proof"] = try prove(nil, [], outputs, mint: outputs.reduce(0) { $0 + $1.amount }, burn: 0, message: transferMessage(envelope: ["op": "mint", "data": d]))
        return try signAsAuthority(tenant: tenant, envelope: ["op": "mint", "data": d], sign: sign)
    }

    /// The tenant authority's signature on a mint or a burning payment.
    public static func signAsAuthority(tenant: String, envelope: [String: Any], sign: (Data) throws -> Data) throws -> Envelope {
        var d = envelope["data"] as? [String: Any] ?? [:]
        d["authority_sig"] = try sign(message(tenant: tenant, envelope: envelope)).base64EncodedString()
        var out = envelope; out["data"] = d
        return withIds(out)
    }

    private static func pick(_ mine: [Owned], _ amount: Int64) throws -> ([Owned], Int64) {
        var spend: [Owned] = []; var total: Int64 = 0
        for m in mine.sorted(by: { $0.amount > $1.amount }) { if total >= amount || spend.count == maxInputs { break }; spend.append(m); total += m.amount }
        guard total >= amount else {
            throw Refusal(message: mine.reduce(0) { $0 + $1.amount } >= amount ? "more than 8 notes needed: pay yourself first to combine them" : "insufficient funds")
        }
        return (spend, total)
    }

    /// Picks notes (largest first) to pay `amount` to `payee`, with change to `changeAddress`.
    public static func planPayment(mine: [Owned], amount: Int64, payee: [String: Any], changeAddress: [String: Any]) throws -> (spend: [Owned], outputs: [Paid]) {
        guard amount >= 1 else { throw Refusal(message: "an amount is a positive integer") }
        let (spend, total) = try pick(mine, amount)
        var outputs = [try payTo(address: payee, amount: amount)]
        if total > amount { outputs.append(try payTo(address: changeAddress, amount: total - amount)) }
        return (spend, outputs)
    }

    /// Picks notes to burn `amount` (a redemption): the change, a zero note when nothing is left. Pass burnAmount: amount to buildPay.
    public static func planRedemption(mine: [Owned], amount: Int64, changeAddress: [String: Any]) throws -> (spend: [Owned], outputs: [Paid]) {
        guard amount >= 1 else { throw Refusal(message: "an amount is a positive integer") }
        let (spend, total) = try pick(mine, amount)
        return (spend, [try payTo(address: changeAddress, amount: total - amount)])
    }

    static let raSeal = "shynotes-wire-ra-seal-v1\0"
    static func raAad(tenant: String, person: String) -> Data { Data("shynotes-wire-ra-half-v1\0\(tenant)\0\(person)".utf8) }

    /// Opens the RA's half sealed to a one-time ML-KEM-768 key (its 64-byte seed).
    /// The ML-KEM-768 public key of a one-time seed (64 bytes), the key the RA seals its half to.
    static func oneTimeKemPublicKey(seed: Data) throws -> Data {
        if #available(iOS 26.0, macOS 26.0, *) { return try MLKEM768.PrivateKey(seedRepresentation: seed, publicKey: nil).publicKey.rawRepresentation }
        return try MLDSAJavaScript.shared.kemPublicKey(seed: seed)
    }

    static func openRaHalf(_ sealed: [String: Any], oneTimeSeed: Data, tenant: String, person: String) throws -> String {
        guard let ct = Data(base64Encoded: str(sealed, "kem_ct")), ct.count == WireKeys.kemCiphertextBytes, let iv = Data(base64Encoded: str(sealed, "iv")), iv.count == 12,
              let box = Data(base64Encoded: str(sealed, "ct")), box.count == 48 else { throw Refusal(message: "unexpected RA response") }
        let ss: Data
        if #available(iOS 26.0, macOS 26.0, *) {
            ss = try MLKEM768.PrivateKey(seedRepresentation: oneTimeSeed, publicKey: nil).decapsulate(ct).withUnsafeBytes { Data($0) }
        } else {
            ss = try MLDSAJavaScript.shared.kemDecapsulate(seed: oneTimeSeed, cipherText: ct)
        }
        do {
            let sealedBox = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: iv), ciphertext: box.prefix(32), tag: box.suffix(16))
            return hex(try AES.GCM.open(sealedBox, using: SymmetricKey(data: sha256(Data(raSeal.utf8) + ss)), authenticating: raAad(tenant: tenant, person: person)))
        } catch { throw Refusal(message: "the RA's half didn't open: not sealed to this device") }
    }
}

/// The enclave's /notes/wire and /notes/address, and the consumer server's notes routes
/// (twoListRoutes core "notes": beacon, assets, records, tree, nullifiers, issuances, registry,
/// submit; reconcilingAuthority wire-half).
public final class NotesClient: @unchecked Sendable {
    private let base: String
    private let prefix: String
    private let session: URLSession
    private let headers: @Sendable () async -> [String: String]
    /// Payments go out through the one submitter: a dispatch of kind "notes".
    public let submitter: TwoListSubmitter

    public init(apiBase: String, prefix: String = "/api/notes", session: URLSession = .shared, headers: @escaping @Sendable () async -> [String: String] = { [:] },
                writeOnly: @escaping @Sendable () async -> Bool = { false }) {
        self.base = apiBase.hasSuffix("/") ? String(apiBase.dropLast()) : apiBase
        self.prefix = prefix; self.session = session; self.headers = headers
        // "notes" is a valid core, so this cannot throw.
        self.submitter = try! TwoListSubmitter(ledgerBase: self.base + prefix, core: "notes", session: session, headers: { await headers() }, writeOnly: writeOnly)
    }

    /// How a call reaches the enclave: (path, JSON body) -> (status, JSON). /notes/wire is served
    /// only over Oblivious HTTP: use `sealedEnclave`.
    public typealias Enclave = @Sendable (String, [String: Any]) async throws -> (Int, [String: Any])

    /// An Enclave that seals each call to the enclave's OHTTP key configuration and posts it to
    /// gateBase + "/ohttp".
    public static func sealedEnclave(gateBase: String, keyConfig: Data, session: URLSession = .shared) -> Enclave {
        let gate = gateBase.hasSuffix("/") ? String(gateBase.dropLast()) : gateBase
        return { path, body in
            guard let url = URL(string: gate + path), let gateway = URL(string: gate + "/ohttp") else { throw EnclaveAttestationError.invalidURL }
            var req = URLRequest(url: url)
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = try JSONSerialization.data(withJSONObject: body)
            let (data, response) = try await ObliviousHTTP.send(req, config: keyConfig, gateway: gateway, session: session)
            return (response.statusCode, (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:])
        }
    }

    /// The person's wire keys from the two halves. proof: the tenant's identity source for
    /// "<tenant>/notes/wire" (["id_token": ...] on sign-in tenants, a Didit device proof on Didit tenants).
    public func fetchWireKey(enclave: Enclave, ledger: String, tenant: String, proof: [String: Any]) async throws -> WireKeys {
        var seed = Data(count: 64)
        let status = seed.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 64, $0.baseAddress!) }
        guard status == errSecSuccess else { throw Notes.Refusal(message: "no randomness") }
        let kemPub = Notes.hex(try Notes.oneTimeKemPublicKey(seed: seed))
        var body = proof; body["ledger"] = ledger; body["tenant"] = tenant; body["kem_pub"] = kemPub
        let (code, out) = try await enclave("/notes/wire", body)
        guard (200..<300).contains(code) else { throw Notes.Refusal(message: out["error"] as? String ?? "Enclave HTTP \(code)") }
        guard let half = out["half"] as? String, let ticket = out["ticket"] as? [String: Any], ticket["tenant"] as? String == tenant,
              ticket["kem_pub"] as? String == kemPub, let person = ticket["person"] as? String, Data(hexString: person)?.count == 32
        else { throw Notes.Refusal(message: "unexpected wire key response") }
        let sealed = try await call("/wire-half", body: ["ticket": ticket], authorized: false) as? [String: Any] ?? [:]
        return try WireKeys(wireKey: try Notes.wireKey(enclaveHalfHex: half, raHalfHex: try Notes.openRaHalf(sealed, oneTimeSeed: seed, tenant: tenant, person: person)))
    }

    /// The person's receive address; `enrollment` is for Notes.receiveScope(tenant) and keys.addressPubHex.
    public func requestReceiveAddress(gateBase: String, ledger: String, tenant: String, keys: WireKeys, enrollment: ScopeAttestation) async throws -> [String: Any] {
        let proof = try keys.addressKey.signature(for: Data(Notes.addressRequestMessage(tenant: tenant, kemPubHex: keys.kemPubHex, spendPointHex: keys.spendPointHex).utf8)).base64EncodedString()
        let gate = gateBase.hasSuffix("/") ? String(gateBase.dropLast()) : gateBase
        let (status, out) = try await send(URL(string: gate + "/notes/address"), body: [
            "ledger": ledger, "tenant": tenant, "kem_pub": keys.kemPubHex, "spend_pub": keys.addressPubHex, "spend_point": keys.spendPointHex,
            "identity_hash": enrollment.identityHash, "idv_attestation_sig": enrollment.signatureBase64, "proof": proof,
        ], authorized: false)
        guard (200..<300).contains(status), let address = out as? [String: Any] else { throw Notes.Refusal(message: (out as? [String: Any])?["error"] as? String ?? "Enclave HTTP \(status)") }
        guard address["spend_point"] as? String == keys.spendPointHex, address["kem_pub"] as? String == keys.kemPubHex else { throw Notes.Refusal(message: "unexpected address response") }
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

    /// The RA half asks for no sign-in (authorized: false): it would hand the RA account -> pseudonym.
    private func call(_ path: String, body: Any? = nil, authorized: Bool = true) async throws -> Any? {
        let (status, out) = try await send(URL(string: base + prefix + path), body: body, authorized: authorized)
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
    /// The note tree's leaves.
    public func tree(assetId: String) async throws -> [String] { (try await call("/tree/\(id(assetId))") as? [String: Any])?["leaves"] as? [String] ?? [] }
    /// Spent nullifiers.
    public func nullifiers(assetId: String) async throws -> Set<String> { Set(try await call("/nullifiers/\(id(assetId))") as? [String] ?? []) }
    /// The tenant's member registry leaves.
    public func registry() async throws -> [String] { (try await call("/registry") as? [String: Any])?["leaves"] as? [String] ?? [] }
    public func issuances(assetId: String) async throws -> [[String: Any]] { try await call("/issuances/\(id(assetId))") as? [[String: Any]] ?? [] }
    public func submit(_ envelope: [String: Any]) async throws -> [String: Any] {
        do { return try await submitter.submit(envelope) }
        catch let e as TwoListRefusal { throw Notes.Refusal(message: e.message) }
    }
    /// The person's unspent notes of an asset, with the tree they were found in (pass it to Notes.buildPay).
    public func mine(assetId: String, keys: WireKeys) async throws -> (notes: [Notes.Owned], tree: [String]) {
        let tree = try await tree(assetId: assetId)
        return (Notes.findMine(records: try await records(assetId: assetId), keys: keys, tree: tree, spent: try await nullifiers(assetId: assetId)), tree)
    }
}

/// This device's registered secret per tenant (a credential: if it is lost, register a new one;
/// the old leaf can be suspended) and the person's public receive address, in the Keychain.
public struct KeychainNoteDeviceStore: Sendable {
    let service: String

    public init(appId: String) { service = "com.comission.shyware.\(appId).notedevice" }

    /// This tenant's device secret (hex), created and kept on first use.
    public func secret(tenant: String) throws -> String {
        if let s = existing(tenant: tenant) { return s }
        let s = Notes.hex((0..<32).map { _ in UInt8.random(in: 0...255) })
        try put("secret:\(tenant)", Data(s.utf8))
        return s
    }
    public func existing(tenant: String) -> String? {
        get("secret:\(tenant)").flatMap { String(data: $0, encoding: .utf8) }.flatMap { Data(hexString: $0)?.count == 32 ? $0 : nil }
    }
    public func saveAddress(_ address: [String: Any], tenant: String) throws { try put("address:\(tenant)", try JSONSerialization.data(withJSONObject: address)) }
    public func address(tenant: String) -> [String: Any]? { get("address:\(tenant)").flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] } }
    public func forget(tenant: String) {
        for a in ["secret:\(tenant)", "address:\(tenant)"] {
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

    static func hash32(_ fn: (UnsafePointer<UInt8>?, UnsafePointer<UInt8>?, UnsafeMutablePointer<UInt8>?) -> Int32, _ a: Data, _ b: Data) -> Data? {
        var out = Data(count: 32)
        let rc = a.withUnsafeBytes { x in b.withUnsafeBytes { y in out.withUnsafeMutableBytes { o in fn(u(x), u(y), o.bindMemory(to: UInt8.self).baseAddress) } } }
        return rc == 0 ? out : nil
    }

    /// inputs: tag32 | amount u64 LE | blind32 | index u32 LE each; outputs: amount u64 LE | blind32 each;
    /// registry and notes: 32-byte leaves.
    static func prove(wireKey: Data, device: Data, registry: Data, registryCount: Int, registryIndex: Int, notes: Data, noteCount: Int,
                      inputs: Data, inputCount: Int, outputs: Data, outputCount: Int, mint: UInt64, burn: UInt64, message: Data) -> Data? {
        let seed = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
        let proof: Data = wireKey.withUnsafeBytes { w in device.withUnsafeBytes { dv in registry.withUnsafeBytes { rg in notes.withUnsafeBytes { nt in
            inputs.withUnsafeBytes { ip in outputs.withUnsafeBytes { op in message.withUnsafeBytes { mp in seed.withUnsafeBytes { dp in
            guard let out = shy_transfer_prove(u(w), u(dv), u(rg), registryCount, registryIndex, u(nt), noteCount, u(ip), inputCount, u(op), outputCount, mint, burn, u(mp), message.count, u(dp))
            else { return Data() }
            let n = Int(UInt32(out[0]) | UInt32(out[1]) << 8 | UInt32(out[2]) << 16 | UInt32(out[3]) << 24)
            let d = Data(bytes: out + 4, count: n)
            shy_free(out, 4 + n)
            return d } } } } } } } }
        return proof.isEmpty ? nil : proof
    }

    /// nullifiers: 32 bytes per input; roots 32 bytes; outs: 32 bytes per output.
    static func verify(proof: Data, nullifiers: Data, inputCount: Int, notesRoot: Data, registryRoot: Data, outs: Data, outputCount: Int, mint: UInt64, burn: UInt64, message: Data) -> Bool {
        proof.withUnsafeBytes { p in nullifiers.withUnsafeBytes { n in notesRoot.withUnsafeBytes { nr in registryRoot.withUnsafeBytes { rr in outs.withUnsafeBytes { x in message.withUnsafeBytes { m in
            shy_transfer_verify(u(p), proof.count, u(n), inputCount, u(nr), u(rr), u(x), outputCount, mint, burn, u(m), message.count) == 1 } } } } } }
    }
}
