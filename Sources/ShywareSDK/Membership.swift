// Membership.swift -- the device side of the member registry and zk polls
// (web clients/utilities/membership.js; core domain/state/membership.go).
//
// After its IDV scan each device makes a 32-byte secret that never leaves it
// and registers the commitment H(secret || 1 || 1), its empty vote, with a key
// the enclave attested for that registration's own scope (registrationScope),
// so a person's registrations share no identity hash. A zk poll's cast proves,
// in zero knowledge (hash-based, post-quantum, no trusted setup), that it comes
// from some registered commitment, and carries that commitment's one tag for
// the poll. The enclave never sees the secret, so it can't cast as the device.
// Every device a person uses registers; one vote per person per poll is the
// poll's own rule. The prover is the chain's own verifier crate (core
// zk/membership), linked natively.
import Foundation
import CryptoKit
import ShywareMembershipFFI

public enum Membership {
    /// Every registered commitment's weight (zk polls are unweighted).
    public static let weight: UInt32 = 1
    /// The scope one registration is attested for: Thumbprint's chain without a
    /// tenant, "<tenant>/membership/<commitment>" with one.
    public static func registrationScope(commitment: String, tenant: String? = nil) throws -> String {
        _ = try bytes(commitment)
        if let tenant { return "\(tenant)/membership/\(commitment)" }
        return "~membership:\(commitment)"
    }

    public struct Proof: Sendable, Equatable { public let root: String; public let tag: String; public let proofBase64: String
        public var json: [String: String] { ["root": root, "tag": tag, "proof": proofBase64] } }

    public enum Failure: Error, Equatable { case notRegistered, registryChanged, invalidInput }

    private static func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }
    private static func bytes(_ hexString: String) throws -> Data {
        guard hexString.count == 64, let d = Data(hexString: hexString) else { throw Failure.invalidInput }
        return d
    }
    private static func flat(_ leaves: [String]) throws -> Data { try leaves.reduce(into: Data()) { $0.append(try bytes($1)) } }

    /// A fresh secret (hex). Keep it with the device's credentials; never send it.
    public static func newSecret() -> String { hex(Data((0..<32).map { _ in UInt8.random(in: 0...255) })) }

    public static func commitment(secretHex: String) throws -> String {
        let s = try bytes(secretHex)
        var out = Data(count: 32)
        s.withUnsafeBytes { sp in out.withUnsafeMutableBytes { op in
            shy_commitment(sp.bindMemory(to: UInt8.self).baseAddress, weight, op.bindMemory(to: UInt8.self).baseAddress) } }
        return hex(out)
    }

    public static func tag(secretHex: String, pollId: String) throws -> String {
        let s = try bytes(secretHex), p = Data(pollId.utf8)
        var out = Data(count: 32)
        s.withUnsafeBytes { sp in p.withUnsafeBytes { pp in out.withUnsafeMutableBytes { op in
            shy_tag(sp.bindMemory(to: UInt8.self).baseAddress, pp.bindMemory(to: UInt8.self).baseAddress, p.count, op.bindMemory(to: UInt8.self).baseAddress) } } }
        return hex(out)
    }

    public static func root(leaves: [String]) throws -> String {
        let l = try flat(leaves)
        var out = Data(count: 32)
        let rc = l.withUnsafeBytes { lp in out.withUnsafeMutableBytes { op in
            shy_root(lp.bindMemory(to: UInt8.self).baseAddress, leaves.count, op.bindMemory(to: UInt8.self).baseAddress) } }
        guard rc == 0 else { throw Failure.invalidInput }
        return hex(out)
    }

    /// What a zk cast's proof binds: the poll, the ballot key and its nonce.
    public static func ballotMessage(pollId: String, voterPubHex: String, nonceHex: String) -> Data {
        Data(SHA256.hash(data: Data("shyware-membership-ballot-v1\u{0}\(pollId)\u{0}\(voterPubHex)\u{0}\(nonceHex)".utf8)))
    }

    /// What the device signs to register ("register") or replace ("replace") its commitment.
    public static func registrationMessage(op: String, nonceHex: String, commitment: String) -> Data { Data("membership-\(op):\(nonceHex):\(commitment)".utf8) }

    /// The proof for one zk cast, from every registry leaf (so the device never names its own).
    public static func prove(secretHex: String, leaves: [String], expectedRoot: String?, pollId: String, voterPubHex: String, nonceHex: String) throws -> Proof {
        let mine = try commitment(secretHex: secretHex)
        guard let index = leaves.firstIndex(of: mine) else { throw Failure.notRegistered }
        let r = try root(leaves: leaves)
        if let expectedRoot, expectedRoot != r { throw Failure.registryChanged }
        let s = try bytes(secretHex), l = try flat(leaves), p = Data(pollId.utf8)
        let msg = ballotMessage(pollId: pollId, voterPubHex: voterPubHex, nonceHex: nonceHex)
        let seed = Data((0..<32).map { _ in UInt8.random(in: 0...255) })
        let proof: Data = s.withUnsafeBytes { sp in l.withUnsafeBytes { lp in p.withUnsafeBytes { pp in msg.withUnsafeBytes { mp in seed.withUnsafeBytes { dp in
            let u = { (b: UnsafeRawBufferPointer) in b.bindMemory(to: UInt8.self).baseAddress }
            guard let out = shy_prove(u(sp), weight, u(lp), leaves.count, index, u(pp), p.count, u(mp), msg.count, u(dp)) else { return Data() }
            let n = Int(UInt32(out[0]) | UInt32(out[1]) << 8 | UInt32(out[2]) << 16 | UInt32(out[3]) << 24)
            let d = Data(bytes: out + 4, count: n)
            shy_free(out, 4 + n)
            return d } } } } }
        guard !proof.isEmpty else { throw Failure.notRegistered }
        return Proof(root: r, tag: try tag(secretHex: secretHex, pollId: pollId), proofBase64: proof.base64EncodedString())
    }

    public static func verify(_ p: Proof, pollId: String, voterPubHex: String, nonceHex: String) -> Bool {
        guard let proof = Data(base64Encoded: p.proofBase64), let r = try? bytes(p.root), let t = try? bytes(p.tag) else { return false }
        let poll = Data(pollId.utf8), msg = ballotMessage(pollId: pollId, voterPubHex: voterPubHex, nonceHex: nonceHex)
        return proof.withUnsafeBytes { a in r.withUnsafeBytes { b in t.withUnsafeBytes { c in poll.withUnsafeBytes { d in msg.withUnsafeBytes { e in
            let u = { (x: UnsafeRawBufferPointer) in x.bindMemory(to: UInt8.self).baseAddress }
            return shy_verify(u(a), proof.count, u(b), u(c), u(d), poll.count, weight, u(e), msg.count) == 1 } } } } }
    }

    /// A registration envelope {op: "register", data}. key/enrollment: a key the
    /// enclave attested for registrationScope of this secret's commitment.
    /// pointHex: on a wire tenant, the person's spend point (WireKeys): the leaf
    /// registered is then Notes.deviceLeaf, bound to the person.
    public static func registration(secretHex: String, key: VoterKey, enrollment: ScopeAttestation, beacon: TenantBallot.Beacon, pointHex: String? = nil) throws -> [String: Any] {
        let op = "register"
        let c: String
        if let pointHex {
            guard let d = Data(hexString: secretHex), d.count == 32, let p = Data(hexString: pointHex), p.count == 32, let l = NoteSpend.hash32(shy_device_leaf, d, p)
            else { throw Notes.Refusal(message: "invalid device secret or spend point") }
            c = hex(l)
        } else {
            c = try commitment(secretHex: secretHex)
        }
        let n = hex(Data((0..<32).map { _ in UInt8.random(in: 0...255) }))
        let sig = try key.signature(for: registrationMessage(op: op, nonceHex: n, commitment: c))
        return ["op": op, "data": [
            "scoping_id": "registry", "commitment": c, "voter_pub_key": TenantBallot.pubHex(key), "voter_sig": sig.base64EncodedString(),
            "identity_hash": enrollment.identityHash, "idv_attestation_sig": enrollment.signatureHex,
            "submission_nonce": n, "beacon_block_hash": beacon.hash.lowercased(), "beacon_block_height": beacon.height,
        ] as [String: Any]]
    }
}
