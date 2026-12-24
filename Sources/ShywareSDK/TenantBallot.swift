import CryptoKit
import Foundation

// A tenant's polls on a shared ledger (an organization's proposals): the Swift
// half of the web SDK's clients/tenantBallot and Android's TenantBallot.kt.
// Callers only, no UI.
//
//   1. OrgClient.fetchGrant: the tenant's server (its authority) grants this
//      member a vote on the poll, with their admin-set weight.
//   2. TenantEnrollmentClient.requestPresentation / awaitPresentation(grant:):
//      the enclave enrolls this poll's key (KeychainVoterKeyStore) for the full
//      scope "tenant/voting/<poll>"; on a weighted poll it binds the weight.
//   3. TenantBallot.cast / change, then OrgClient.submitBallot: the server
//      queues the envelope; only the admission gate publishes it.
//
// Keep each poll's key: it owns the ballot. After an erase the ballot stays
// counted; recoverAndChange changes it with a new key, the enclave giving its
// identity approval and the tenant's reconciling authority its co-signature.

public enum TenantBallot {
    public struct Beacon: Sendable { public let hash: String; public let height: Int64
        public init(hash: String, height: Int64) { self.hash = hash; self.height = height } }
    public struct Ballot: @unchecked Sendable { public let envelope: [String: Any]; public let submissionId: String }

    public static func scope(tenant: String, pollId: String) throws -> String {
        guard tenant.range(of: "^[a-z0-9][a-z0-9_-]{0,62}$", options: .regularExpression) != nil,
              pollId.range(of: "^[A-Za-z0-9._:-]{1,128}$", options: .regularExpression) != nil
        else { throw EnrollmentRefusal(status: 0, code: nil, message: "invalid tenant or poll id") }
        return "\(tenant)/voting/\(pollId)"
    }

    /// What the device signs to ask which of its person's ballots to recover.
    public static func recoveryTargetMessage(scope: String, identityHash: String, timestamp: Int64) -> String {
        "shyware-recovery-target:v1:\(scope):\(identityHash):\(timestamp)"
    }

    /// sha256(beacon_hash || nonce), the ballot id.
    public static func submissionId(beaconHashHex: String, nonceHex: String) -> String {
        hex(SHA256.hash(data: (Data(hexString: beaconHashHex) ?? Data()) + (Data(hexString: nonceHex) ?? Data())))
    }

    private static func hex<S: Sequence>(_ bytes: S) -> String where S.Element == UInt8 { bytes.map { String(format: "%02x", $0) }.joined() }
    private static func nonce() -> String { hex((0..<32).map { _ in UInt8.random(in: 0...255) }) }
    public static func pubHex(_ key: Curve25519.Signing.PrivateKey) -> String { hex(key.publicKey.rawRepresentation) }

    /// The ML-DSA-65 key of `key` (hex) for a hybrid enrollment, or nil before iOS 26.
    public static func pqPublicKeyHex(_ key: Curve25519.Signing.PrivateKey) -> String? { VoterPqKey(ed25519Seed: key.rawRepresentation)?.publicKeyHex }

    // msg: the device message; both keys sign it. A hybrid enrollment (the
    // enclave bound the key's ML-DSA-65 key) adds voter_pub_key_pq,
    // voter_sig_pq and idv_attestation_sig_pq.
    private static func base(pollId: String, key: Curve25519.Signing.PrivateKey, enrollment: ScopeAttestation, beacon: Beacon, msg: Data) throws -> [String: Any] {
        let sig = try key.signature(for: msg)
        var d: [String: Any] = [
            "scoping_id": pollId, "voter_pub_key": pubHex(key), "identity_hash": enrollment.identityHash,
            "idv_attestation_sig": enrollment.signatureHex, "beacon_block_hash": beacon.hash.lowercased(),
            "beacon_block_height": beacon.height, "voter_sig": sig.base64EncodedString(),
        ]
        if let w = enrollment.weight { d["weight"] = w }
        if let pqSig = enrollment.signaturePqBase64, let pq = VoterPqKey(ed25519Seed: key.rawRepresentation) {
            d["voter_pub_key_pq"] = pq.publicKeyHex
            d["voter_sig_pq"] = try pq.signature(for: msg).base64EncodedString()
            d["idv_attestation_sig_pq"] = pqSig
        }
        return d
    }

    /// A new ballot (type 2).
    public static func cast(pollId: String, key: Curve25519.Signing.PrivateKey, enrollment: ScopeAttestation, beacon: Beacon, choices: [String]) throws -> Ballot {
        guard !choices.isEmpty else { throw EnrollmentRefusal(status: 0, code: nil, message: "choices are required") }
        let n = nonce()
        var d = try base(pollId: pollId, key: key, enrollment: enrollment, beacon: beacon,
                         msg: BallotSigMessage.cast(nonce: n, pollId: pollId, choices: choices))
        d["submission_nonce"] = n; d["choices"] = choices
        return Ballot(envelope: ["type": 2, "data": d], submissionId: submissionId(beaconHashHex: beacon.hash.lowercased(), nonceHex: n))
    }

    /// An update (type 6) of oldSubmissionId; empty choices withdraw. recoveryAuthorization: the enclave's identity approval and the RA's co-signature, after an erase.
    public static func change(pollId: String, key: Curve25519.Signing.PrivateKey, enrollment: ScopeAttestation, beacon: Beacon, choices: [String],
                              oldSubmissionId: String, recoveryAuthorization: [String: Any]? = nil) throws -> Ballot {
        let n = nonce()
        var d = try base(pollId: pollId, key: key, enrollment: enrollment, beacon: beacon,
                         msg: BallotSigMessage.update(nonce: n, pollId: pollId, choices: choices))
        d["old_submission_id"] = oldSubmissionId; d["new_submission_nonce"] = n; d["new_choices"] = choices
        if let recoveryAuthorization { d["recovery_authorization"] = recoveryAuthorization }
        return Ballot(envelope: ["type": 6, "data": d], submissionId: submissionId(beaconHashHex: beacon.hash.lowercased(), nonceHex: n))
    }

    /// The signed body for the server's POST <ledger>/recovery/target.
    public static func recoveryTargetRequest(tenant: String, pollId: String, key: Curve25519.Signing.PrivateKey, enrollment: ScopeAttestation,
                                             now: Int64 = Int64(Date().timeIntervalSince1970)) throws -> [String: Any] {
        let sig = try key.signature(for: Data(recoveryTargetMessage(scope: try scope(tenant: tenant, pollId: pollId), identityHash: enrollment.identityHash, timestamp: now).utf8))
        var b: [String: Any] = ["poll_id": pollId, "identity_hash": enrollment.identityHash, "voter_pub_key": pubHex(key),
                                "idv_attestation_sig": enrollment.signatureHex, "timestamp": now, "device_sig": sig.base64EncodedString()]
        if let w = enrollment.weight { b["weight"] = w }
        return b
    }

    /// After an erase: changes the person's ballot with this poll's new key (enrollment is the new key's).
    public static func recoverAndChange(org: OrgClient, enclave: TenantEnrollmentClient, ledger: String, tenant: String, device: DiditDevice,
                                        pollId: String, key: Curve25519.Signing.PrivateKey, enrollment: ScopeAttestation, choices: [String]) async throws -> Ballot {
        let target = try await org.recoveryTarget(try recoveryTargetRequest(tenant: tenant, pollId: pollId, key: key, enrollment: enrollment))
        guard let old = target["old_submission_id"] as? String else { throw EnrollmentRefusal(status: 0, code: "no_ballot", message: "No ballot of yours to change on this proposal") }
        let draft = try change(pollId: pollId, key: key, enrollment: enrollment, beacon: try await org.beacon(), choices: choices, oldSubmissionId: old)
        var d = draft.envelope["data"] as! [String: Any]
        let approval = try await enclave.authorizeRecovery(ledger: ledger, tenant: tenant, device: device, data: [
            "scoping_id": pollId, "identity_hash": enrollment.identityHash, "old_submission_id": old, "voter_pub_key": pubHex(key),
            "new_submission_nonce": d["new_submission_nonce"] as! String, "new_choices": choices,
        ])
        var auth = approval
        let co = try await org.cosignRecovery(approval)
        auth["reconciliation_signature"] = co["reconciliation_signature"]
        // The RA's ML-DSA-65 signature, when its manifest names a partner.
        if let pq = co["reconciliation_signature_pq"] { auth["reconciliation_signature_pq"] = pq }
        d["recovery_authorization"] = auth
        let envelope: [String: Any] = ["type": 6, "data": d]
        _ = try await org.submitBallot(envelope)
        return Ballot(envelope: envelope, submissionId: draft.submissionId)
    }
}

/// The tenant server's org, proposal and ballot routes (web SDK orgRoles,
/// tenantGovernance and twoListRoutes core "voting").
public struct OrgClient: Sendable {
    private let base: String
    private let prefix: String
    private let ledgerPrefix: String
    private let session: URLSession
    private let headers: @Sendable () async throws -> [String: String]

    /// - Parameters:
    ///   - apiBase: e.g. https://quorum.bigglom.com
    ///   - headers: the sign-in header, fetched per request
    public init(apiBase: String, prefix: String = "/api/orgs", ledgerPrefix: String = "/api/ledger/voting", session: URLSession = .shared,
                headers: @escaping @Sendable () async throws -> [String: String] = { [:] }) {
        self.base = apiBase.hasSuffix("/") ? String(apiBase.dropLast()) : apiBase
        self.prefix = prefix; self.ledgerPrefix = ledgerPrefix; self.session = session; self.headers = headers
    }

    private func call(_ method: String, _ path: String, _ body: [String: Any]? = nil) async throws -> Any {
        guard let url = URL(string: base + path) else { throw EnclaveAttestationError.invalidURL }
        var req = URLRequest(url: url)
        req.httpMethod = method
        for (k, v) in try await headers() { req.setValue(v, forHTTPHeaderField: k) }
        if method != "GET" {
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = try JSONSerialization.data(withJSONObject: body ?? [:])
        }
        let (data, response) = try await session.data(for: req)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        let out = (try? JSONSerialization.jsonObject(with: data)) ?? [:]
        guard (200..<300).contains(status) else {
            let o = out as? [String: Any] ?? [:]
            throw EnrollmentRefusal(status: status, code: o["code"] as? String, message: o["error"] as? String ?? "HTTP \(status)")
        }
        return out
    }
    private func obj(_ m: String, _ p: String, _ b: [String: Any]? = nil) async throws -> [String: Any] { try await call(m, p, b) as? [String: Any] ?? [:] }
    private func arr(_ p: String) async throws -> [[String: Any]] { try await call("GET", p) as? [[String: Any]] ?? [] }
    private func id(_ s: String) -> String { s.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed.subtracting(CharacterSet(charactersIn: "/"))) ?? s }

    public func listOrgs() async throws -> [[String: Any]] { try await arr(prefix) }
    public func createOrg(name: String, displayName: String? = nil, preset: String? = nil) async throws -> [String: Any] {
        var b: [String: Any] = ["name": name]; b["display_name"] = displayName; b["preset"] = preset
        return try await obj("POST", prefix, b)
    }
    public func getOrg(_ orgId: String) async throws -> [String: Any] { try await obj("GET", "\(prefix)/\(id(orgId))") }
    public func createInvite(_ orgId: String, role: String = "member", weight: Int? = nil) async throws -> [String: Any] {
        var b: [String: Any] = ["role": role]; b["weight"] = weight
        return try await obj("POST", "\(prefix)/\(id(orgId))/invites", b)
    }
    public func peekInvite(_ token: String) async throws -> [String: Any] { try await obj("GET", "\(prefix)/invites/\(id(token))") }
    public func acceptInvite(_ token: String, displayName: String? = nil) async throws -> [String: Any] {
        var b: [String: Any] = [:]; b["display_name"] = displayName
        return try await obj("POST", "\(prefix)/invites/\(id(token))/accept", b)
    }
    public func updateMember(_ orgId: String, memberId: String, role: String? = nil, weight: Int? = nil) async throws -> [String: Any] {
        var b: [String: Any] = [:]; b["role"] = role; b["weight"] = weight
        return try await obj("PATCH", "\(prefix)/\(id(orgId))/members/\(id(memberId))", b)
    }
    public func removeMember(_ orgId: String, memberId: String) async throws -> [String: Any] { try await obj("DELETE", "\(prefix)/\(id(orgId))/members/\(id(memberId))") }
    public func leave(_ orgId: String) async throws -> [String: Any] { try await obj("POST", "\(prefix)/\(id(orgId))/leave") }
    public func transferAuthorship(_ orgId: String, memberId: String) async throws -> [String: Any] {
        try await obj("POST", "\(prefix)/\(id(orgId))/author", ["member_id": memberId])
    }

    public func listProposals(_ orgId: String) async throws -> [[String: Any]] { try await arr("\(prefix)/\(id(orgId))/proposals") }
    public func openProposal(_ orgId: String, question: String, options: [String], votingMethod: String = "plurality", durationSeconds: Int? = nil) async throws -> [String: Any] {
        var b: [String: Any] = ["question": question, "options": options, "voting_method": votingMethod]; b["duration_seconds"] = durationSeconds
        return try await obj("POST", "\(prefix)/\(id(orgId))/proposals", b)
    }
    /// Closes a proposal (an open-ended one, or a deadline one early); proposers may close.
    public func closeProposal(_ orgId: String, pollId: String) async throws -> [String: Any] { try await obj("POST", "\(prefix)/\(id(orgId))/proposals/\(id(pollId))/close") }
    /// Reopens a closed proposal; without a duration it runs until closed again.
    public func reopenProposal(_ orgId: String, pollId: String, durationSeconds: Int? = nil) async throws -> [String: Any] {
        var b: [String: Any] = [:]; b["duration_seconds"] = durationSeconds
        return try await obj("POST", "\(prefix)/\(id(orgId))/proposals/\(id(pollId))/reopen", b)
    }
    /// Deletes the proposal and all its records, on the chain and off it.
    public func deleteProposal(_ orgId: String, pollId: String) async throws -> [String: Any] { try await obj("DELETE", "\(prefix)/\(id(orgId))/proposals/\(id(pollId))") }
    public func records(_ orgId: String, pollId: String) async throws -> [String: Any] { try await obj("GET", "\(prefix)/\(id(orgId))/proposals/\(id(pollId))/records") }
    public func fetchGrant(_ orgId: String, pollId: String, holderRef: String) async throws -> [String: Any] {
        try await obj("POST", "\(prefix)/\(id(orgId))/proposals/\(id(pollId))/grant", ["holder_ref": holderRef])
    }

    public func beacon() async throws -> TenantBallot.Beacon {
        let o = try await obj("GET", "\(ledgerPrefix)/beacon")
        let h: Int64 = (o["height"] as? NSNumber)?.int64Value ?? Int64(o["height"] as? String ?? "") ?? 0
        return TenantBallot.Beacon(hash: o["hash"] as? String ?? "", height: h)
    }
    public func submitBallot(_ envelope: [String: Any]) async throws -> [String: Any] { try await obj("POST", "\(ledgerPrefix)/submit", envelope) }
    public func recoveryTarget(_ body: [String: Any]) async throws -> [String: Any] { try await obj("POST", "\(ledgerPrefix)/recovery/target", body) }
    public func cosignRecovery(_ approval: [String: Any]) async throws -> [String: Any] { try await obj("POST", "\(ledgerPrefix)/recovery/cosign", approval) }

    /// This key's ballot in the poll's public records, or nil.
    public func ownBallot(_ orgId: String, pollId: String, voterPubHex: String) async throws -> [String: Any]? {
        let votes = (try await records(orgId, pollId: pollId)["records"] as? [String: Any])?["votes"] as? [[String: Any]] ?? []
        let owner = VotingClient.ballotOwnerCommitment(publicKeyHex: voterPubHex, pollId: pollId)
        return votes.first { $0["voter_pub_key_hash"] as? String == owner }
    }
}
