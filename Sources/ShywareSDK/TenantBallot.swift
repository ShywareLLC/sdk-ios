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
    /// What a sealed ballot must keep with its poll key to reveal it once the poll is paused.
    public struct Sealed: Sendable, Equatable, Codable {
        public let choices: [String]; public let salt: String; public let commitment: String
        public init(choices: [String], salt: String, commitment: String) { self.choices = choices; self.salt = salt; self.commitment = commitment }
    }
    public struct Ballot: @unchecked Sendable {
        public let envelope: [String: Any]; public let submissionId: String; public let sealed: Sealed?
        public init(envelope: [String: Any], submissionId: String, sealed: Sealed? = nil) { self.envelope = envelope; self.submissionId = submissionId; self.sealed = sealed }
    }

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
    public static func pubHex(_ key: VoterKey) -> String { hex(key.publicKey.rawRepresentation) }

    // msg: the device message the poll key signs.
    private static func base(pollId: String, key: VoterKey, enrollment: ScopeAttestation, beacon: Beacon, msg: Data) throws -> [String: Any] {
        let sig = try key.signature(for: msg)
        var d: [String: Any] = [
            "scoping_id": pollId, "voter_pub_key": pubHex(key), "identity_hash": enrollment.identityHash,
            "idv_attestation_sig": enrollment.signatureHex, "beacon_block_hash": beacon.hash.lowercased(),
            "beacon_block_height": beacon.height, "voter_sig": sig.base64EncodedString(),
        ]
        if let w = enrollment.weight { d["weight"] = w }
        return d
    }

    // A sealed poll's commitment and salt for these choices (none for a withdrawal).
    private static func seal(pollId: String, choices: [String]) -> Sealed? {
        guard !choices.isEmpty else { return nil }
        let salt = nonce()
        return Sealed(choices: choices, salt: salt, commitment: BallotSigMessage.sealedCommitment(pollId: pollId, choices: choices, saltHex: salt))
    }

    /// A new ballot (type 2). sealed: the poll is sealed; the envelope carries
    /// only the commitment, and the result's `sealed` must be kept with the
    /// poll's key to `reveal` the ballot once the poll is paused.
    /// membership: on a zk poll, the member's secret and the registry's
    /// leaves (and root); the cast proves membership for this key and nonce.
    public static func cast(pollId: String, key: VoterKey, enrollment: ScopeAttestation, beacon: Beacon, choices: [String],
                            sealed: Bool = false, membership: (secretHex: String, leaves: [String], root: String?)? = nil) throws -> Ballot {
        guard !choices.isEmpty else { throw EnrollmentRefusal(status: 0, code: nil, message: "choices are required") }
        let n = nonce()
        let s = sealed ? seal(pollId: pollId, choices: choices) : nil
        let msg = s.map { BallotSigMessage.sealed(update: false, nonce: n, pollId: pollId, commitment: $0.commitment) }
            ?? BallotSigMessage.cast(nonce: n, pollId: pollId, choices: choices)
        var d = try base(pollId: pollId, key: key, enrollment: enrollment, beacon: beacon, msg: msg)
        d["submission_nonce"] = n; d["choices"] = sealed ? [String]() : choices
        if let s { d["commitment"] = s.commitment }
        if let m = membership {
            d["membership"] = try Membership.prove(secretHex: m.secretHex, leaves: m.leaves, expectedRoot: m.root, pollId: pollId, voterPubHex: pubHex(key), nonceHex: n).json
        }
        return Ballot(envelope: ["type": 2, "data": d], submissionId: submissionId(beaconHashHex: beacon.hash.lowercased(), nonceHex: n), sealed: s)
    }

    /// An update (type 6) of oldSubmissionId; empty choices withdraw. recoveryAuthorization: the enclave's identity approval and the RA's co-signature, after an erase.
    public static func change(pollId: String, key: VoterKey, enrollment: ScopeAttestation, beacon: Beacon, choices: [String],
                              oldSubmissionId: String, recoveryAuthorization: [String: Any]? = nil, sealed: Bool = false) throws -> Ballot {
        let n = nonce()
        let s = sealed ? seal(pollId: pollId, choices: choices) : nil
        let msg = s.map { BallotSigMessage.sealed(update: true, nonce: n, pollId: pollId, commitment: $0.commitment) }
            ?? BallotSigMessage.update(nonce: n, pollId: pollId, choices: sealed ? [] : choices)
        var d = try base(pollId: pollId, key: key, enrollment: enrollment, beacon: beacon, msg: msg)
        d["old_submission_id"] = oldSubmissionId; d["new_submission_nonce"] = n; d["new_choices"] = sealed ? [String]() : choices
        if let s { d["commitment"] = s.commitment }
        if let recoveryAuthorization { d["recovery_authorization"] = recoveryAuthorization }
        return Ballot(envelope: ["type": 6, "data": d], submissionId: submissionId(beaconHashHex: beacon.hash.lowercased(), nonceHex: n), sealed: s)
    }

    /// Reveals a sealed ballot while its poll is paused (type 8), with the key,
    /// choices and salt the cast kept. The ballot keeps its id; the beacon and
    /// nonce only satisfy the queue's envelope shape.
    public static func reveal(pollId: String, key: VoterKey, beacon: Beacon, ballotId: String, sealed: Sealed) throws -> Ballot {
        let hex32 = "^[0-9a-f]{64}$"
        guard ballotId.range(of: hex32, options: .regularExpression) != nil, sealed.salt.range(of: hex32, options: .regularExpression) != nil,
              !sealed.choices.isEmpty
        else { throw EnrollmentRefusal(status: 0, code: nil, message: "a reveal needs the ballot id, its choices and its salt") }
        let sig = try key.signature(for: BallotSigMessage.reveal(ballotId: ballotId, pollId: pollId, choices: sealed.choices, saltHex: sealed.salt))
        let d: [String: Any] = [
            "scoping_id": pollId, "old_submission_id": ballotId, "choices": sealed.choices, "salt": sealed.salt,
            "voter_pub_key": pubHex(key), "voter_sig": sig.base64EncodedString(), "submission_nonce": nonce(),
            "beacon_block_hash": beacon.hash.lowercased(), "beacon_block_height": beacon.height,
        ]
        return Ballot(envelope: ["type": 8, "data": d], submissionId: ballotId)
    }

    /// The signed body for the server's POST <ledger>/recovery/target.
    public static func recoveryTargetRequest(tenant: String, pollId: String, key: VoterKey, enrollment: ScopeAttestation,
                                             now: Int64 = Int64(Date().timeIntervalSince1970)) throws -> [String: Any] {
        let sig = try key.signature(for: Data(recoveryTargetMessage(scope: try scope(tenant: tenant, pollId: pollId), identityHash: enrollment.identityHash, timestamp: now).utf8))
        var b: [String: Any] = ["poll_id": pollId, "identity_hash": enrollment.identityHash, "voter_pub_key": pubHex(key),
                                "idv_attestation_sig": enrollment.signatureHex, "timestamp": now, "device_sig": sig.base64EncodedString()]
        if let w = enrollment.weight { b["weight"] = w }
        return b
    }

    /// After an erase: changes the person's ballot with this poll's new key (enrollment is the new key's).
    public static func recoverAndChange(org: OrgClient, enclave: TenantEnrollmentClient, ledger: String, tenant: String, device: DiditDevice,
                                        pollId: String, key: VoterKey, enrollment: ScopeAttestation, choices: [String],
                                        sealed: Bool = false) async throws -> Ballot {
        let target = try await org.recoveryTarget(try recoveryTargetRequest(tenant: tenant, pollId: pollId, key: key, enrollment: enrollment))
        guard let old = target["old_submission_id"] as? String else { throw EnrollmentRefusal(status: 0, code: "no_ballot", message: "No ballot of yours to change on this proposal") }
        // sealed: the ballot recommits under the new key, which then owns it; keep the result's `sealed` to reveal it.
        let draft = try change(pollId: pollId, key: key, enrollment: enrollment, beacon: try await org.beacon(), choices: choices, oldSubmissionId: old, sealed: sealed)
        var d = draft.envelope["data"] as! [String: Any]
        var request: [String: Any] = [
            "scoping_id": pollId, "identity_hash": enrollment.identityHash, "old_submission_id": old, "voter_pub_key": pubHex(key),
            "new_submission_nonce": d["new_submission_nonce"] as! String, "new_choices": d["new_choices"] as? [String] ?? [],
        ]
        if let commitment = d["commitment"] as? String { request["commitment"] = commitment }
        let approval = try await enclave.authorizeRecovery(ledger: ledger, tenant: tenant, device: device, data: request)
        var auth = approval
        let co = try await org.cosignRecovery(approval)
        auth["reconciliation_signature"] = co["reconciliation_signature"]
        if let chain = co["chain_reconciliation_signature"] { auth["chain_reconciliation_signature"] = chain }
        d["recovery_authorization"] = auth
        let envelope: [String: Any] = ["type": 6, "data": d]
        _ = try await org.submitBallot(envelope)
        return Ballot(envelope: envelope, submissionId: draft.submissionId, sealed: draft.sealed)
    }

    public enum Outcome: Sendable { case cast, changed, recovered }

    /// The poll's live ballots (a change leaves the old one superseded).
    public static func live(_ records: [String: Any]) -> [[String: Any]] {
        (records["votes"] as? [[String: Any]] ?? []).filter { !($0["superseded"] as? Bool ?? false) }
    }

    /// This key's live ballot in the poll's records, or nil.
    public static func own(_ records: [String: Any], pollId: String, key: VoterKey) -> [String: Any]? {
        let owner = VotingClient.ballotOwnerCommitment(publicKeyHex: pubHex(key), pollId: pollId)
        return live(records).first { $0["voter_pub_key_hash"] as? String == owner }
    }

    /// The one vote step for every tenant poll: changes the ballot this key owns,
    /// recovers the person's ballot when another key cast it (an erased or
    /// write-only phone: the enclave approves, the reconciling authority
    /// co-signs), or casts a first ballot. records are the poll's public records.
    public static func vote(org: OrgClient, enclave: TenantEnrollmentClient, ledger: String, tenant: String, device: DiditDevice,
                            pollId: String, key: VoterKey, enrollment: ScopeAttestation, records: [String: Any], choices: [String],
                            sealed: Bool = false) async throws -> (ballot: Ballot, outcome: Outcome) {
        let voters = records["voters"] as? [[String: Any]] ?? []
        if let old = own(records, pollId: pollId, key: key)?["ballot_id"] as? String, !old.isEmpty {
            let b = try change(pollId: pollId, key: key, enrollment: enrollment, beacon: try await org.beacon(), choices: choices, oldSubmissionId: old, sealed: sealed)
            _ = try await org.submitBallot(b.envelope)
            return (b, .changed)
        }
        if voters.contains(where: { $0["identity_hash"] as? String == enrollment.identityHash }) {
            let b = try await recoverAndChange(org: org, enclave: enclave, ledger: ledger, tenant: tenant, device: device,
                                               pollId: pollId, key: key, enrollment: enrollment, choices: choices, sealed: sealed)
            return (b, .recovered)
        }
        let b = try cast(pollId: pollId, key: key, enrollment: enrollment, beacon: try await org.beacon(), choices: choices, sealed: sealed)
        _ = try await org.submitBallot(b.envelope)
        return (b, .cast)
    }

    /// Waits (up to `timeout` seconds) until ballotId is live in records(); false if it never appears.
    public static func released(_ ballotId: String, timeout: TimeInterval = 120, interval: TimeInterval = 4,
                                records: () async throws -> [String: Any]) async throws -> Bool {
        let end = Date().addingTimeInterval(timeout)
        while true {
            if live(try await records()).contains(where: { $0["ballot_id"] as? String == ballotId }) { return true }
            if Date().addingTimeInterval(interval) > end { return false }
            try await Task.sleep(nanoseconds: UInt64(interval * 1_000_000_000))
        }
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
    /// Ballots go out through the one submitter: a dispatch of kind "voting".
    public let submitter: TwoListSubmitter

    /// - Parameters:
    ///   - apiBase: e.g. https://quorum.bigglom.com
    ///   - headers: the sign-in header, fetched per request
    ///   - writeOnly: true sends the write-only posture header with each ballot
    public init(apiBase: String, prefix: String = "/api/orgs", ledgerPrefix: String = "/api/ledger/voting", session: URLSession = .shared,
                headers: @escaping @Sendable () async throws -> [String: String] = { [:] },
                writeOnly: @escaping @Sendable () async -> Bool = { false }) {
        self.base = apiBase.hasSuffix("/") ? String(apiBase.dropLast()) : apiBase
        self.prefix = prefix; self.ledgerPrefix = ledgerPrefix; self.session = session; self.headers = headers
        // "voting" is a valid core, so this cannot throw.
        self.submitter = try! TwoListSubmitter(ledgerBase: self.base + ledgerPrefix, core: "voting", session: session, headers: headers, writeOnly: writeOnly)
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
    public func submitBallot(_ envelope: [String: Any]) async throws -> [String: Any] {
        do { return try await submitter.submit(envelope) }
        catch let e as TwoListRefusal { throw EnrollmentRefusal(status: e.status, code: e.code, message: e.message) }
    }
    public func recoveryTarget(_ body: [String: Any]) async throws -> [String: Any] { try await obj("POST", "\(ledgerPrefix)/recovery/target", body) }
    public func cosignRecovery(_ approval: [String: Any]) async throws -> [String: Any] { try await obj("POST", "\(ledgerPrefix)/recovery/cosign", approval) }

    /// A poll's public records from the ledger routes (twoListRoutes core "voting"); none yet is empty.
    public func pollRecords(_ pollId: String) async throws -> [String: Any] {
        let out: [String: Any]
        do { out = try await obj("GET", "\(ledgerPrefix)/records/\(id(pollId))") }
        catch let e as EnrollmentRefusal where e.status == 404 { return ["votes": [Any](), "voters": [Any]()] }
        if let text = out["records"] as? String, let inner = try? JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any] { return inner }
        return out
    }

    /// This key's ballot in the poll's public records, or nil.
    public func ownBallot(_ orgId: String, pollId: String, voterPubHex: String) async throws -> [String: Any]? {
        let votes = (try await records(orgId, pollId: pollId)["records"] as? [String: Any])?["votes"] as? [[String: Any]] ?? []
        let owner = VotingClient.ballotOwnerCommitment(publicKeyHex: voterPubHex, pollId: pollId)
        return votes.first { $0["voter_pub_key_hash"] as? String == owner }
    }
}
