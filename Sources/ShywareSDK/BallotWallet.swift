// BallotWallet.swift -- the one ballot flow on a phone for a voting tenant of
// the community ledger (the server mounts twoListRoutes core "voting"): Big
// Glom's proposals, Vau's sealed commitments, any tenant poll. The app declares
// only its tenant, its server and its own copy. The Android twin is BallotWallet.kt.
//
//   1. didit: Didit once on this phone (DiditConnect).
//   2. cast: a key for this poll (ScopeKeys, write-only by default), the
//      enclave attests it for "<tenant>/voting/<poll>", the phone signs and
//      sends the ballot through the one submitter. A second cast from the same
//      key changes the live ballot. A sealed poll's ballot carries only its
//      commitment; the result keeps the choice and salt.
//   3. released: waits until the admission gate has published it.
//   4. ownBallot: this key's live ballot in the poll's public records.
// No sign-in header goes with a ballot: the enclave's attestation authorizes
// it, and a session would tie an account to it.

import CryptoKit
import Foundation

public final class BallotWallet: @unchecked Sendable {
    public let tenant: String
    public let ledger: String
    public let didit: DiditConnect
    public let keys: ScopeKeys
    public let submitter: TwoListSubmitter
    private let root: String
    private let gate: TenantEnrollmentClient
    private let session: URLSession

    public init(tenant: String, apiBase: String, gateBase: String,
                authHeaders: @escaping @Sendable () async throws -> [String: String],
                idToken: @escaping @Sendable () async throws -> String,
                ledger: String = "community", account: String = "holder", prefix: String = "/api/ledger/voting",
                session: URLSession = .shared) {
        let api = apiBase.hasSuffix("/") ? String(apiBase.dropLast()) : apiBase
        self.tenant = tenant
        self.ledger = ledger
        self.root = api + prefix
        self.session = session
        self.gate = TenantEnrollmentClient(gateBase: gateBase)
        self.didit = DiditConnect(tenant: tenant, apiBase: api, gateBase: gateBase, authHeaders: authHeaders, idToken: idToken, account: account)
        self.keys = ScopeKeys(appId: tenant, storageScope: account)
        // "voting" is a valid core, so this cannot throw.
        self.submitter = try! TwoListSubmitter(ledgerBase: api + prefix, core: "voting", session: session)
    }

    /// This poll's key (made on first use).
    public func key(_ pollId: String) throws -> VoterKey { try keys.keyFor(pollId) }

    /// sha256("partition-migration-auth:" + key + ":" + poll): how the ledger names a ballot's key.
    public static func ownerHash(publicKeyHex: String, pollId: String) -> String {
        SHA256.hash(data: Data("partition-migration-auth:\(publicKeyHex):\(pollId)".utf8)).map { String(format: "%02x", $0) }.joined()
    }

    public func beacon() async throws -> TenantBallot.Beacon {
        let b = try await submitter.beacon()
        guard let hash = b["hash"] as? String else { throw NotesWallet.Failure(message: "No beacon") }
        let height = (b["height"] as? NSNumber)?.int64Value ?? Int64(b["height"] as? String ?? "") ?? 0
        return TenantBallot.Beacon(hash: hash, height: height)
    }

    /// The poll's public records ({poll, votes, voters}).
    public func records(_ pollId: String) async throws -> [String: Any] {
        let id = pollId.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed.subtracting(CharacterSet(charactersIn: "/"))) ?? pollId
        guard let url = URL(string: "\(root)/records/\(id)") else { throw NotesWallet.Failure(message: "Invalid poll") }
        let (data, response) = try await session.data(from: url)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        if status == 404 { return ["votes": [Any](), "voters": [Any]()] }
        let body = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        guard (200..<300).contains(status) else { throw NotesWallet.Failure(message: body["error"] as? String ?? "HTTP \(status)") }
        if let text = body["records"] as? String, let inner = try? JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any] { return inner }
        return body
    }

    private func live(_ records: [String: Any]) -> [[String: Any]] {
        (records["votes"] as? [[String: Any]] ?? []).filter { !($0["superseded"] as? Bool ?? false) }
    }

    /// This key's live ballot, or nil.
    public func ownBallot(_ pollId: String, key: VoterKey? = nil) async throws -> [String: Any]? {
        let k = try key ?? self.key(pollId)
        let owner = Self.ownerHash(publicKeyHex: k.publicKeyHex, pollId: pollId)
        return live(try await records(pollId)).first { $0["voter_pub_key_hash"] as? String == owner }
    }

    /// Casts, or changes this key's live ballot. Returns the ballot (with its seal on a sealed poll).
    public func cast(_ pollId: String, choices: [String], sealed: Bool = false) async throws -> TenantBallot.Ballot {
        guard let device = didit.device else { throw NotesWallet.Failure(message: "Verify with Didit on this phone first.") }
        let k = try key(pollId)
        let enrollment = try await gate.attestScope(device: device, devicePubHex: k.publicKeyHex,
                                                    scope: try TenantBallot.scope(tenant: tenant, pollId: pollId), ledger: ledger)
        let b = try await beacon()
        let ballot: TenantBallot.Ballot
        if let old = try await ownBallot(pollId, key: k)?["ballot_id"] as? String, !old.isEmpty {
            ballot = try TenantBallot.change(pollId: pollId, key: k, enrollment: enrollment, beacon: b, choices: choices, oldSubmissionId: old, sealed: sealed)
        } else {
            ballot = try TenantBallot.cast(pollId: pollId, key: k, enrollment: enrollment, beacon: b, choices: choices, sealed: sealed)
        }
        _ = try await submitter.submit(ballot.envelope)
        return ballot
    }

    /// Waits (up to `timeout` seconds) until the ballot is in the public records; false if it never appears.
    public func released(_ pollId: String, ballotId: String, timeout: TimeInterval = 120) async throws -> Bool {
        let end = Date().addingTimeInterval(timeout)
        while Date() < end {
            if live(try await records(pollId)).contains(where: { $0["ballot_id"] as? String == ballotId }) { return true }
            try await Task.sleep(nanoseconds: 4_000_000_000)
        }
        return false
    }
}
