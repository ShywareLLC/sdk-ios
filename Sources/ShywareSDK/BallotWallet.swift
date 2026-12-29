import Foundation

// The tenant poll flow on a phone for a voting tenant of the community ledger
// (the server mounts twoListRoutes core "voting" and the recovery routes):
// Vau's sealed commitments, any tenant poll. Wiring only: Didit once
// (DiditConnect), a key per poll (ScopeKeys, write-only by default), the
// enclave's attestation, and TenantBallot.vote over OrgClient's ledger routes,
// the same cast / change / recover step Big Glom uses.
//
// A phone without the poll's key (write-only, reinstalled, new) still changes
// the person's ballot: cast recovers it. recoveryRequest is the signed proof the
// tenant's server checks with its reconciling authority to answer a read of the
// person's own entry. No sign-in header goes with a ballot.

public final class BallotWallet: @unchecked Sendable {
    public let tenant: String
    public let ledger: String
    public let didit: DiditConnect
    public let keys: ScopeKeys
    public let org: OrgClient
    private let gate: TenantEnrollmentClient

    public init(tenant: String, apiBase: String, gateBase: String,
                authHeaders: @escaping @Sendable () async throws -> [String: String],
                idToken: @escaping @Sendable () async throws -> String,
                ledger: String = "community", account: String = "holder", prefix: String = "/api/ledger/voting",
                session: URLSession = .shared) {
        self.tenant = tenant
        self.ledger = ledger
        self.gate = TenantEnrollmentClient(gateBase: gateBase)
        self.didit = DiditConnect(tenant: tenant, apiBase: apiBase, gateBase: gateBase, authHeaders: authHeaders, idToken: idToken, account: account)
        self.keys = ScopeKeys(appId: tenant, storageScope: account)
        self.org = OrgClient(apiBase: apiBase, ledgerPrefix: prefix, session: session)
    }

    /// This poll's key (made on first use).
    public func key(_ pollId: String) throws -> VoterKey { try keys.keyFor(pollId) }

    /// The poll's public records ({poll, votes, voters}).
    public func records(_ pollId: String) async throws -> [String: Any] { try await org.pollRecords(pollId) }

    /// This key's live ballot, or nil.
    public func ownBallot(_ pollId: String, key: VoterKey? = nil) async throws -> [String: Any]? {
        TenantBallot.own(try await records(pollId), pollId: pollId, key: try key ?? self.key(pollId))
    }

    private func enroll(_ pollId: String) async throws -> (DiditDevice, VoterKey, ScopeAttestation) {
        guard let device = didit.device else { throw NotesWallet.Failure(message: "Verify with Didit on this phone first.") }
        let k = try key(pollId)
        let e = try await gate.attestScope(device: device, devicePubHex: k.publicKeyHex,
                                           scope: try TenantBallot.scope(tenant: tenant, pollId: pollId), ledger: ledger)
        return (device, k, e)
    }

    /// Casts, changes, or recovers the person's ballot (TenantBallot.vote). Returns it with its seal on a sealed poll.
    public func cast(_ pollId: String, choices: [String], sealed: Bool = false) async throws -> (ballot: TenantBallot.Ballot, outcome: TenantBallot.Outcome) {
        let (device, k, e) = try await enroll(pollId)
        return try await TenantBallot.vote(org: org, enclave: gate, ledger: ledger, tenant: tenant, device: device, pollId: pollId,
                                           key: k, enrollment: e, records: try await records(pollId), choices: choices, sealed: sealed)
    }

    /// The signed recovery-target body for this poll (TenantBallot.recoveryTargetRequest) with this phone's enrolled key.
    public func recoveryRequest(_ pollId: String) async throws -> [String: Any] {
        let (_, k, e) = try await enroll(pollId)
        return try TenantBallot.recoveryTargetRequest(tenant: tenant, pollId: pollId, key: k, enrollment: e)
    }

    /// Waits (up to `timeout` seconds) until the ballot is in the public records; false if it never appears.
    public func released(_ pollId: String, ballotId: String, timeout: TimeInterval = 120) async throws -> Bool {
        try await TenantBallot.released(ballotId, timeout: timeout) { try await self.records(pollId) }
    }
}
