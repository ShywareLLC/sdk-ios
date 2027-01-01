// TenantDevice.swift -- this phone as a registered device of one tenant, for every
// app whose manifest names it (store, chat, cam: Keybox, Theoretical, Informant,
// Scytale, Pass). The notes wallets register their own person-bound leaf
// (NotesWallet); Thumbprint's VotingClient its own. The Android twin is TenantDevice.kt.
//
//   register()   at sign-in: the phone's secret (a re-issuable credential in the
//                Keychain) and its leaf; the App Attest key bound to the leaf at the
//                enclave first (pending), then the registration, attested, through
//                the consumer's <membersBase>/dispatch. The relay admits it because
//                the binding is recorded; once the gate publishes the leaf, the key
//                is bound and every write it signs counts. So a registered phone is
//                never left unbound.
//   bodyHeaders  for every TwoListSubmitter of this tenant: an assertion over each
//                write's exact bytes with this one key (the key the registry knows).
//   pendingBrowsers / approveBrowser / denyBrowser
//                a browser of the same account asks to register its own leaf; the
//                phone shows its code and leaf, and approves with its assertion.
//
// The identity check is the config's: the sign-in's ID token by default; a Didit
// tenant passes `proof` (TenantEnrollment.deviceProof plus voter_pub_key) and `enroll`.

import Foundation

public final class TenantDevice: @unchecked Sendable {
    public struct Failure: LocalizedError {
        public let message: String
        public var errorDescription: String? { message }
    }

    public let tenant: String
    public let ledger: String
    /// The consumer's member registry mount (SDK mountMembers), e.g. https://keybox.fyi/api/members.
    public let membersBase: String
    public let provider: AppAttestProvider
    private let idToken: @Sendable () async throws -> String
    private let proof: (@Sendable () async throws -> [String: Any])?
    private let enroll: (@Sendable (_ scope: String, _ devicePubHex: String) async throws -> ScopeAttestation)?
    private let gate: TenantEnrollmentClient
    private let enclave: NotesClient.Enclave
    private let store: KeychainNoteDeviceStore
    private let session: URLSession
    /// The registration: attested, no sign-in (the enrollment carries the identity).
    private var members: TwoListSubmitter!
    /// The account's web sessions: behind the sign-in.
    private var sessions: TwoListSubmitter!

    public init(tenant: String, ledger: String = "community", apiBase: String, gateBase: String,
                idToken: @escaping @Sendable () async throws -> String,
                proof: (@Sendable () async throws -> [String: Any])? = nil,
                enroll: (@Sendable (_ scope: String, _ devicePubHex: String) async throws -> ScopeAttestation)? = nil,
                membersPrefix: String = "/api/members", ohttpKeyConfigsHex: [String]? = nil, session: URLSession = .shared) {
        let api = apiBase.hasSuffix("/") ? String(apiBase.dropLast()) : apiBase
        self.tenant = tenant; self.ledger = ledger; self.idToken = idToken; self.proof = proof; self.enroll = enroll
        self.membersBase = api + membersPrefix
        self.session = session
        self.provider = DeviceMemory.provider(ledgerBase: membersBase, session: session)
        self.gate = TenantEnrollmentClient(gateBase: gateBase, session: session, ohttpKeyConfigsHex: ohttpKeyConfigsHex)
        self.enclave = EnclaveTransport.enclave(gateBase: gateBase, configsHex: ohttpKeyConfigsHex, session: session)
        self.store = KeychainNoteDeviceStore(appId: tenant)
        self.members = try! TwoListSubmitter(ledgerBase: membersBase, core: "membership", session: session,
                                             bodyHeaders: DeviceMemory.bodyHeaders(provider))
        self.sessions = try! TwoListSubmitter(ledgerBase: membersBase, core: "membership", session: session,
                                              headers: { ["Authorization": "Bearer \(try await idToken())"] },
                                              bodyHeaders: DeviceMemory.bodyHeaders(provider))
    }

    /// Assertions for every write of this tenant (pass to TwoListSubmitter, SealedVault, Messenger, CamClient).
    public var bodyHeaders: @Sendable (Data) async throws -> [String: String] { DeviceMemory.bodyHeaders(provider) }

    private var slot: String { "\(tenant)/device" }

    /// This phone's leaf (made once; a lost secret is replaced by registering again).
    public func leaf() throws -> String { try Membership.commitment(secretHex: try store.secret(tenant: slot)) }

    private func identityProof() async throws -> [String: Any] {
        if let proof { return try await proof() }
        return ["id_token": try await idToken()]
    }

    private func get(_ path: String) async throws -> [String: Any] {
        let (data, response) = try await session.data(from: URL(string: membersBase + path)!)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        let body = ((try? JSONSerialization.jsonObject(with: data)) as? [String: Any]) ?? [:]
        guard (200..<300).contains(status) else { throw TwoListRefusal(status: status, body: body) }
        return body
    }

    /// Whether the registry lists this phone's leaf now (suspended leaves leave it).
    public func isRegistered() async throws -> Bool {
        let leaves = (try await get("/registry"))["leaves"] as? [String] ?? []
        return leaves.contains(try leaf())
    }

    /// Registers this phone once, bound first. Call at sign-in; it returns at once when registered.
    /// Throws when App Attest is unavailable (a simulator): the tenant takes no unattested phone writes.
    @discardableResult
    public func register() async throws -> String {
        let secret = try store.secret(tenant: slot)
        let c = try Membership.commitment(secretHex: secret)
        let published = "\(tenant).device.published.\(c)"
        if try await isRegistered() { UserDefaults.standard.set(true, forKey: published); return c }
        if UserDefaults.standard.bool(forKey: published) {
            throw Failure(message: "This phone is suspended. Reinstate it from Devices.")
        }
        guard provider.isSupported else { throw Failure(message: "This device can't prove it runs the app (App Attest), so it can't write here.") }
        // 1. Bound first: the enclave records the binding for this leaf (pending).
        try await DeviceMemory.bindTenant(provider: provider, ledgerBase: membersBase, ledger: ledger, tenant: tenant,
                                          commitment: c, proof: try await identityProof(), enclave: enclave, session: session)
        // 2. The registration's enrollment, by the config's identity check.
        let key = TenantEnrollment.newDeviceKey()
        let scope = try Membership.registrationScope(commitment: c, tenant: tenant)
        let enrollment: ScopeAttestation
        if let enroll { enrollment = try await enroll(scope, key.pubHex) } else {
            enrollment = try await gate.enrollWithAccount(idToken: try await idToken(), devicePubHex: key.pubHex, scope: scope, ledger: ledger)
        }
        // 3. The registration, attested by the key it publishes.
        let b = try await get("/beacon")
        guard let hash = b["hash"] as? String else { throw Failure(message: "No beacon from the ledger.") }
        let height = (b["height"] as? Int64) ?? Int64((b["height"] as? String) ?? "") ?? (b["height"] as? NSNumber)?.int64Value ?? 0
        let envelope = try Membership.registration(secretHex: secret, key: key.key, enrollment: enrollment,
                                                   beacon: TenantBallot.Beacon(hash: hash, height: height))
        _ = try await members.submit(envelope)
        return c
    }

    // MARK: - Browsers of this account

    /// Browsers signed in to this account that wait for this phone (each shows its code and leaf).
    public func pendingBrowsers() async throws -> [PendingWebSession] { try await sessions.pendingWebSessions() }

    /// Approves a waiting browser with the code it shows; the approval names its leaf.
    @discardableResult
    public func approveBrowser(_ browser: PendingWebSession, code: String) async throws -> WebSessionApproval {
        try await sessions.approveWebSession(id: browser.sessionId, code: code, commitment: browser.commitment)
    }

    public func denyBrowser(_ browser: PendingWebSession) async throws { try await sessions.denyWebSession(id: browser.sessionId) }
}
