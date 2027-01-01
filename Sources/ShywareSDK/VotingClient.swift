import CryptoKit
import Foundation
import Security

// MARK: - Result types

public struct BallotResult: Sendable {
    public let ballotId: String
    public let ballotNonce: String
    public let identityHash: String
    public let txJson: String
    /// Required to ever recompute ballotId again (verifyReceipt, or a future
    /// buildBallotUpdate call) -- ballotId is SHA-256(beacon||nonce), not
    /// SHA-256(nonce) alone, so the beacon used for THIS submission has to
    /// be persisted alongside the nonce. See deriveSubmissionIdHex.
    public let beaconBlockHash: String
    public init(ballotId: String, ballotNonce: String, identityHash: String, txJson: String, beaconBlockHash: String) {
        self.ballotId = ballotId
        self.ballotNonce = ballotNonce
        self.identityHash = identityHash
        self.txJson = txJson
        self.beaconBlockHash = beaconBlockHash
    }

}

public struct ReceiptVerification: Sendable {
    public let verified: Bool
    public let ballotId: String
    public let matchedChoice: String?
}

// MARK: - Manifest validation
// Mirrors assertVotingManifest in votingClient.js

public func assertVotingManifest(_ config: ShyConfig) throws {
    guard config.contractVersion == "shyvoting-v1" else {
        throw ShywareError.invalidManifest("contract_version must be shyvoting-v1")
    }
    guard config.anonLayer.blackBoxRequired else {
        throw ShywareError.invalidManifest("anon_layer.black_box_required must be true")
    }
    let required: Set<String> = ["poll_read", "ballot_build", "ballot_submit", "receipt_verify"]
    for flow in required where !config.anonLayer.requiredFlows.contains(flow) {
        throw ShywareError.invalidManifest("Missing required flow: \(flow)")
    }
    guard config.identity.provider != "none" else {
        throw ShywareError.invalidManifest("A real identity provider is required")
    }
}

// MARK: - Posture override

/// Response from the deployment's optional `deployment.posture_endpoint`.
/// The operator (reconciling authority / admin) writes this server-side;
/// all clients read it on init. Acts as a global kill switch or open switch.
public struct PostureOverride: Decodable, Sendable {
    /// `"write_only"` | `"recoverable"` | `nil` (no active override — use manifest default)
    public let posture: String?
    /// `"operator"` — informational, for UI labeling.
    public let source: String?
}

// MARK: - Client

/// A closure that, given raw request body data, returns the value to send verbatim
/// as the `X-Attest-Token` header (UTF-8-encoded). Takes `requestData` (typically
/// the POST body or URL bytes for GET requests).
///
/// For App Attest, the real server's verifier (ShywareLLC/core
/// `services/attest/verifier.go` `AppAttestVerifier.Verify`) expects the token in
/// the form `"<keyID>:<assertionBase64>:<requestHashHex>"` — see
/// `AppAttestProvider.attestToken(requestData:)`, which builds exactly this string.
public typealias ShyAssertionProvider = (Data) async throws -> Data

/// Supplies a fresh Firebase ID token on demand (e.g.
/// `{ try await Auth.auth().currentUser?.getIDToken() }`). Independent of
/// `ShyAssertionProvider`/`api.auth_scheme` -- see the doc comment on
/// `firebaseIDTokenProvider` in `VotingClient.from` for why these are two
/// separate, stackable server-side gates rather than alternative "auth
/// schemes", despite `api.auth_scheme` suggesting a single choice.
public typealias ShyFirebaseIDTokenProvider = () async throws -> String?

public actor VotingClient {
    public nonisolated let manifest: ShyConfig
    private var signals: RuntimeSignals
    private let receiptStore: KeychainReceiptStore
    private let voterKeyStore: KeychainVoterKeyStore
    private var relaySubmitterCache: TwoListSubmitter?
    private let session: URLSession
    private let assertionProvider: ShyAssertionProvider?
    private let firebaseIDTokenProvider: ShyFirebaseIDTokenProvider?
    private let enclaveClient: EnclaveAttestationClient?
    private var voteRecoverySessions: [String: String] = [:]
    /// The relay's latest presence challenge and restricted regions, carried in
    /// responses this client already receives (cover traffic, posture, ballots).
    private var presenceChallenge: String?
    private var restrictedRegions: [String] = []
    /// Assesses this device (DevicePresence.assess by default); the Bool says
    /// whether it may prompt for location (only for an explicit recovery).
    private var devicePresenceProvider: @Sendable ([String], Bool) async -> DevicePresenceVerdict = { regions, prompt in
        await DevicePresence.assess(restrictedRegions: regions, allowPrompt: prompt)
    }
    private var sessionReceipts: [String: BallotReceipt] = [:]
    /// This account's poll keys: the shared ScopeKeys (core "voting").
    private let scopeKeys: ScopeKeys

    /// Operator-pushed posture. Fetched from `deployment.posture_endpoint` on init.
    /// Wins over user preference, runtime fallbacks, and manifest default.
    private var operatorPosture: String?

    /// User's local posture preference. Wins over runtime fallbacks and manifest
    /// default, but loses to operator override. Stored in UserDefaults per app ID.
    /// Nil means "follow the system" (operator + fallbacks decide).
    private var userPostureKey: String { "shyware.\(manifest.app.id).userPosture" }
    public var userPosturePreference: String? {
        get { UserDefaults.standard.string(forKey: userPostureKey) }
    }

    /// Create a client from a validated shyconfig.
    /// - Parameter assertionProvider: Required when `api.auth_scheme == "app_attest"`.
    ///   The closure receives raw request data and must return assertion bytes.
    ///   Use `AppAttestProvider.assert(requestData:)` or wrap your own `AppAttestService`.
    /// - Parameter firebaseIDTokenProvider: Pass when the relay is deployed with
    ///   `--firebase-creds`, which wraps *every* POST route (including `/ballots`)
    ///   in an unconditional Firebase-JWT check (`middleware.FirebaseAuth.OnWrites`
    ///   in `ShywareLLC/core`) regardless of `api.auth_scheme`. This is a separate,
    ///   stackable server-side gate from the device-attestation check inside
    ///   `submitBallot` itself (`s.attester`, controlled by whether the relay was
    ///   given `--ios-app-attest-team-id`) -- `api.auth_scheme` only describes which
    ///   *device*-attestation mechanism this client uses, not whether the relay's
    ///   outer Firebase gate is active, so don't assume setting `auth_scheme:
    ///   "app_attest"` means this provider is unnecessary. Found live 2026-10-03:
    ///   a deployment with `auth_scheme: "app_attest"` and device-attestation
    ///   enforcement intentionally still off (no `--ios-app-attest-team-id`) had
    ///   every real `castBallot` call 401 at this exact gate, because nothing set
    ///   this header -- `app_attest`'s own `assertionProvider` only ever sets
    ///   `X-Attest-Token`, never `Authorization`. Required for a deployment outside
    ///   a sanctioned/coercion-resistant jurisdiction, where attestation enforcement
    ///   is reserved for that posture rather than used as this deployment's write
    ///   gate; not a privacy regression for canonical state (which stays exactly as
    ///   unlinkable either way) -- it does expose "this Firebase UID submitted to
    ///   this poll at this time" to the relay's own request log, an accepted
    ///   tradeoff for this deployment, not a change to what's ever written on-chain.
    public static func from(
        _ shyconfig: ShyConfig,
        assertionProvider: ShyAssertionProvider? = nil,
        firebaseIDTokenProvider: ShyFirebaseIDTokenProvider? = nil,
        storageScope: String? = nil,
        session: URLSession = .shared
    ) throws -> VotingClient {
        try assertVotingManifest(shyconfig)
        return VotingClient(manifest: shyconfig, assertionProvider: assertionProvider, firebaseIDTokenProvider: firebaseIDTokenProvider, storageScope: storageScope, session: session)
    }

    private init(manifest: ShyConfig, assertionProvider: ShyAssertionProvider?, firebaseIDTokenProvider: ShyFirebaseIDTokenProvider?, storageScope: String?, session: URLSession) {
        self.manifest = manifest
        self.signals = .untrusted
        self.receiptStore = KeychainReceiptStore(appId: manifest.app.id, storageScope: storageScope)
        // Earlier releases kept ballot receipts in the Keychain; erase them.
        self.receiptStore.deleteAll()
        self.voterKeyStore = KeychainVoterKeyStore(appId: manifest.app.id, storageScope: storageScope)
        let persist = manifest.receipts.localKeyPersistence
        self.scopeKeys = ScopeKeys(appId: manifest.app.id, storageScope: storageScope, core: "voting", persistByDefault: { persist })
        self.session = session
        self.assertionProvider = assertionProvider
        self.firebaseIDTokenProvider = firebaseIDTokenProvider
        // Deployment-specific: each Shyware consumer configures its own
        // attestation-service endpoint in its own shyconfig. `enclaveClient`
        // is nil (and buildBallot's Didit-attestation path is unavailable)
        // for deployments that haven't configured one, rather than silently
        // falling back to any hardcoded default.
        if let baseURL = manifest.identity.attestationServiceBaseURL {
            let pinnedHost = URL(string: baseURL)?.host
            self.enclaveClient = EnclaveAttestationClient(
                baseURL: baseURL,
                pinnedHost: pinnedHost,
                pinnedSPKISHA256Base64: manifest.identity.attestationServiceTLSPinSHA256Base64,
                ohttpKeyConfigHex: manifest.identity.attestationServiceOHTTPKeyConfigHex,
                ohttpKeyConfigsHex: manifest.identity.attestationServiceOHTTPKeyConfigsHex
            )
        } else {
            self.enclaveClient = nil
        }
    }

    /// Start on authenticated foreground session entry, independently of a vote.
    /// Stop on background/sign-out. iOS cannot promise continuous background traffic.
    public func startCoverTraffic() async throws {
        guard manifest.deployment.submissionDispatch == "cover_traffic" else { return }
        try await relaySubmitter().startCoverTraffic(ratePerMinute: manifest.deployment.coverTrafficRate ?? 10)
    }

    public func stopCoverTraffic() async {
        await relaySubmitterCache?.stopCoverTraffic()
    }

    /// The one submitter (TwoListSubmitter) with the relay's two kinds: every dispatch (real or decoy)
    /// carries this device's App Attest assertion over its exact padded envelope, the sign-in bearer
    /// and the posture; replies hand back the presence challenge. Without cover traffic in the
    /// manifest, writes go plain to the kind's path.
    private func relaySubmitter() throws -> TwoListSubmitter {
        if let relaySubmitterCache { return relaySubmitterCache }
        let submitBase = manifest.api.submitBaseURL ?? manifest.api.baseURL
        let attest = manifest.api.requiresAuth && manifest.api.authScheme == "app_attest" ? assertionProvider : nil
        let bearer = firebaseIDTokenProvider
        let submitter = try TwoListSubmitter(
            ledgerBase: submitBase, core: "cast", session: session,
            headers: { (try await bearer?()).map { ["Authorization": "Bearer \($0)"] } ?? [:] },
            writeOnly: { [weak self] in await self?.effectivePosture().writeOnly ?? true },
            dispatch: manifest.deployment.submissionDispatch == "cover_traffic",
            paths: ["cast": "/ballots", "update": "/ballots/update"],
            bodyHeaders: { body in
                guard let attest, let token = try? await attest(body) else { return [:] }
                return ["X-Attest-Token": String(decoding: token, as: UTF8.self), "X-Attest-Platform": "ios"]
            },
            onReply: { [weak self] reply in await self?.applyRecoveryLocation(reply) })
        relaySubmitterCache = submitter
        return submitter
    }

    private func applyRecoveryLocation(_ response: [String: Any]) {
        if response["location_assessed"] != nil || response["recovery_location_allowed"] != nil {
            signals.network.hostile = !(response["location_assessed"] as? Bool == true && response["recovery_location_allowed"] as? Bool == true)
        }
        if let challenge = response["presence_challenge"] as? String {
            presenceChallenge = challenge.isEmpty ? nil : challenge
        }
        if let regions = response["restricted_regions"] as? [String] {
            restrictedRegions = regions
        }
    }

    /// Replaces the device presence assessment (tests, or an app's own).
    public func setDevicePresenceProvider(_ provider: @escaping @Sendable ([String], Bool) async -> DevicePresenceVerdict) {
        devicePresenceProvider = provider
    }

    /// The `device_presence` verdict for a recovery request, assessed now.
    /// Throws, and nothing is sent, when this device is tunnelling, can't
    /// place itself, or is inside a restricted region (DevicePresence.swift).
    private func devicePresenceBody(allowPrompt: Bool) async throws -> [String: Any] {
        if presenceChallenge == nil { await fetchOperatorPosture() }
        guard let challenge = presenceChallenge else { throw DevicePresenceRefusal.unassessedNetwork }
        let verdict = await devicePresenceProvider(restrictedRegions, allowPrompt)
        if verdict.vpnActive { throw DevicePresenceRefusal.vpnActive }
        if !verdict.locationKnown { throw DevicePresenceRefusal.locationUnknown }
        if verdict.inRestrictedRegion { throw DevicePresenceRefusal.restrictedRegion }
        return verdict.body(challenge: challenge)
    }

    // MARK: - Posture

    public func currentRuntimeSignals() -> RuntimeSignals { signals }

    public func setRuntimeSignals(_ s: RuntimeSignals) {
        signals = s
    }

    /// Fetches the operator-pushed posture from `deployment.posture_endpoint` if configured.
    /// Call after `setRuntimeSignals` during initialization. Silently no-ops if no endpoint.
    public func fetchOperatorPosture() async {
        guard let path = manifest.deployment.postureEndpoint else { return }
        let base = manifest.api.baseURL.hasSuffix("/")
            ? String(manifest.api.baseURL.dropLast()) : manifest.api.baseURL
        guard let url = URL(string: base + path) else { return }
        var req = URLRequest(url: url)
        try? await injectAuth(&req, requestData: Data(url.absoluteString.utf8))
        guard let (data, _) = try? await session.data(for: req),
              let override = try? JSONDecoder().decode(PostureOverride.self, from: data)
        else { return }
        if let fields = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            applyRecoveryLocation(fields)
        }
        operatorPosture = override.posture
    }

    /// User opts into a specific posture locally. Pass `nil` to revert to system default.
    /// Only takes effect when `deployment.allow_user_posture_override` is true.
    public func setUserPosture(_ posture: String?) {
        guard manifest.deployment.allowUserPostureOverride else { return }
        UserDefaults.standard.set(posture, forKey: userPostureKey)
    }

    /// Resolves posture with full precedence stack:
    ///   runtime safety fallbacks > operator override > user preference > manifest default
    public func effectivePosture() -> PostureResult {
        // Start from manifest + runtime signals
        var result = resolveEffectivePosture(manifest: manifest, signals: signals)

        // User preference applies only in non-hostile contexts (no active fallback reasons
        // from device/network signals). A hostile-environment client cannot opt into
        // recoverable posture — only into write-only (which the fallbacks already enforce).
        let signalFallbackActive = result.fallbackReasons.contains(where: {
            $0 == "untrusted_device_attestation" || $0 == "missing_play_integrity" || $0 == "hostile_network"
        })
        if let userPref = UserDefaults.standard.string(forKey: userPostureKey),
           manifest.deployment.allowUserPostureOverride,
           operatorPosture == nil,
           !signalFallbackActive || userPref == "write_only" {
            let isWriteOnly = userPref == "write_only"
            result = PostureResult(
                configuredPosture: result.configuredPosture,
                effectivePosture: isWriteOnly ? "write_only" : "recoverable",
                fallbackActive: isWriteOnly,
                fallbackReasons: isWriteOnly ? ["user_preference"] : []
            )
        }

        // Operators may restrict retention, but cannot relax active safety fallbacks.
        if let op = operatorPosture, !signalFallbackActive || op == "write_only" {
            result = PostureResult(
                configuredPosture: result.configuredPosture,
                effectivePosture: op,
                fallbackActive: op == "write_only",
                fallbackReasons: op == "write_only" ? ["operator_override"] : []
            )
        }

        return result
    }

    /// Erases the caller's off-chain recovery index and encrypted recovery secret.
    /// This requires server-verified Firebase authentication and leaves canonical records intact.
    public func deleteRecoveryData() async throws {
        let _: [String: Bool] = try await post("/recovery/delete", body: [String: String]())
    }

    // MARK: - Read
    //
    // Routes below match the real Go server exactly — see
    // ShywareLLC/core api/server/router.go `Router()`:
    //   GET  /polls
    //   GET  /polls/{poll_id}
    //   GET  /polls/{poll_id}/tally
    //   GET  /polls/{poll_id}/votes

    // MARK: - Vote shares (GrantStore; the enclave vouches for the item signer)

    /// The enclave's statement that `signerPubHex` -- a grant store item's signer, derived from the
    /// account's owner key (split key plus passkey part; GrantStore.signerPublicKeyHex) -- is
    /// `userId`'s, after it re-checked this phone's Didit credential. It goes with the item
    /// (GrantStore.publish(vouch:)); the server keeps it and checks it on every look. Nothing is
    /// kept here: the vote-share key earlier builds stored in the Keychain is deleted.
    public func vouchGrantSigner(userId: String, signerPubHex: String) async throws -> String {
        guard let enclaveClient else {
            throw ShywareError.invalidInput("This deployment has no attestation service configured")
        }
        guard let device = deviceSecret(for: userId) else {
            throw ShywareError.invalidInput("This device isn't enrolled; verify your identity on it first")
        }
        voterKeyStore.deleteKey(forPollId: KeychainVoterKeyStore.voteShareGrantAccount)
        return try await enclaveClient.attestVoteShareKey(userId: userId, deviceId: device.deviceId, secretHex: device.secretHex, pubKeyHex: signerPubHex)
    }

    /// After DiditConnect (tenant = the manifest's app id, account = `userId`) enrolls this phone:
    /// registers its membership (zk polls). A failure here is retried by the first zk cast.
    public func verified(userId: String) async {
        guard deviceSecret(for: userId) != nil, (try? manifest.ledgerTenant()) == nil else { return }
        _ = try? await ensureMembership(userId: userId)
    }

    /// Whether this device holds an enrolled secret for `userId`.
    public func hasDeviceSecret(for userId: String) -> Bool { deviceSecret(for: userId) != nil }

    // MARK: - Member registry (zk polls; core domain/state/membership.go)

    private struct MembershipRegistry: Decodable { let leaves: [String]?; let members: [String]?; let suspended: [String]? }
    private struct Queued: Decodable { let queued: Bool? }

    /// This device's registration was sent and is not on the ledger yet; cast again shortly.
    public struct MembershipPending: Error, LocalizedError {
        public var errorDescription: String? { "Your membership is being registered on the ledger; try again in a minute" }
    }

    /// This device's registration is suspended (by its person, or by the relay's device memory);
    /// it proves again after a reinstatement (AppAttestProvider.completeDeviceReinstate).
    public struct MembershipSuspended: Error, LocalizedError {
        public var errorDescription: String? { "This phone is suspended; reinstate it from Profile" }
    }

    /// Thumbprint's chain and config, as the enclave names them for the member registry.
    public static let thumbprintRegistry = "thumbprint"

    /// This device's registry leaf (its membership commitment) for `userId`, nil before it has one.
    public func membershipCommitment(userId: String) -> String? {
        guard let data = voterKeyStore.data(account: "membership-secret:\(userId)"),
              let secret = String(data: data, encoding: .utf8), secret.count == 64 else { return nil }
        return try? Membership.commitment(secretHex: secret)
    }

    /// Whether this device's leaf is on the registry, and whether it is suspended.
    public func membershipState(userId: String) async throws -> (registered: Bool, suspended: Bool) {
        guard let c = membershipCommitment(userId: userId) else { return (false, false) }
        let registry: MembershipRegistry = try await get("/membership")
        let suspended = (registry.suspended ?? []).contains(c)
        return ((registry.leaves ?? []).contains(c) || suspended, suspended)
    }

    /// The enclave, sealed (Oblivious HTTP) to the manifest's pins.
    private func sealedEnclave() throws -> NotesClient.Enclave {
        guard let base = manifest.identity.attestationServiceBaseURL else {
            throw ShywareError.invalidManifest("identity.attestation_service_base_url is not configured")
        }
        var pins = manifest.identity.attestationServiceOHTTPKeyConfigsHex ?? []
        if pins.isEmpty, let one = manifest.identity.attestationServiceOHTTPKeyConfigHex { pins = [one] }
        return EnclaveTransport.enclave(gateBase: base, configsHex: pins, session: session)
    }

    /// The person's proof for the registry ("~membership:registry"): this phone's Didit device secret.
    private func registryProof(userId: String) throws -> [String: Any] {
        guard let d = DiditDeviceStore.load(appId: manifest.app.id, account: userId) else {
            throw ShywareError.invalidInput("This device isn't enrolled; verify your identity on it first")
        }
        let key = TenantEnrollment.newDeviceKey()
        var proof: [String: Any] = try TenantEnrollment.deviceProof(device: d, devicePubHex: key.pubHex, scope: try Membership.registrationScope(commitment: "registry"))
        proof["voter_pub_key"] = key.pubHex
        return proof
    }

    private var relayBase: String {
        manifest.api.baseURL.hasSuffix("/") ? String(manifest.api.baseURL.dropLast()) : manifest.api.baseURL
    }

    /// Binds this phone's App Attest key to its registry leaf at the enclave (once per key): a key
    /// the relay's device memory trips then suspends the leaf on chain (tx 17). The relay's key
    /// token proves the key; the leaf goes to the enclave only, over Oblivious HTTP.
    public func bindThisDevice(userId: String, provider: AppAttestProvider, idToken: String) async throws {
        deviceBinding = DeviceBinding(provider: provider, idToken: { idToken })
        guard provider.isSupported, let c = membershipCommitment(userId: userId) else { return }
        let bound = "\(Self.thumbprintRegistry).registry.bound.\(c)"
        if UserDefaults.standard.bool(forKey: bound) { return }
        guard try await membershipState(userId: userId).registered else { return }
        try await bind(userId: userId, commitment: c, provider: provider, idToken: idToken)
        UserDefaults.standard.set(true, forKey: bound)
    }

    private func bind(userId: String, commitment: String, provider: AppAttestProvider, idToken: String) async throws {
        try await DeviceMemory.bind(provider: provider, relay: DeviceMemory.relay(base: relayBase, headers: ["Authorization": "Bearer \(idToken)"], session: session),
                                    ledger: Self.thumbprintRegistry, tenant: Self.thumbprintRegistry, commitment: commitment,
                                    proof: try registryProof(userId: userId), enclave: try sealedEnclave())
    }

    /// How this phone's App Attest key is bound at registration (setDeviceBinding).
    struct DeviceBinding {
        let provider: AppAttestProvider
        let idToken: () async throws -> String
    }
    private var deviceBinding: DeviceBinding?

    /// The App Attest key and the signed-in account's ID token registration binds with. A phone
    /// that supports App Attest registers only with its key bound (the relay refuses an unbound
    /// key), so set this before verified(userId:) or a zk cast.
    public func setDeviceBinding(provider: AppAttestProvider, idToken: @escaping @Sendable () async throws -> String) {
        deviceBinding = DeviceBinding(provider: provider, idToken: idToken)
    }

    /// Thrown when a phone that supports App Attest would register without binding its key.
    public struct DeviceBindingRequired: LocalizedError {
        public var errorDescription: String? { "This phone's key must be bound before it registers" }
    }

    /// The person suspends their own devices (tx 17, reason owner): `suspend` those leaves, or every
    /// leaf of theirs but `keep` (e.g. all but this phone after a theft).
    public func suspendDevices(userId: String, idToken: String, suspend: [String]? = nil, keep: [String]? = nil) async throws -> DeviceSuspension.Result {
        guard let txURL = URL(string: relayBase + "/membership/tx") else { throw ShywareError.invalidInput("Invalid relay URL") }
        return try await DeviceSuspension.suspend(enclave: try sealedEnclave(), txURL: txURL, session: session, headers: ["Authorization": "Bearer \(idToken)"],
                                                  ledger: Self.thumbprintRegistry, tenant: Self.thumbprintRegistry,
                                                  suspend: suspend, keep: keep, proof: try registryProof(userId: userId))
    }

    private func membershipSecret(for userId: String) throws -> String {
        let account = "membership-secret:\(userId)"
        if let data = voterKeyStore.data(account: account), let s = String(data: data, encoding: .utf8), s.count == 64 { return s }
        let s = Membership.newSecret()
        try voterKeyStore.saveData(Data(s.utf8), account: account)
        return s
    }

    /// Registers this device's membership commitment (Thumbprint's own
    /// ledger), its empty vote: a 32-byte secret made here and never sent, its
    /// commitment published in the registry through the gate. Every device a
    /// person uses registers its own, each attested for its own scope.
    /// Returns true once this device's commitment is on the ledger; false
    /// while a registration it just sent waits for the next release.
    @discardableResult
    public func ensureMembership(userId: String) async throws -> Bool {
        guard (try? manifest.ledgerTenant()) == nil else {
            throw ShywareError.invalidInput("A tenant's members register through its server (twoListRoutes core membership)")
        }
        guard let enclaveClient else { throw ShywareError.invalidManifest("identity.attestation_service_base_url is not configured") }
        guard let device = deviceSecret(for: userId) else {
            throw ShywareError.invalidInput("This device isn't enrolled; verify your identity on it first")
        }
        let secret = try membershipSecret(for: userId)
        let registry: MembershipRegistry = try await get("/membership")
        let commitment = try Membership.commitment(secretHex: secret)
        // A suspended leaf stays registered (it shows as the suspended leaf in the tree).
        if (registry.leaves ?? []).contains(commitment) || (registry.suspended ?? []).contains(commitment) { return true }
        let key = VoterKey()
        let scope = try Membership.registrationScope(commitment: commitment)
        let a = try await enclaveClient.attestKey(userId: userId, deviceId: device.deviceId, secretHex: device.secretHex,
                                                  identityKeyHex: device.identityKeyHex, voterPubKeyHex: TenantBallot.pubHex(key),
                                                  pollId: scope)
        // Bound first, as part of registering: the binding counts once this registration is
        // published, so the phone is never registered and unbound. Where App Attest is
        // unavailable there is no key to bind (and none the relay would trust).
        if let binding = deviceBinding, binding.provider.isSupported {
            try await bind(userId: userId, commitment: commitment, provider: binding.provider, idToken: try await binding.idToken())
            UserDefaults.standard.set(true, forKey: "\(Self.thumbprintRegistry).registry.bound.\(commitment)")
        } else if deviceBinding == nil, AppAttestProvider(storageKey: "shyware.appAttest.probe", registrationURL: nil).isSupported {
            throw DeviceBindingRequired()
        }
        let beacon = try await fetchBeacon()
        let envelope = try Membership.registration(secretHex: secret, key: key,
            enrollment: ScopeAttestation(identityHash: a.identityHash, signatureHex: Self.hex(a.signature), signedScope: scope),
            beacon: TenantBallot.Beacon(hash: beacon.hash, height: beacon.height))
        let _: Queued = try await post("/membership/register", body: envelope)
        return false
    }

    /// A zk cast's proof for this key and nonce; MembershipPending while the registration waits.
    private func membershipProof(pollId: String, voterPubHex: String, nonce: String) async throws -> [String: Any] {
        guard let userId = attestingUserId else { throw ShywareError.invalidInput("Sign in to vote in this poll") }
        let secret = try membershipSecret(for: userId)
        let registry: MembershipRegistry = try await get("/membership")
        let leaves = registry.leaves ?? []
        if (registry.suspended ?? []).contains(try Membership.commitment(secretHex: secret)) { throw MembershipSuspended() }
        if leaves.contains(try Membership.commitment(secretHex: secret)) {
            let p = try Membership.prove(secretHex: secret, leaves: leaves, expectedRoot: nil, pollId: pollId, voterPubHex: voterPubHex, nonceHex: nonce)
            return ["root": p.root, "tag": p.tag, "proof": p.proofBase64]
        }
        try await ensureMembership(userId: userId)
        throw MembershipPending()
    }

    private func deviceSecret(for userId: String) -> (deviceId: String, secretHex: String, identityKeyHex: String)? {
        // DiditConnect's credential for this account (account = userId): one enrollment for every config.
        guard let d = DiditDeviceStore.load(appId: manifest.app.id, account: userId) else { return nil }
        return (d.deviceId, d.secretHex, d.identityKeyHex)
    }

    /// An "I voted" stamp for `pollId`: proof, signed by the IDV enclave, that
    /// this account was counted, naming neither the account nor its ballot
    /// (a ballot ID would show the choice). nil when this device isn't
    /// enrolled for `userId` or the account has no counted vote in the poll.
    public func participationStamp(pollId: String, userId: String) async throws -> String? {
        guard let enclaveClient, let device = deviceSecret(for: userId) else { return nil }
        return try await enclaveClient.participationStamp(userId: userId, deviceId: device.deviceId, secretHex: device.secretHex,
                                                          identityKeyHex: device.identityKeyHex, pollId: pollId)
    }

    /// The account whose enrolled device attests ballot keys (set by the app
    /// once it knows who is signed in).
    private var attestingUserId: String?
    public func setAttestingUser(_ userId: String?) { attestingUserId = userId }

    /// The enclave's statement for this poll's ballot key, proven by this
    /// device's enrolled secret (DiditConnect) -- never a Didit session id. nil when no
    /// account is attesting (the ballot then carries no IDV attestation).
    private func attestBallotKey(pollId: String, voterPubKeyHex: String, diditSessionId: String?) async throws -> (signature: Data, identityHash: String)? {
        guard let userId = attestingUserId else { return nil }
        guard let enclaveClient else {
            throw ShywareError.invalidManifest("identity.attestation_service_base_url is not configured")
        }
        guard let device = deviceSecret(for: userId) else {
            throw ShywareError.invalidInput("This device isn't enrolled; verify your identity on it first")
        }
        let a = try await enclaveClient.attestKey(userId: userId, deviceId: device.deviceId, secretHex: device.secretHex,
                                                  identityKeyHex: device.identityKeyHex, voterPubKeyHex: voterPubKeyHex,
                                                  pollId: try manifest.voteScope(pollId: pollId),
                                                  ledger: try manifest.ledgerTenant()?.ledger)
        return (a.signature, a.identityHash)
    }

    public func getAllPolls() async throws -> [Poll] {
        let response: PollsResponse = try await get("/polls")
        return response.polls
    }

    public func getPoll(_ id: String) async throws -> Poll {
        return try await get("/polls/\(id)")
    }

    public func getTally(_ id: String) async throws -> Tally {
        return try await get("/polls/\(id)/tally")
    }

    public func getVoterCount(_ id: String) async throws -> Int64 {
        struct Response: Decodable { let count: Int64 }
        let response: Response = try await get("/polls/\(id)/voters")
        return response.count
    }

    public func getVotes(_ id: String) async throws -> [VoteRecord] {
        let response: VotesResponse = try await get("/polls/\(id)/votes")
        return response.votes
    }

    // MARK: - Your own ballot

    /// Your current ballot on the ledger for `pollId`, found with the per-poll
    /// key that cast it: each ballot record carries
    /// sha256("partition-migration-auth:" + voter_pub_key + ":" + poll), and
    /// only this device holds the key. Reads the poll's public records; the key
    /// never leaves the device and no server says which ballot is yours.
    /// Returns nil when this device holds no key for the poll, or the key has
    /// no current ballot (never cast, withdrawn, still queued, or cast from
    /// another device). Write-only posture reads nothing back.
    ///
    /// Without a key on this device (the write-only default, or the read
    /// cache wiped), it asks the reconciling authority: a fresh key the
    /// enclave enrolls for this identity proves who is asking, and the RA
    /// answers with the live ballot's id only, never its choices (claim 56;
    /// core api/server/reconcile_read.go). The choices are then read from the
    /// public ledger like anyone's.
    public func findMyBallot(pollId: String) async throws -> VoteRecord? {
        if effectivePosture().writeOnly { return nil }
        if let key = scopeKeys.existing(pollId),
           let mine = Self.ownBallot(in: try await getVotes(pollId), publicKeyHex: Self.hex(key.publicKey.rawRepresentation), pollId: pollId) {
            return mine
        }
        guard let id = try await reconciledRead(pollId: pollId) else { return nil }
        return try await getVotes(pollId).first { $0.ballotId == id && !$0.superseded }
    }

    static func reconcileReadMessage(scope: String, identityHash: String, timestamp: Int) -> String {
        "shyware-recovery-target:v1:\(scope):\(identityHash):\(timestamp)"
    }

    private struct ReconciledReadResponse: Decodable {
        let submissionId: String
        enum CodingKeys: String, CodingKey { case submissionId = "submission_id" }
    }

    /// POST /recovery/target: the RA's answer, a ballot id, or nil when this
    /// identity has no live ballot (404) or the device isn't enrolled.
    private func reconciledRead(pollId: String) async throws -> String? {
        guard let userId = attestingUserId, enclaveClient != nil, deviceSecret(for: userId) != nil else { return nil }
        let key = try voterKey(for: pollId)
        let publicKeyHex = Self.hex(key.publicKey.rawRepresentation)
        guard let attested = try await attestBallotKey(pollId: pollId, voterPubKeyHex: publicKeyHex, diditSessionId: nil) else { return nil }
        let timestamp = Int(Date().timeIntervalSince1970)
        let deviceSig = try key.signature(for: Data(Self.reconcileReadMessage(scope: try manifest.voteScope(pollId: pollId), identityHash: attested.identityHash, timestamp: timestamp).utf8))
        let body: [String: Any] = [
            "poll_id": pollId, "identity_hash": attested.identityHash, "voter_pub_key": publicKeyHex,
            "idv_attestation_sig": Self.hex(attested.signature), "timestamp": timestamp,
            "device_sig": deviceSig.base64EncodedString(),
        ]
        do {
            let answer: ReconciledReadResponse = try await post("/recovery/target", body: body)
            return answer.submissionId
        } catch let error as ShywareError where error.statusCode == 404 {
            return nil
        }
    }

    private static func hex<D: DataProtocol>(_ bytes: D) -> String { bytes.map { String(format: "%02x", $0) }.joined() }

    public static func ballotOwnerCommitment(publicKeyHex: String, pollId: String) -> String {
        SHA256.hash(data: Data("partition-migration-auth:\(publicKeyHex):\(pollId)".utf8))
            .map { String(format: "%02x", $0) }.joined()
    }

    public static func ownBallot(in votes: [VoteRecord], publicKeyHex: String, pollId: String) -> VoteRecord? {
        let commitment = ballotOwnerCommitment(publicKeyHex: publicKeyHex, pollId: pollId)
        let mine = votes.filter { $0.voterPubKeyHash == commitment && !$0.superseded }
        return mine.count == 1 ? mine[0] : nil
    }

    // MARK: - Beacon
    //
    // Decodes the CometBFT `/status` payload proxied verbatim by the real
    // server's GET /health (ShywareLLC/core api/server/router.go `health`).
    // Used to populate beacon_block_hash / beacon_block_height on a ballot: the
    // state machine's beacon window (ShywareLLC/core protocol/submission/nonce.go
    // ValidateBeacon) requires these to name a block that was already canonical
    // before the submission nonce was generated.
    private struct CometStatusResponse: Decodable {
        struct SyncInfo: Decodable {
            let latestBlockHash: String
            let latestBlockHeight: String
            enum CodingKeys: String, CodingKey {
                case latestBlockHash = "latest_block_hash"
                case latestBlockHeight = "latest_block_height"
            }
        }
        struct Result: Decodable {
            let syncInfo: SyncInfo
            enum CodingKeys: String, CodingKey { case syncInfo = "sync_info" }
        }
        let result: Result
    }

    private func fetchBeacon() async throws -> (hash: String, height: Int64) {
        let status: CometStatusResponse = try await get("/health")
        guard let height = Int64(status.result.syncInfo.latestBlockHeight) else {
            throw ShywareError.apiError("Invalid latest_block_height in /health response")
        }
        // CometBFT's RPC serializes block hashes as uppercase hex. The Go state
        // machine's beacon window stores hex.EncodeToString output, which is
        // always lowercase (ShywareLLC/core app/app.go: RecordBeacon(req.Height,
        // hex.EncodeToString(req.Hash))). ValidateBeacon does an exact string
        // comparison, so this must be normalized to lowercase or every ballot
        // fails beacon validation at flush time.
        let hash = status.result.syncInfo.latestBlockHash.lowercased()
        return (hash, height)
    }

    // MARK: - Build

    /// Builds a fully signed TxTypeBallotCast envelope matching the real server's
    /// wire schema exactly (ShywareLLC/core protocol/tx/tx.go `BallotCastData`).
    ///
    /// Device signature (oracle-forgery prevention): a fresh per-poll ML-DSA-65
    /// keypair is generated on-device. Its private key signs
    /// `submission_nonce + ":" + scoping_id` locally and is never transmitted or
    /// retained — only `voter_pub_key` (hex) and `voter_sig` (base64) leave this
    /// method. This matches ShywareLLC/core domain/state/ballots.go
    /// `voterDeviceSigMessage` / `validateBallotCast` exactly, so the IDV provider
    /// — which never holds this private key — cannot forge a ballot even though
    /// it attests the resulting public key (see the idv_attestation_sig TODO below).
    public func buildBallot(
        pollId: String,
        choice: String,
        input: IdentityInput,
        diditSessionId: String? = nil
    ) async throws -> BallotResult {
        let nonce = randomHex(32)

        // Per-poll ML-DSA-65 key -- persisted in the Keychain and reused
        // across calls for the same pollId, not regenerated fresh every
        // time. Generating fresh on every call means every retry after a
        // transient failure looks like a different voter to the IDV
        // attestation enclave's one-time-use-per-poll replay guard,
        // permanently orphaning that poll for the underlying Didit session
        // on the very first failed attempt, regardless of whether the
        // ballot itself ever reached canonical state. Confirmed live
        // 2026-10-03: this was happening on every single poll tested.
        let voterKey = try voterKey(for: pollId)
        let voterPubKeyHex = voterKey.publicKey.rawRepresentation
            .map { String(format: "%02x", $0) }.joined()
        let deviceMessage = BallotSigMessage.cast(nonce: nonce, pollId: pollId, choices: [choice])
        let voterSig = try voterKey.signature(for: deviceMessage)

        // identity_hash is enclave-attested (sha256(didit_document_key ||
        // poll_id), computed inside the enclave from Didit's id_verification
        // document data -- this device never sees the document data behind
        // it). Populated below once the enclave call returns; used both on
        // the wire (required for the chain to verify idv_attestation_sig,
        // which covers it) and for the local receipt.
        var identityHash = ""

        let beacon = try await fetchBeacon()
        guard let ballotId = deriveSubmissionIdHex(beaconBlockHash: beacon.hash, nonceHex: nonce) else {
            throw ShywareError.invalidManifest("Could not derive ballotId from beacon.hash/nonce hex")
        }

        var data: [String: Any] = [
            "scoping_id": pollId,
            "choices": [choice],
            "submission_nonce": nonce,
            "beacon_block_hash": beacon.hash,
            "beacon_block_height": beacon.height,
            "timestamp": Int(Date().timeIntervalSince1970),
            "voter_pub_key": voterPubKeyHex,
            "voter_sig": voterSig.base64EncodedString(),
        ]

        // idv_attestation_sig: obtained from the IDV attestation enclave, an
        // independent OCI AMD SEV-SNP confidential-computing service that holds
        // its own ML-DSA-65 signing key (never held by this app, the backend,
        // or any operator) and independently re-verifies the Didit session
        // against Didit's real session-status API before signing — see
        // EnclaveAttestationClient. `diditSessionId` must be the Didit
        // verification session_id backing this voter_pub_key; ShywareLLC/core's
        // domain/state/ballots.go rejects reuse of the same session_id across
        // any poll or voter_pub_key (on-chain, authoritative — see
        // State.consumedSessions), so a fresh registration always requires a
        // fresh (unconsumed) session.
        //
        // `input` is accepted for interface stability but not otherwise used —
        // the enclave, not this device, is the party attesting the keypair.
        _ = input
        if (try? manifest.ledgerTenant()) == nil, (try? await getPoll(pollId))?.zk == true {
            data["membership"] = try await membershipProof(pollId: pollId, voterPubHex: voterPubKeyHex, nonce: nonce)
        }
        // No didit_session_id on the ballot: it would be public on the ledger.
        if let attestation = try await attestBallotKey(pollId: pollId, voterPubKeyHex: voterPubKeyHex, diditSessionId: diditSessionId) {
            data["idv_attestation_sig"] = attestation.signature.base64EncodedString()
            data["identity_hash"] = attestation.identityHash
            identityHash = attestation.identityHash
        }

        let envelope: [String: Any] = ["type": 2, "signature": "AQ==", "data": data]
        let txData = try JSONSerialization.data(withJSONObject: envelope)
        let txJson = String(decoding: txData, as: UTF8.self)

        return BallotResult(ballotId: ballotId, ballotNonce: nonce, identityHash: identityHash, txJson: txJson, beaconBlockHash: beacon.hash)
    }

    // MARK: - Build (update)

    /// Builds a fully signed TxTypeUpdateBallot envelope matching the real
    /// server's wire schema (ShywareLLC/core protocol/tx/tx.go `BallotUpdateData`).
    /// `newChoices: []` represents a rescission (withdrawal) rather than a
    /// replacement — matches the Go core's own convention.
    ///
    /// Reuses the SAME per-poll keypair as the original cast (via
    /// `voterKeyStore.keypair(forPollId:)`, which loads rather than
    /// regenerates) — required: the chain re-derives `identity_hash` from
    /// `voter_pub_key`, so a different key here would register as a
    /// different voter entirely, not an update to the existing one.
    ///
    /// Device signature message is `"update:" + newNonce + ":" + pollId + ":"`
    /// plus the encoded new choices (matches `ballotrules.BallotUpdateDeviceSigMessage` in
    /// ShywareLLC/core/protocol/ballotrules/ballotrules.go) — the "update:"
    /// prefix is what stops a cast-time signature being replayed as an update.
    public func buildBallotUpdate(
        pollId: String,
        newChoices: [String],
        oldBallotId: String,
        diditSessionId: String? = nil
    ) async throws -> BallotResult {
        let nonce = randomHex(32)

        let voterKey = try voterKey(for: pollId)
        let voterPubKeyHex = voterKey.publicKey.rawRepresentation
            .map { String(format: "%02x", $0) }.joined()
        let deviceMessage = BallotSigMessage.update(nonce: nonce, pollId: pollId, choices: newChoices)
        let voterSig = try voterKey.signature(for: deviceMessage)

        // identity_hash is enclave-attested -- see buildBallot's identical comment above.
        var identityHash = ""
        let beacon = try await fetchBeacon()
        guard let ballotId = deriveSubmissionIdHex(beaconBlockHash: beacon.hash, nonceHex: nonce) else {
            throw ShywareError.invalidManifest("Could not derive ballotId from beacon.hash/nonce hex")
        }

        var data: [String: Any] = [
            "scoping_id": pollId,
            "old_submission_id": oldBallotId,
            "new_submission_nonce": nonce,
            "beacon_block_hash": beacon.hash,
            "beacon_block_height": beacon.height,
            "new_choices": newChoices,
            "timestamp": Int(Date().timeIntervalSince1970),
            "voter_pub_key": voterPubKeyHex,
            "voter_sig": voterSig.base64EncodedString(),
        ]

        // idv_attestation_sig is required unconditionally by the Go
        // verifier's VerifyAndIdentifyUpdate, same as at cast time — see
        // buildBallot's own comment above for the full rationale. The
        // enclave's replay guard is idempotent for the same (session_id,
        // poll_id, voter_pub_key) triple, so reusing the cast-time session
        // id here (when still on hand) works with no enclave changes.
        if let attestation = try await attestBallotKey(pollId: pollId, voterPubKeyHex: voterPubKeyHex, diditSessionId: diditSessionId) {
            data["idv_attestation_sig"] = attestation.signature.base64EncodedString()
            data["identity_hash"] = attestation.identityHash
            identityHash = attestation.identityHash
        }

        let envelope: [String: Any] = ["type": 6, "signature": "AQ==", "data": data]
        let txData = try JSONSerialization.data(withJSONObject: envelope)
        let txJson = String(decoding: txData, as: UTF8.self)

        return BallotResult(ballotId: ballotId, ballotNonce: nonce, identityHash: identityHash, txJson: txJson, beaconBlockHash: beacon.hash)
    }

    // MARK: - Submit

    /// Submits an already-built, signed ballot envelope (from `buildBallot`) to
    /// the real server's `POST /ballots` (ShywareLLC/core api/server/router.go
    /// `submitBallot`), which expects exactly `{"tx": "<json-encoded Tx>"}`.
    ///
    /// The body also carries this device's `device_presence` verdict, which
    /// the app's attestation signs. In a location-gated deployment the relay
    /// decides the ballot's posture from it: outside the restricted regions,
    /// recoverable; inside one, tunnelling or unplaced, write-only. Unlike
    /// recovery, a cast is never refused here for where the device is.
    public func submitBallot(txJson: String) async throws {
        var body: [String: Any] = ["tx": txJson]
        if let presence = await castPresenceBody() { body["device_presence"] = presence }
        try await post("/ballots", body: body)
    }

    /// The presence verdict for a cast, whatever it says; nil when the relay
    /// has issued no challenge (it then treats the cast as write-only).
    private func castPresenceBody() async -> [String: Any]? {
        if presenceChallenge == nil { await fetchOperatorPosture() }
        guard let challenge = presenceChallenge else { return nil }
        return await devicePresenceProvider(restrictedRegions, true).body(challenge: challenge)
    }

    /// Matches the real server's `POST /polls/{poll_id}/flush`
    /// (ShywareLLC/core api/server/router.go `flushQueuedBallots`) — already
    /// correct; kept here for symmetry with the other route-aligned methods above.
    public func flushQueuedBallots(pollId: String) async throws {
        try await post("/polls/\(pollId)/flush", body: [:] as [String: String])
    }

    public func castBallot(
        pollId: String,
        choice: String,
        input: IdentityInput,
        diditSessionId: String? = nil
    ) async throws -> BallotResult {
        let result = try await buildBallot(pollId: pollId, choice: choice, input: input, diditSessionId: diditSessionId)
        try await submitBallot(txJson: result.txJson)

        do {
            let receipt = BallotReceipt(
                pollId: pollId,
                ballotId: result.ballotId,
                ballotNonce: result.ballotNonce,
                choice: choice,
                identityHash: result.identityHash,
                beaconBlockHash: result.beaconBlockHash
            )
            remember(receipt)
        }
        return result
    }

    /// Updates (replaces or rescinds, when `newChoices` is empty) a
    /// previously cast ballot for `pollId`. Requires a local receipt from
    /// the original cast (`receiptStore.load`) to supply `old_submission_id`
    /// — this is the device-receipt path (`router.go`'s `updateBallot`,
    /// `POST /ballots/update` with `{"tx": "<json Tx>"}`), not the
    /// server-reconciled path, since the client already holds its own
    /// receipt. Throws if no receipt exists for this poll on this device.
    @discardableResult
    public func updateBallot(
        pollId: String,
        newChoices: [String],
        diditSessionId: String? = nil
    ) async throws -> BallotResult {
        guard let receipt = try loadReceipt(pollId: pollId) else {
            throw ShywareError.invalidInput("No existing receipt for poll \(pollId) — cannot update a ballot that was never cast on this device")
        }
        let result = try await buildBallotUpdate(
            pollId: pollId,
            newChoices: newChoices,
            oldBallotId: receipt.ballotId,
            diditSessionId: diditSessionId
        )
        try await post("/ballots/update", body: ["tx": result.txJson])

        if newChoices.isEmpty {
            sessionReceipts.removeValue(forKey: pollId)
            receiptStore.delete(pollId: pollId)
        } else {
            let newReceipt = BallotReceipt(
                pollId: pollId,
                ballotId: result.ballotId,
                ballotNonce: result.ballotNonce,
                choice: newChoices[0],
                identityHash: result.identityHash,
                beaconBlockHash: result.beaconBlockHash
            )
            remember(newReceipt)
        }
        return result
    }

    /// Convenience: withdraw a previously cast ballot entirely.
    @discardableResult
    public func rescindBallot(pollId: String, diditSessionId: String? = nil) async throws -> BallotResult {
        try await updateBallot(pollId: pollId, newChoices: [], diditSessionId: diditSessionId)
    }

    // MARK: - Recovery (no local receipt)

    /// Attempts a server-reconciled ballot update — `POST /ballots/update`
    /// with a flat body (no `{"tx": ...}` wrapper, unlike `updateBallot`
    /// above) — for a participant whose `identity_hash` may already be
    /// registered on this poll from a DIFFERENT device or app install, even
    /// though this device holds no local receipt for it. This is real
    /// cross-device/reinstall recovery, not a new mechanism: `identity_hash`
    /// is already person-stable (derived from the verified document, not
    /// this device's keypair — see `buildBallot`'s doc comment), and
    /// ShywareLLC/core's `api/server/router.go` `updateBallot` has always
    /// supported looking up `old_submission_id` itself via its reconcile
    /// store given `scoping_id` + `identity_hash` alone; nothing server-side
    /// needed to change to make this reachable, only a client willing to
    /// call it.
    ///
    /// Returns `nil` — not an error — specifically when the server reports
    /// no matching receipt (its "no receipt found for this voter on poll"
    /// 404): that means this identity has genuinely never voted on this
    /// poll from any device, not that recovery failed. Any other failure
    /// (network, a real server error, an unapproved Didit session) propagates
    /// normally. Callers should fall through to a normal `castBallot` on a
    /// `nil` result — see `castOrRecoverBallot` below, which does exactly
    /// that using the same per-poll keypair.
    public func updateBallotReconciled(
        pollId: String,
        newChoices: [String],
        diditSessionId: String
    ) async throws -> BallotResult? {
        // Assessed first: a device that fails sends nothing, not even to the enclave.
        let presence = try await devicePresenceBody(allowPrompt: voteRecoverySessions[pollId] != nil)
        let nonce = randomHex(32)

        // Same per-poll keypair castBallot/updateBallot already use —
        // deterministic per (device, pollId), so a subsequent cast-fallback
        // call (if this returns nil) reuses the identical key and the
        // enclave sees the same (session_id, poll_id, voter_pub_key) triple
        // on both calls — its own replay guard treats that as an idempotent
        // retry, not a conflict (see idv-enclave/server.js's `/attest`
        // handler: "Same request retried ... idempotent, not an attack").
        let voterKey = try voterKey(for: pollId)
        let voterPubKeyHex = voterKey.publicKey.rawRepresentation
            .map { String(format: "%02x", $0) }.joined()
        let deviceMessage = BallotSigMessage.update(nonce: nonce, pollId: pollId, choices: newChoices)
        let voterSig = try voterKey.signature(for: deviceMessage)

        guard let attestation = try await attestBallotKey(pollId: pollId, voterPubKeyHex: voterPubKeyHex, diditSessionId: diditSessionId) else {
            throw ShywareError.invalidInput("Reconciled recovery needs an attesting account")
        }

        let beacon = try await fetchBeacon()
        guard let ballotId = deriveSubmissionIdHex(beaconBlockHash: beacon.hash, nonceHex: nonce) else {
            throw ShywareError.invalidManifest("Could not derive ballotId from beacon.hash/nonce hex")
        }

        // Flat, unwrapped body — router.go's reconciled branch decodes this
        // directly into {identity_hash} + tx.BallotUpdateData, then fills
        // old_submission_id itself and builds/broadcasts the real envelope
        // server-side. This device never learns (and doesn't need) the
        // original cast's ballot_id — that's the entire point of this path.
        var body: [String: Any] = [
            "identity_hash": attestation.identityHash,
            "scoping_id": pollId,
            "new_submission_nonce": nonce,
            "beacon_block_hash": beacon.hash,
            "beacon_block_height": beacon.height,
            "new_choices": newChoices,
            "timestamp": Int(Date().timeIntervalSince1970),
            "voter_pub_key": voterPubKeyHex,
            "voter_sig": voterSig.base64EncodedString(),
            "idv_attestation_sig": attestation.signature.base64EncodedString(),
            "device_presence": presence,
        ]

        // The relay forwards the enrollment session to the enclave only for
        // face-scan recovery; it never reaches the ledger. Not sent otherwise.
        if let recovery = voteRecoverySessions[pollId] {
            body["recovery_session_id"] = recovery
            body["didit_session_id"] = diditSessionId
        }

        do {
            try await post("/ballots/update", body: body)
        } catch let error as ShywareError where error.statusCode == 404 {
            return nil
        }

        let result = BallotResult(ballotId: ballotId, ballotNonce: nonce, identityHash: attestation.identityHash, txJson: "", beaconBlockHash: beacon.hash)
        if !newChoices.isEmpty {
            remember(BallotReceipt(
                pollId: pollId,
                ballotId: result.ballotId,
                ballotNonce: result.ballotNonce,
                choice: newChoices[0],
                identityHash: result.identityHash,
                beaconBlockHash: result.beaconBlockHash
            ))
        }
        return result
    }

    /// Casts a new ballot — unless this participant already has a vote
    /// registered on this poll from a different device/install with no
    /// local receipt here, in which case this recovers and updates that
    /// existing vote instead of hitting the chain's duplicate-vote
    /// rejection. See `updateBallotReconciled`'s doc comment for the
    /// recovery mechanism; this just sequences it ahead of a normal cast,
    /// sharing one per-poll keypair across both attempts.
    @discardableResult
    public func castOrRecoverBallot(
        pollId: String,
        choice: String,
        input: IdentityInput,
        diditSessionId: String
    ) async throws -> BallotResult {
        if manifest.deployment.defaultPosture == "coercion_resistant" || !signals.deviceAttestation.trusted || signals.network.hostile {
            return try await castBallot(pollId: pollId, choice: choice, input: input, diditSessionId: diditSessionId)
        }
        // The silent lookup for an existing vote never prompts for location and
        // never blocks a vote: a device that can't pass presence just casts.
        do {
            if let recovered = try await updateBallotReconciled(pollId: pollId, newChoices: [choice], diditSessionId: diditSessionId) {
                return recovered
            }
        } catch is DevicePresenceRefusal {}
        return try await castBallot(pollId: pollId, choice: choice, input: input, diditSessionId: diditSessionId)
    }

    public func startVoteRecovery(pollId: String, enrollmentSessionId: String) async throws -> VoteRecoverySession {
        let key = try voterKey(for: pollId)
        let publicKey = key.publicKey.rawRepresentation.map { String(format: "%02x", $0) }.joined()
        let presence = try await devicePresenceBody(allowPrompt: true)
        return try await post("/recovery/vote/start", body: ["scoping_id": pollId, "enrollment_session_id": enrollmentSessionId, "voter_pub_key": publicKey, "device_presence": presence])
    }

    // MARK: - Approving a browser (relay web_session.go)

    /// Browsers signed in to this account that are waiting for this app's
    /// approval. Their codes are shown only in the browser.
    public func pendingWebSessions() async throws -> [PendingWebSession] {
        struct List: Decodable { let sessions: [PendingWebSession] }
        let data = try await webSessionRequest("/web-sessions/pending", body: [:])
        return try JSONDecoder().decode(List.self, from: data).sessions
    }

    /// Approves a waiting browser with the code it shows, under App Attest
    /// over the request and this device's presence verdict, whatever it says.
    /// In a location-gated deployment the relay decides what the approval
    /// grants: from outside the restricted regions the browser may vote, see
    /// and change votes for an hour (recovery only in its first ten minutes);
    /// from inside one, tunnelling or unplaced, it may only vote, write-only.
    /// Throws `DevicePresenceRefusal.unassessedNetwork` (nothing sent) when the
    /// relay issued no presence challenge.
    ///
    /// When the browser sent a key (`browserKey`) and this device is enrolled
    /// for `userId`, the approval also carries a credential from the enclave
    /// under this device's verification that ends with the approval, sealed to
    /// that browser (BrowserDelegation): the browser votes without a scan of
    /// its own. If that fails the approval still goes through, and the browser
    /// verifies on its own.
    @discardableResult
    public func approveWebSession(id: String, code: String, userId: String? = nil, browserKey: String? = nil) async throws -> WebSessionApproval {
        guard let presence = await castPresenceBody() else { throw DevicePresenceRefusal.unassessedNetwork }
        var body: [String: Any] = ["session_id": id, "code": code, "device_presence": presence]
        let delegated = await delegatedCredential(sessionId: id, userId: userId, browserKey: browserKey)
        if let delegated { body["credential"] = delegated.sealed }
        let data = try await webSessionRequest("/web-sessions/approve", body: body)
        var approval = (try? JSONDecoder().decode(WebSessionApproval.self, from: data)) ?? WebSessionApproval(writeOnly: false, approvedUntil: nil, allowedActions: [])
        if let delegated {
            sentDelegations[id] = delegated.secretHex
            approval.credentialSent = true
        }
        return approval
    }

    /// A browser's borrowed credential lasts as long as the relay's longest approval.
    public static let browserDelegationSeconds: TimeInterval = 60 * 60

    /// Delegated secrets sent with approvals, kept only until the browser's receipt is checked.
    private var sentDelegations: [String: String] = [:]

    /// Whether the browser approved as `sessionId` confirms it opened this
    /// device's verification. Its receipt is an HMAC with the credential's
    /// secret, which the relay never sees: the relay can withhold it but not
    /// fake it. Polls until `timeout`; false means it didn't arrive.
    public func browserConfirmed(sessionId: String, timeout: TimeInterval = 30) async -> Bool {
        guard let secret = sentDelegations.removeValue(forKey: sessionId),
              let expected = BrowserDelegation.receipt(secretHex: secret, sessionId: sessionId) else { return false }
        struct Receipt: Decodable { let receipt: String? }
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if let data = try? await webSessionRequest("/web-sessions/receipt", body: ["session_id": sessionId]),
               let got = try? JSONDecoder().decode(Receipt.self, from: data).receipt,
               Data(got.utf8) == Data(expected.utf8) {
                return true
            }
            try? await Task.sleep(nanoseconds: 2_000_000_000)
        }
        return false
    }

    private func delegatedCredential(sessionId: String, userId: String?, browserKey: String?) async -> (sealed: String, secretHex: String)? {
        guard let userId, let browserKey, let enclaveClient else { return nil }
        // v2: the QR code carried the X-Wing key's commitment; the key comes
        // from the relay and is used only if it matches.
        var xwingKey: String?
        if browserKey.count == 43 {
            guard #available(iOS 26.0, macOS 26.0, *),
                  let pending = try? await pendingWebSessions(),
                  let key = pending.first(where: { $0.sessionId == sessionId })?.browserKeyXWing,
                  BrowserDelegation.browserKeyMatches(key, commitment: browserKey) else { return nil }
            xwingKey = key
        } else if BrowserDelegation.browserKey(browserKey) == nil {
            return nil
        }
        guard let device = deviceSecret(for: userId) else { return nil }
        let until = ISO8601DateFormatter().string(from: Date().addingTimeInterval(Self.browserDelegationSeconds))
        guard let credential = try? await enclaveClient.delegate(userId: userId, deviceId: device.deviceId, secretHex: device.secretHex,
                                                               identityKeyHex: device.identityKeyHex, expiresAt: until) else { return nil }
        guard let secretHex = credential["secret_hex"] else { return nil }
        let sealed: String?
        if let xwingKey, #available(iOS 26.0, macOS 26.0, *) {
            sealed = try? BrowserDelegation.sealV2(browserKeyXWing: xwingKey, sessionId: sessionId, credential: credential)
        } else {
            sealed = try? BrowserDelegation.seal(browserKey: browserKey, sessionId: sessionId, credential: credential)
        }
        guard let sealed else { return nil }
        return (sealed, secretHex)
    }

    /// Refuses a waiting browser.
    public func denyWebSession(id: String) async throws {
        _ = try await webSessionRequest("/web-sessions/deny", body: ["session_id": id])
    }

    private func webSessionRequest(_ path: String, body: [String: Any]) async throws -> Data {
        let submitBase = manifest.api.submitBaseURL ?? manifest.api.baseURL
        let base = submitBase.hasSuffix("/") ? String(submitBase.dropLast()) : submitBase
        guard let url = URL(string: base + path) else { throw ShywareError.invalidInput("Invalid URL") }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        let bodyData = try JSONSerialization.data(withJSONObject: body)
        req.httpBody = bodyData
        try await injectAuth(&req, requestData: bodyData)
        let (data, response) = try await session.data(for: req)
        if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
            let message = (try? JSONSerialization.jsonObject(with: data) as? [String: Any])?["error"] as? String
            throw ShywareError.apiError(message ?? "HTTP \(http.statusCode)")
        }
        return data
    }

    public func setVoteRecoverySession(pollId: String, sessionId: String) {
        voteRecoverySessions[pollId] = sessionId
    }

    // MARK: - Verify

    public func verifyReceipt(nonce: String, expectedChoice: String, votes: [VoteRecord], beaconBlockHash: String) -> ReceiptVerification {
        guard let ballotId = deriveSubmissionIdHex(beaconBlockHash: beaconBlockHash, nonceHex: nonce) else {
            return ReceiptVerification(verified: false, ballotId: "", matchedChoice: nil)
        }
        let match = votes.first { $0.ballotId == ballotId && $0.choices.contains(expectedChoice) }
        return ReceiptVerification(
            verified: match != nil,
            ballotId: ballotId,
            matchedChoice: match?.choices.first
        )
    }

    /// This session's receipt for an in-flight cast, if any. Nothing is read
    /// from storage: receipts are no longer kept.
    public func loadReceipt(pollId: String) throws -> BallotReceipt? {
        sessionReceipts[pollId]
    }

    public func clearSession(deletePersisted: Bool = false) async {
        await stopCoverTraffic()
        voteRecoverySessions.removeAll()
        sessionReceipts.removeAll()
        scopeKeys.clearSession()
        if deletePersisted {
            receiptStore.deleteAll()
            voterKeyStore.deleteAll()
            UserDefaults.standard.removeObject(forKey: userPostureKey)
        }
    }

    /// Kept for this session only (an in-flight cast's confirmation). No
    /// device keeps a record of its votes: the ledger is the record, and
    /// `findMyBallot` reads it with the per-poll key.
    private func remember(_ receipt: BallotReceipt) {
        sessionReceipts[receipt.pollId] = receipt
    }

    /// Polls this device holds a signing key for: the polls it voted in, as
    /// participation without direction. Read each one's position with
    /// `findMyBallot(pollId:)`.
    public func pollIdsWithKeys() -> [String] {
        voterKeyStore.ledgerPollIds()
    }

    /// Write-only is the default: each poll's key lives in memory for this
    /// session and is never written to the Keychain, so a seized phone holds
    /// nothing that finds a ballot on the public ledger. A deployment that
    /// wants the app to show and change votes later opts in with
    /// receipts.local_key_persistence (and then only outside write-only
    /// posture). A key already stored (an earlier cast) is still used, so a
    /// retry is the same voter.
    /// The persistent read cache: whether this device keeps its poll keys,
    /// so the app can show and change votes without the reconciling
    /// authority. The person's choice, kept in the Keychain; without one,
    /// the manifest's receipts.local_key_persistence (default off). The
    /// panic wipe (ShywareWipe.erase) removes the choice with the keys.
    public var readCache: Bool { scopeKeys.readCache }

    /// Turns the read cache on or off (ScopeKeys.setReadCache). On: this
    /// session's keys and every later key are kept (never under a write-only
    /// posture). Off is the wipe: every key this account holds, in every
    /// core, is erased and the device is write-only again; the device's
    /// enclave enrollment and vote-share grant key stay. A vote cast before
    /// stays on the ledger, and findMyBallot finds it again through the
    /// reconciled read.
    public func setReadCache(_ enabled: Bool) throws {
        try scopeKeys.setReadCache(enabled, keep: !effectivePosture().writeOnly)
    }

    private func voterKey(for pollId: String) throws -> VoterKey {
        try scopeKeys.keyFor(pollId, keepAllowed: !effectivePosture().writeOnly)
    }

    // MARK: - HTTP

    private func get<T: Decodable>(_ path: String) async throws -> T {
        let base = manifest.api.baseURL.hasSuffix("/")
            ? String(manifest.api.baseURL.dropLast())
            : manifest.api.baseURL
        guard let url = URL(string: base + path) else {
            throw ShywareError.invalidInput("Invalid URL: \(base + path)")
        }
        var req = URLRequest(url: url)
        try await injectAuth(&req, requestData: Data(url.absoluteString.utf8))
        let (data, response) = try await session.data(for: req)
        try validate(response: response)
        return try JSONDecoder().decode(T.self, from: data)
    }

    @discardableResult
    private func post<T: Decodable>(_ path: String, body: [String: Any]) async throws -> T {
        let submitBase = manifest.api.submitBaseURL ?? manifest.api.baseURL
        let base = submitBase.hasSuffix("/") ? String(submitBase.dropLast()) : submitBase
        guard let url = URL(string: base + path) else {
            throw ShywareError.invalidInput("Invalid URL: \(base + path)")
        }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        let bodyData = try JSONSerialization.data(withJSONObject: body)
        req.httpBody = bodyData
        try await injectAuth(&req, requestData: bodyData)
        let (data, response) = try await session.data(for: req)
        try validate(response: response)
        return try JSONDecoder().decode(T.self, from: data)
    }

    private func post(_ path: String, body: [String: Any]) async throws {
        if path == "/ballots" || path == "/ballots/update" {
            let json: [String: Any]
            do { json = try await relaySubmitter().submit(body, kind: path == "/ballots" ? "cast" : "update") }
            catch let refusal as TwoListRefusal { throw ShywareError.http(statusCode: refusal.status, message: refusal.message) }
            if let error = json["error"] { throw ShywareError.apiError("Ballot submission rejected: \(error)") }
            if json["queued"] as? Bool == true { return }
            guard let result = json["result"] as? [String: Any],
                  let check = result["check_tx"] as? [String: Any], let applied = result["tx_result"] as? [String: Any],
                  check["code"] as? Int == 0, applied["code"] as? Int == 0 else {
                throw ShywareError.apiError("The ledger did not accept this ballot")
            }
            return
        }
        let bodyData = try JSONSerialization.data(withJSONObject: body)
        let submitBase = manifest.api.submitBaseURL ?? manifest.api.baseURL
        let base = submitBase.hasSuffix("/") ? String(submitBase.dropLast()) : submitBase
        guard let url = URL(string: base + path) else { throw ShywareError.invalidInput("Invalid URL") }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = bodyData
        try await injectAuth(&req, requestData: bodyData)
        let (_, response) = try await session.data(for: req)
        try validate(response: response)
    }

    /// Injects authentication into a request based on api.auth_scheme.
    ///
    /// - `app_attest`: calls `assertionProvider(requestData)` and sets its
    ///   UTF-8-decoded result verbatim as `X-Attest-Token`, plus
    ///   `X-Attest-Platform: "ios"`. These are the exact header names the real
    ///   server's middleware reads (ShywareLLC/core api/server/router.go
    ///   `submitBallot`: `r.Header.Get("X-Attest-Platform")` /
    ///   `r.Header.Get("X-Attest-Token")`). Fails silently if the provider is
    ///   nil — the server will reject unauthenticated requests (401, or
    ///   write-only fallback per the deployment's runtime_fallbacks).
    /// - `firebase_bearer`: historically a no-op here (see `firebaseIDTokenProvider`
    ///   below for why that was wrong in practice -- nothing outside this client
    ///   ever actually set the header this comment described).
    ///
    /// Device-attestation (`X-Attest-Token`) and the relay's outer Firebase gate
    /// (`Authorization: Bearer`) are independent checks -- both run below,
    /// unconditionally on whether `firebaseIDTokenProvider` was supplied,
    /// regardless of `api.auth_scheme`. See the doc comment on
    /// `firebaseIDTokenProvider` in `from(_:assertionProvider:firebaseIDTokenProvider:)`.
    private func injectAuth(_ req: inout URLRequest, requestData: Data) async throws {
        if effectivePosture().writeOnly { req.setValue("write_only", forHTTPHeaderField: "X-Shyware-Posture") }
        if manifest.api.requiresAuth, manifest.api.authScheme == "app_attest", let provider = assertionProvider,
           let token = try? await provider(requestData) {
            req.setValue(String(decoding: token, as: UTF8.self), forHTTPHeaderField: "X-Attest-Token")
            req.setValue("ios", forHTTPHeaderField: "X-Attest-Platform")
        }
        if let firebaseIDTokenProvider, let idToken = try await firebaseIDTokenProvider() {
            req.setValue("Bearer \(idToken)", forHTTPHeaderField: "Authorization")
        }
    }

    private func validate(response: URLResponse) throws {
        guard let http = response as? HTTPURLResponse else { return }
        guard (200..<300).contains(http.statusCode) else {
            throw ShywareError.apiError("HTTP \(http.statusCode)")
        }
    }
}

// MARK: - Web sessions

/// What the relay granted a browser this app approved.
public struct WebSessionApproval: Decodable, Equatable {
    /// True when the browser may only vote, write-only (this device was inside
    /// a restricted region, tunnelling, or couldn't place itself).
    public let writeOnly: Bool
    /// Unix seconds.
    public let approvedUntil: Int64?
    public let allowedActions: [String]
    /// This device's verification went with the approval (confirm with `browserConfirmed`).
    public internal(set) var credentialSent = false

    public init(writeOnly: Bool, approvedUntil: Int64?, allowedActions: [String]) {
        self.writeOnly = writeOnly
        self.approvedUntil = approvedUntil
        self.allowedActions = allowedActions
    }

    enum CodingKeys: String, CodingKey {
        case writeOnly = "write_only", approvedUntil = "approved_until", allowedActions = "allowed_actions"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        writeOnly = try c.decodeIfPresent(Bool.self, forKey: .writeOnly) ?? false
        approvedUntil = try c.decodeIfPresent(Int64.self, forKey: .approvedUntil)
        allowedActions = try c.decodeIfPresent([String].self, forKey: .allowedActions) ?? []
    }
}

/// A browser waiting for this app's approval (VotingClient.approveWebSession).
public struct PendingWebSession: Decodable, Sendable, Equatable, Identifiable {
    public let sessionId: String
    public let createdAt: Date
    public let expiresAt: Date
    /// A v2 browser's X-Wing key, as the relay carries it; trusted only against the QR code's commitment.
    public let browserKeyXWing: String?
    /// The browser's registry leaf, when it asks to register as a device of
    /// the tenant (web browserDevice.js); the approval must name it.
    public let commitment: String?
    public var id: String { sessionId }
    /// What the browser shows beside its code ("ab12 cd34"), for the person to compare.
    public var commitmentLabel: String? {
        guard let c = commitment, c.count >= 8 else { return nil }
        return "\(c.prefix(4)) \(c.dropFirst(4).prefix(4))"
    }

    enum CodingKeys: String, CodingKey { case sessionId = "session_id", createdAt = "created_at", expiresAt = "expires_at", browserKeyXWing = "browser_key_xwing", commitment }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        sessionId = try c.decode(String.self, forKey: .sessionId)
        createdAt = Date(timeIntervalSince1970: TimeInterval(try c.decode(Int64.self, forKey: .createdAt)))
        expiresAt = Date(timeIntervalSince1970: TimeInterval(try c.decode(Int64.self, forKey: .expiresAt)))
        browserKeyXWing = try c.decodeIfPresent(String.self, forKey: .browserKeyXWing)
        commitment = try c.decodeIfPresent(String.self, forKey: .commitment)
    }
}

// MARK: - Errors

/// Why this device refused to send a recovery request (DevicePresence.swift).
public enum DevicePresenceRefusal: Error, LocalizedError, Equatable {
    case unassessedNetwork, vpnActive, locationUnknown, restrictedRegion

    public var errorDescription: String? {
        switch self {
        case .unassessedNetwork: return "Recovery isn't available on this network right now. Try again in a moment."
        case .vpnActive: return "Turn off your VPN to recover your vote."
        case .locationUnknown: return "Recovering a vote needs your approximate location. Allow it in Settings."
        case .restrictedRegion: return "Recovering a vote isn't available in this region. Your vote still counts."
        }
    }
}

public enum ShywareError: Error, LocalizedError {
    case invalidManifest(String)
    case invalidInput(String)
    case apiError(String)
    case http(statusCode: Int, message: String)

    public var errorDescription: String? {
        switch self {
        case .invalidManifest(let m): return "Invalid shyconfig manifest: \(m)"
        case .invalidInput(let m):    return "Invalid input: \(m)"
        case .apiError(let m):        return "API error: \(m)"
        case .http(let code, let m):  return "HTTP \(code): \(m)"
        }
    }

    /// HTTP status code, if this error encodes one. Parses both the explicit
    /// `.http(statusCode:)` case and the legacy `.apiError("HTTP <code>")`
    /// message form so callers can branch uniformly.
    public var statusCode: Int? {
        switch self {
        case .http(let code, _): return code
        case .apiError(let m):
            let prefix = "HTTP "
            guard m.hasPrefix(prefix) else { return nil }
            let tail = m.dropFirst(prefix.count)
            let digits = tail.prefix(while: { $0.isNumber })
            return Int(digits)
        default: return nil
        }
    }

    public var isHTTP400: Bool { statusCode == 400 }
    public var isHTTP401: Bool { statusCode == 401 }
    public var isHTTP404: Bool { statusCode == 404 }
    public var isHTTP409: Bool { statusCode == 409 }
    public var isHTTP503: Bool { statusCode == 503 }
}

// randomHex is defined in CryptoUtils.swift (module-internal)

public struct VoteRecoverySession: Decodable, Sendable, Identifiable {
    public let sessionId: String
    public let url: String
    public var id: String { sessionId }
    enum CodingKeys: String, CodingKey { case sessionId = "session_id", url }
}
