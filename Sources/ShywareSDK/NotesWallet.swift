// NotesWallet.swift -- the one wire-notes flow on a phone, for every notes
// tenant (Oneway's stablecoin, Vaults' silo, ...). The app passes its sign-in
// (the headers and ID token of its own user pool) and declares only what is
// its own: tenant, server, asset, copy. The Android twin is NotesWallet.kt.
//
//   1. Didit once on this phone (startVerification / finishVerification): the
//      phone commits to a secret only it holds, the tenant's server opens a
//      Didit session carrying the commitment, and after approval the phone
//      trades the session once for its device credential at the enclave.
//   2. connect: the person's wire key from two halves, the enclave's and the
//      tenant's reconciling authority's, over Oblivious HTTP. It lives in
//      memory only: every launch, and every device of the person, derives the
//      same key, so there is one receive address and one balance per person.
//      This phone registers its own leaf in the tenant's member registry.
//   3. pay: the person's notes pay a receive address, change back to their
//      own, with one transfer proof made here (nullifiers and roots, never the
//      notes spent).
//   4. redeem: the server records a burn issuance on the tenant's own terms
//      (Vaults: warehouse and SKU), this phone pays it, the server co-signs.
//   5. mine: balance and history are found and opened on the device.
//   6. Devices: suspendThisDevice, suspendOtherDevices, resumeThisDevice
//      (registry tx 17, signed by the enclave, forwarded by the server).
//      Nothing earlier changes; a suspended device just can't send.

import Foundation

public final class NotesWallet: @unchecked Sendable {
    public struct Failure: LocalizedError {
        public let message: String
        public init(message: String) { self.message = message }
        public var errorDescription: String? { message }
    }

    public let tenant: String
    public let apiBase: String
    public let gateBase: String
    public let ledger: String
    public let notes: NotesClient
    private let account: String
    private let prefix: String
    private let authHeaders: @Sendable () async throws -> [String: String]
    private let idToken: @Sendable () async throws -> String
    private let gate: TenantEnrollmentClient
    private let deviceStore: KeychainNoteDeviceStore
    private let enclave: NotesClient.Enclave
    private let pendingKey: String

    /// The person's wire keys, in memory only (connect derives them again).
    public private(set) var keys: WireKeys?
    public private(set) var receiveAddress: [String: Any]?
    public private(set) var device: DiditDevice?
    /// This phone's leaf was published once and is gone from the registry: it can't send until resumed.
    public private(set) var isSuspended = false

    public var isConnected: Bool { keys != nil && receiveAddress != nil }
    public var pendingVerificationURL: URL? {
        (UserDefaults.standard.dictionary(forKey: pendingKey)?["url"] as? String).flatMap(URL.init(string:))
    }
    /// The receive address's id; the full address (receiveAddressJSON) is what payers paste.
    public var addressId: String? { receiveAddress.map(Notes.addressId) }
    public var receiveAddressJSON: String? {
        receiveAddress.flatMap { try? JSONSerialization.data(withJSONObject: $0, options: [.sortedKeys]) }.flatMap { String(data: $0, encoding: .utf8) }
    }

    /// ohttpKeyConfigsHex: the manifest's identity.attestation_service_ohttp_key_configs_hex.
    public init(tenant: String, apiBase: String, gateBase: String, ohttpKeyConfigsHex: [String],
                authHeaders: @escaping @Sendable () async throws -> [String: String],
                idToken: @escaping @Sendable () async throws -> String,
                ledger: String = "community", account: String = "holder", prefix: String = "/api/notes") throws {
        self.tenant = tenant
        self.apiBase = apiBase.hasSuffix("/") ? String(apiBase.dropLast()) : apiBase
        self.gateBase = gateBase
        self.ledger = ledger
        self.account = account
        self.prefix = prefix
        self.authHeaders = authHeaders
        self.idToken = idToken
        self.pendingKey = "\(tenant).didit.pending"
        self.gate = TenantEnrollmentClient(gateBase: gateBase)
        self.deviceStore = KeychainNoteDeviceStore(appId: tenant)
        self.notes = NotesClient(apiBase: self.apiBase, prefix: prefix, headers: { (try? await authHeaders()) ?? [:] })
        guard let keyConfig = ObliviousHTTP.preferredConfig(ohttpKeyConfigsHex.compactMap { Data(hexString: $0) })
        else { throw Failure(message: "shyconfig has no Oblivious HTTP key for the enclave") }
        self.enclave = NotesClient.sealedEnclave(gateBase: gateBase, keyConfig: keyConfig)
        self.device = DiditDeviceStore.load(appId: tenant, account: account)
    }

    // MARK: - Didit (once per phone)

    /// Opens a Didit session bound to a secret only this phone holds; returns the URL to visit.
    public func startVerification() async throws -> URL {
        let commitment = try EnrollmentSecretStore.commitment(for: account)
        let session = try await DiditSessionClient(serverBase: apiBase, headers: authHeaders).start(deviceCommitment: commitment)
        UserDefaults.standard.set(["sessionId": session.sessionId, "userId": session.userId, "url": session.url.absoluteString], forKey: pendingKey)
        return session.url
    }

    /// After Didit approves, trades the session (once) for this phone's device credential.
    /// - Returns: false while Didit hasn't approved yet.
    @discardableResult
    public func finishVerification() async throws -> Bool {
        guard let pending = UserDefaults.standard.dictionary(forKey: pendingKey) as? [String: String],
              let sessionId = pending["sessionId"], let userId = pending["userId"],
              let secret = EnrollmentSecretStore.secretHex(for: account)
        else { throw Failure(message: "Start a verification first.") }
        do {
            let enrolled = try await gate.enrollDeviceSecret(sessionId: sessionId, userId: userId, enrollmentSecretHex: secret, idToken: try await idToken())
            try DiditDeviceStore.save(enrolled, appId: tenant, account: account)
            device = enrolled
            clearPending()
            return true
        } catch let refusal as EnrollmentRefusal where refusal.status == 403 && refusal.code == nil {
            return false
        } catch let refusal as EnrollmentRefusal where ["declined", "session_used", "commitment_mismatch"].contains(refusal.code ?? "") {
            clearPending()
            throw refusal
        }
    }

    private func clearPending() {
        UserDefaults.standard.removeObject(forKey: pendingKey)
        EnrollmentSecretStore.clear(for: account)
    }

    // MARK: - Account

    /// Derives the person's wire keys, registers this phone if it isn't yet, and gets the
    /// person's receive address (the same on every device).
    public func connect() async throws {
        if isConnected { return }
        guard let device else { throw Failure(message: "Verify with Didit on this phone first.") }
        let wireKeys: WireKeys
        if let keys { wireKeys = keys } else {
            let probe = TenantEnrollment.newDeviceKey()
            var proof: [String: Any] = try TenantEnrollment.deviceProof(device: device, devicePubHex: probe.pubHex, scope: "\(tenant)/notes/wire")
            proof["voter_pub_key"] = probe.pubHex
            wireKeys = try await notes.fetchWireKey(enclave: enclave, ledger: ledger, tenant: tenant, proof: proof)
        }
        try await register(device: device, keys: wireKeys)
        let address: [String: Any]
        if let saved = deviceStore.address(tenant: tenant), saved["spend_point"] as? String == wireKeys.spendPointHex,
           saved["kem_pub"] as? String == wireKeys.kemPubHex {
            address = saved
        } else {
            let enrollment = try await gate.attestScope(device: device, devicePubHex: wireKeys.addressPubHex,
                                                        scope: Notes.receiveScope(tenant: tenant), ledger: ledger)
            address = try await notes.requestReceiveAddress(gateBase: gateBase, ledger: ledger, tenant: tenant, keys: wireKeys, enrollment: enrollment)
            try deviceStore.saveAddress(address, tenant: tenant)
        }
        keys = wireKeys
        receiveAddress = address
    }

    /// This phone's leaf, sent once; the gate publishes it with its next release.
    private func register(device: DiditDevice, keys: WireKeys) async throws {
        let secret = try deviceStore.secret(tenant: tenant)
        let leaf = Notes.deviceLeaf(deviceSecretHex: secret, keys: keys)
        let published = "\(tenant).registry.published.\(leaf)"
        if try await notes.registry().contains(leaf) {
            UserDefaults.standard.set(true, forKey: published)
            isSuspended = false
            return
        }
        if UserDefaults.standard.bool(forKey: published) { isSuspended = true; return }
        let key = TenantEnrollment.newDeviceKey()
        let enrollment = try await gate.attestScope(device: device, devicePubHex: key.pubHex,
                                                    scope: try Membership.registrationScope(commitment: leaf, tenant: tenant), ledger: ledger)
        let b = try await notes.beacon()
        let envelope = try Membership.registration(secretHex: secret, key: key.key, enrollment: enrollment,
                                                   beacon: TenantBallot.Beacon(hash: b.hash, height: b.height), pointHex: keys.spendPointHex)
        _ = try await post("/api/members/submit", envelope, fallback: "Registration refused", authorized: false)
    }

    // MARK: - Devices

    private func thisLeaf() throws -> String {
        guard let keys, let secret = deviceStore.existing(tenant: tenant) else { throw Failure(message: "Connect first.") }
        return Notes.deviceLeaf(deviceSecretHex: secret, keys: keys)
    }

    private func suspensionProof() throws -> [String: Any] {
        guard let device else { throw Failure(message: "Connect first.") }
        let probe = TenantEnrollment.newDeviceKey()
        var proof: [String: Any] = try TenantEnrollment.deviceProof(device: device, devicePubHex: probe.pubHex, scope: "\(tenant)/membership/registry")
        proof["voter_pub_key"] = probe.pubHex
        return proof
    }

    private var suspendURL: URL { URL(string: "\(apiBase)/api/members/suspend")! }

    /// Stops this phone sending until it is resumed. Its notes and past payments are unchanged.
    public func suspendThisDevice() async throws {
        _ = try await DeviceSuspension.suspend(enclave: enclave, txURL: suspendURL, ledger: ledger, tenant: tenant,
                                               suspend: [try thisLeaf()], proof: try suspensionProof())
        isSuspended = true
    }

    /// Stops every other device of the person sending; this phone keeps working. Returns how many.
    @discardableResult
    public func suspendOtherDevices() async throws -> Int {
        do {
            return try await DeviceSuspension.suspend(enclave: enclave, txURL: suspendURL, ledger: ledger, tenant: tenant,
                                                      keep: [try thisLeaf()], proof: try suspensionProof()).suspended.count
        } catch is DeviceSuspension.NotOwner { return 0 }
    }

    /// Registers this phone again with a new leaf (a new device secret); it can send once the gate publishes it.
    public func resumeThisDevice() async throws {
        guard let device, let keys, let address = receiveAddress else { throw Failure(message: "Connect first.") }
        deviceStore.forget(tenant: tenant)
        try deviceStore.saveAddress(address, tenant: tenant)
        isSuspended = false
        try await register(device: device, keys: keys)
    }

    // MARK: - Notes

    /// The person's unspent notes of the asset, found on the device. Empty before connect.
    public func mine(assetId: String) async throws -> [Notes.Owned] {
        guard let keys else { return [] }
        return try await notes.mine(assetId: assetId, keys: keys).notes
    }

    /// Pays `amount` to a pasted receive address, change back to the person's own.
    @discardableResult
    public func pay(assetId: String, recipientAddress: String, amount: Int64) async throws -> Notes.Envelope {
        guard let data = recipientAddress.trimmingCharacters(in: .whitespacesAndNewlines).data(using: .utf8),
              let payee = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any], payee["kem_pub"] != nil
        else { throw Failure(message: "Paste the recipient's whole receive address.") }
        let envelope = try await spend(assetId: assetId) { mine, own in try Notes.planPayment(mine: mine, amount: amount, payee: payee, changeAddress: own) }
        _ = try await notes.submit(envelope.envelope)
        return envelope
    }

    /// Redeems `amount`: the server records a burn issuance on the tenant's own `terms`, this phone
    /// pays the burn, the server co-signs and queues it. Returns the server's redemption record.
    @discardableResult
    public func redeem(assetId: String, amount: Int64, terms: [String: Any] = [:]) async throws -> [String: Any] {
        var body = terms; body["amount"] = amount
        let opened = try await post("\(prefix)/redemptions", body, fallback: "Redemption refused", authorized: true)
        guard let issuance = opened["issuance_id"] as? String, issuance.count == 64 else { throw Failure(message: "The server opened no burn.") }
        let envelope = try await spend(assetId: assetId, burn: issuance, burnAmount: amount) { mine, own in
            try Notes.planRedemption(mine: mine, amount: amount, changeAddress: own)
        }
        var out = try await post("\(prefix)/redeem", ["envelope": envelope.envelope], fallback: "Redemption refused", authorized: true)
        for (k, v) in opened where out[k] == nil { out[k] = v }
        return out
    }

    private func spend(assetId: String, burn: String? = nil, burnAmount: Int64 = 0,
                       plan: ([Notes.Owned], [String: Any]) throws -> (spend: [Notes.Owned], outputs: [Notes.Paid])) async throws -> Notes.Envelope {
        guard let own = receiveAddress, let keys, let secret = deviceStore.existing(tenant: tenant) else { throw Failure(message: "Connect first.") }
        if isSuspended { throw Failure(message: "This phone is suspended. Resume it to send again.") }
        let (mine, tree) = try await notes.mine(assetId: assetId, keys: keys)
        let p = try plan(mine, own)
        do {
            return try Notes.buildPay(assetId: assetId, beacon: try await notes.beacon(), keys: keys, deviceSecretHex: secret,
                                      registry: try await notes.registry(), tree: tree, spend: p.spend, outputs: p.outputs,
                                      burn: burn, burnAmount: burnAmount)
        } catch is Notes.NotRegistered {
            throw Failure(message: "This phone's registration hasn't been published yet, or it was suspended. Try again in a minute.")
        }
    }

    // MARK: - Public reads

    /// The asset's public record: name, decimals, supply (from the ledger alone).
    public func supply(assetId: String) async throws -> [String: Any] {
        try await get("/api/supply/\(assetId.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? assetId)", fallback: "Supply unavailable") as? [String: Any] ?? [:]
    }

    /// A public read of the tenant's server (no sign-in): a JSON object or array.
    public func get(_ path: String, fallback: String) async throws -> Any? {
        try await request(path, body: nil, fallback: fallback, authorized: false)
    }

    private func post(_ path: String, _ body: [String: Any], fallback: String, authorized: Bool) async throws -> [String: Any] {
        try await request(path, body: body, fallback: fallback, authorized: authorized) as? [String: Any] ?? [:]
    }

    private func request(_ path: String, body: [String: Any]?, fallback: String, authorized: Bool) async throws -> Any? {
        guard let url = URL(string: apiBase + path) else { throw Failure(message: fallback) }
        var req = URLRequest(url: url)
        if authorized { for (k, v) in try await authHeaders() { req.setValue(v, forHTTPHeaderField: k) } }
        if let body {
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = try JSONSerialization.data(withJSONObject: body)
        }
        let (data, response) = try await URLSession.shared.data(for: req)
        let out = try? JSONSerialization.jsonObject(with: data)
        guard (200..<300).contains((response as? HTTPURLResponse)?.statusCode ?? 0) else {
            throw Failure(message: (out as? [String: Any])?["error"] as? String ?? fallback)
        }
        return out
    }
}
