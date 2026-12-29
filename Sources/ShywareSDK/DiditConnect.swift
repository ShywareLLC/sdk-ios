// DiditConnect.swift -- Didit once on this phone, for any tenant whose manifest
// names Didit: the phone commits to a secret only it holds, the tenant's server
// opens a Didit session carrying the commitment, and after approval the phone
// trades the session once for its device credential at the enclave. Every core
// (notes, voting, ...) then attests its own keys with that credential.
// NotesWallet and BallotWallet both start here. The Android twin is DiditConnect.kt.

import Foundation

public final class DiditConnect: @unchecked Sendable {
    public let tenant: String
    private let apiBase: String
    private let account: String
    private let authHeaders: @Sendable () async throws -> [String: String]
    private let idToken: @Sendable () async throws -> String
    private let gate: TenantEnrollmentClient
    private let pendingKey: String

    /// This phone's device credential, once verified.
    public private(set) var device: DiditDevice?
    public var isVerified: Bool { device != nil }
    public var pendingVerificationURL: URL? {
        (UserDefaults.standard.dictionary(forKey: pendingKey)?["url"] as? String).flatMap(URL.init(string:))
    }

    public init(tenant: String, apiBase: String, gateBase: String,
                authHeaders: @escaping @Sendable () async throws -> [String: String],
                idToken: @escaping @Sendable () async throws -> String, account: String = "holder") {
        self.tenant = tenant
        self.apiBase = apiBase.hasSuffix("/") ? String(apiBase.dropLast()) : apiBase
        self.account = account
        self.authHeaders = authHeaders
        self.idToken = idToken
        self.pendingKey = "\(tenant).didit.pending"
        self.gate = TenantEnrollmentClient(gateBase: gateBase)
        self.device = DiditDeviceStore.load(appId: tenant, account: account)
    }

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
        else { throw NotesWallet.Failure(message: "Start a verification first.") }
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

    /// Drops an open session and its secret, and this object's copy of the device
    /// credential (a wipe erases the stored credential with the SDK's stores).
    public func forget() {
        clearPending()
        device = nil
    }
}
