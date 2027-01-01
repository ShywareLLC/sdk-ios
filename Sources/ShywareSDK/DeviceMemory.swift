// DeviceMemory.swift -- one device memory client for every relay (core api/guard devicememory.go):
// Thumbprint's relay and every community tenant's. The App Attest key is registered with the app's
// identity, each write carries an assertion over its exact bytes, the app's tripwire report can
// suspend the key, and a suspended key is reinstated only with two signatures over one approval:
//
//   1. the config's identity check, after which the IDV enclave signs the approval
//      (Thumbprint: a portrait-matched Didit scan through its relay, /attest/reinstate/approve;
//      sign-in tenants: the account's ID token; Didit tenants: a credential enrolled after the
//      suspension, both at the enclave's POST /attest/tenant/reinstate over Oblivious HTTP);
//   2. the config's reconciling authority co-signs it once (Thumbprint: /ra/device-reinstate on its
//      relay; tenants: <ledgerBase>/device-reinstate);
//   3. the relay reinstates the key on both (/attest/reinstate, under an assertion by the key being reinstated).
//
// Nothing here is kept on the phone beyond the App Attest key id, which is re-issuable.

import Foundation

public enum DeviceMemory {
    public static let reinstateContract = "shyware-device-reinstate-v1"
    public static func reinstateScope(tenant: String) -> String { "\(tenant)/devices/reinstate" }

    /// The App Attest key for one tenant's relay, registered at <ledgerBase>/attest/register.
    public static func provider(ledgerBase: String, session: URLSession = .shared) -> AppAttestProvider {
        let root = ledgerBase.hasSuffix("/") ? String(ledgerBase.dropLast()) : ledgerBase
        return AppAttestProvider(storageKey: "shyware.appAttest.keyId.\(root)",
                                 registrationURL: URL(string: root + "/attest/register"), session: session)
    }

    /// TwoListSubmitter's bodyHeaders: an assertion over each request's exact bytes. Where App Attest
    /// is unavailable or the relay keeps no memory for this app, no headers: the relay then applies
    /// the manifest's no-token fallback (write-only).
    public static func bodyHeaders(_ provider: AppAttestProvider) -> @Sendable (Data) async throws -> [String: String] {
        let box = ProviderBox(provider)
        return { body in
            guard !box.gaveUp, box.provider.isSupported else { return [:] }
            guard (try? await box.provider.attestKey()) != nil else { box.gaveUp = true; return [:] }
            guard let token = try? await box.provider.attestToken(requestData: body) else { return [:] }
            return ["X-Attest-Platform": "ios", "X-Attest-Token": String(decoding: token, as: UTF8.self)]
        }
    }

    /// How one request reaches a relay: (path under its base, exact body, headers) -> (status, JSON).
    public typealias Relay = @Sendable (String, Data, [String: String]) async throws -> (Int, [String: Any])

    /// Posts to base + path. A request carrying an assertion goes as application/octet-stream, so a
    /// consumer proxy forwards its bytes untouched; the rest as JSON. headers: added to every request
    /// (Thumbprint's relay: the signed-in account's bearer token).
    public static func relay(base: String, headers: [String: String] = [:], session: URLSession = .shared) -> Relay {
        let root = base.hasSuffix("/") ? String(base.dropLast()) : base
        return { path, body, extra in
            guard let url = URL(string: root + path) else { throw EnclaveAttestationError.invalidURL }
            var req = URLRequest(url: url)
            req.httpMethod = "POST"
            req.httpBody = body
            req.setValue(extra["X-Attest-Token"] == nil ? "application/json" : "application/octet-stream", forHTTPHeaderField: "Content-Type")
            for (k, v) in headers.merging(extra, uniquingKeysWith: { $1 }) { req.setValue(v, forHTTPHeaderField: k) }
            let (data, response) = try await session.data(for: req)
            return ((response as? HTTPURLResponse)?.statusCode ?? 0, (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:])
        }
    }

    public typealias Assertion = @Sendable (Data) async throws -> String

    static func asserted(_ token: String) -> [String: String] { ["X-Attest-Platform": "ios", "X-Attest-Token": token] }

    /// Sends the tripwire report under an assertion over its bytes. Returns whether the relay now holds
    /// this key as suspended.
    @discardableResult
    public static func reportIntegrity(_ report: DeviceIntegrityReport = DeviceIntegrity.assess(),
                                       assertion: Assertion, relay: Relay) async throws -> Bool {
        var report = report
        if report.deviceToken == nil { report.deviceToken = await DeviceIntegrity.deviceCheckToken() }
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        let body = try encoder.encode(report)
        let (status, out) = try await relay("/attest/integrity", body, asserted(try await assertion(body)))
        guard (200..<300).contains(status) else { throw TwoListRefusal(status: status, body: out) }
        return out["suspended"] as? Bool ?? false
    }

    /// Steps 2 and 3, the same for every config: the RA co-signs the enclave's approval (raPath on the
    /// relay), then the relay reinstates the key on both. Returns true when the relay reinstated it.
    @discardableResult
    public static func reinstate(approval: [String: Any], keyId: String, raPath: String,
                             assertion: Assertion, relay: Relay) async throws -> Bool {
        guard approval["contract"] as? String == reinstateContract, approval["key_id"] as? String == keyId, approval["sig"] is String
        else { throw TwoListRefusal(status: 502, body: ["error": "Not a device reinstatement approval for this key"]) }
        let (raCode, cosigned) = try await relay(raPath, try JSONSerialization.data(withJSONObject: ["approval": approval]), [:])
        guard (200..<300).contains(raCode), let raSig = cosigned["ra_sig"] as? String else { throw TwoListRefusal(status: raCode, body: cosigned) }
        var body: [String: Any] = ["approval": approval, "ra_sig": raSig]
        if let token = await DeviceIntegrity.deviceCheckToken() { body["device_token"] = token }
        let bytes = try JSONSerialization.data(withJSONObject: body, options: .sortedKeys)
        let (status, out) = try await relay("/attest/reinstate", bytes, asserted(try await assertion(bytes)))
        guard (200..<300).contains(status) else { throw TwoListRefusal(status: status, body: out) }
        return out["reinstated"] as? Bool ?? true
    }

    /// Step 1 on a community tenant: the enclave's approval for the person behind proof
    /// (["id_token": ...] on a sign-in tenant; SplitKey.diditProof(device:, scope: reinstateScope(tenant:))
    /// right after a fresh DiditConnect scan on a Didit tenant).
    public static func tenantApproval(keyId: String, ledger: String, tenant: String, proof: [String: Any],
                                      enclave: NotesClient.Enclave) async throws -> [String: Any] {
        var ask = proof
        ask["ledger"] = ledger; ask["tenant"] = tenant; ask["key_id"] = keyId
        if proof["id_token"] == nil { ask["scope"] = reinstateScope(tenant: tenant) }
        let (code, approved) = try await enclave("/attest/tenant/reinstate", ask)
        guard (200..<300).contains(code), let approval = approved["approval"] as? [String: Any],
              approval["tenant"] as? String == tenant, approval["ledger"] as? String == ledger
        else { throw TwoListRefusal(status: code == 200 ? 502 : code, body: approved) }
        return approval
    }

    /// A community tenant's whole reinstatement with this phone's key for that relay.
    @discardableResult
    public static func reinstateTenant(provider: AppAttestProvider, ledgerBase: String, ledger: String, tenant: String,
                                   proof: [String: Any], enclave: NotesClient.Enclave, session: URLSession = .shared) async throws -> Bool {
        let keyId = try await provider.attestKey()
        let approval = try await tenantApproval(keyId: keyId, ledger: ledger, tenant: tenant, proof: proof, enclave: enclave)
        return try await reinstate(approval: approval, keyId: keyId, raPath: "/device-reinstate", assertion: assertion(provider),
                               relay: relay(base: ledgerBase, session: session))
    }

    /// A community tenant's tripwire report with this phone's key for that relay.
    @discardableResult
    public static func reportIntegrity(provider: AppAttestProvider, ledgerBase: String, session: URLSession = .shared) async throws -> Bool {
        try await provider.attestKey()
        return try await reportIntegrity(assertion: assertion(provider), relay: relay(base: ledgerBase, session: session))
    }

    static func assertion(_ provider: AppAttestProvider) -> Assertion {
        let box = ProviderBox(provider)
        return { String(decoding: try await box.provider.attestToken(requestData: $0), as: UTF8.self) }
    }

    final class ProviderBox: @unchecked Sendable {
        let provider: AppAttestProvider
        var gaveUp = false
        init(_ p: AppAttestProvider) { provider = p }
    }
}
