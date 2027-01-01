// DeviceMemory.swift -- one device memory client for every relay (core api/guard devicememory.go):
// Thumbprint's relay and every community tenant's. The App Attest key is registered with the app's
// identity, each write carries an assertion over its exact bytes, and the app's tripwire report
// can suspend the key.
//
// On community tenants the suspension lives on the member registry (one suspension, two triggers):
// the phone binds its App Attest key to its own registry leaf at the enclave (bindTenant: the
// relay's signed key token, the leaf and the identity proof, over Oblivious HTTP, so the relay
// never sees the leaf next to the key). A tripped bound key suspends the leaf on chain (tx 17),
// and only the registry's reinstatement puts it back (DeviceSuspension.reinstate, tx 19: the
// enclave after the identity check plus the tenant RA). Thumbprint's relay still reinstates its
// own keys with two signatures over one approval (reinstate below) until its chain moves too.
//
// Nothing here is kept on the phone beyond the App Attest key id, which is re-issuable.

import Foundation

public enum DeviceMemory {
    /// Thumbprint's relay's per-key reinstatement (community tenants reinstate on the registry).
    public static let reinstateContract = "shyware-device-reinstate-v1"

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

    /// The relay's signed key token for this phone's App Attest key (POST /attest/key-token under
    /// an assertion over its bytes): what the enclave's /membership/bind takes as proof of the key.
    public static func keyToken(assertion: Assertion, relay: Relay) async throws -> [String: String] {
        let body = Data("{}".utf8)
        let (status, out) = try await relay("/attest/key-token", body, asserted(try await assertion(body)))
        guard (200..<300).contains(status), let token = out["key_token"] as? String, let sig = out["key_token_sig"] as? String
        else { throw TwoListRefusal(status: status, body: out) }
        return ["key_token": token, "key_token_sig": sig]
    }

    /// Binds this phone's key for a community tenant's relay to its registry leaf (commitment) at
    /// the enclave. proof: the tenant's identity source for "<tenant>/membership/registry" (an
    /// id_token on sign-in tenants, TenantEnrollment.deviceProof plus voter_pub_key on Didit
    /// tenants); enclave: NotesClient.sealedEnclave (Oblivious HTTP). One binding per key.
    public static func bindTenant(provider: AppAttestProvider, ledgerBase: String, ledger: String, tenant: String, commitment: String,
                                  proof: [String: Any], enclave: NotesClient.Enclave, session: URLSession = .shared) async throws {
        try await provider.attestKey()
        let token = try await keyToken(assertion: assertion(provider), relay: relay(base: ledgerBase, session: session))
        var body = proof
        body["ledger"] = ledger; body["tenant"] = tenant; body["commitment"] = commitment
        for (k, v) in token { body[k] = v }
        let (code, out) = try await enclave("/membership/bind", body)
        guard (200..<300).contains(code), out["bound"] as? Bool == true else { throw TwoListRefusal(status: code, body: out) }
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
