// TenantDeviceMemory.swift -- device memory on a community tenant's relay (core
// embodiments/shyware/api device_memory.go), the same memory Thumbprint's relay keeps:
// the App Attest key is registered with the tenant's app identity, every write carries
// an assertion over its exact bytes, the app's tripwire report can block the key, and a
// blocked key is cleared only by the config's own identity check:
//
//   1. the enclave (POST /attest/tenant/clear, Oblivious HTTP) approves the clear for the
//      person behind this sign-in (sign-in tenants: the ID token) or behind a Didit device
//      credential enrolled in the last 15 minutes (Didit tenants: a fresh DiditConnect scan);
//   2. the tenant's reconciling authority co-signs that approval once (<ledgerBase>/device-clear);
//   3. the relay clears the key on both signatures (<ledgerBase>/attest/clear, under an
//      assertion by the key being cleared).
//
// Nothing here is kept on the phone beyond the App Attest key id, which is re-issuable.

import Foundation

public enum TenantDeviceMemory {
    public static let clearContract = "shyware-device-clear-v1"
    public static func clearScope(tenant: String) -> String { "\(tenant)/devices/clear" }

    /// The App Attest key for one tenant's relay, registered at <ledgerBase>/attest/register.
    public static func provider(ledgerBase: String, session: URLSession = .shared) -> AppAttestProvider {
        let root = ledgerBase.hasSuffix("/") ? String(ledgerBase.dropLast()) : ledgerBase
        return AppAttestProvider(storageKey: "shyware.appAttest.keyId.\(root)",
                                 registrationURL: URL(string: root + "/attest/register"), session: session)
    }

    /// TwoListSubmitter's bodyHeaders for a tenant relay: an assertion over each request's exact
    /// bytes. Where App Attest is unavailable (simulator, older devices) or the ceremony fails,
    /// no headers: the relay then applies the manifest's no-token fallback (write-only).
    public static func bodyHeaders(_ provider: AppAttestProvider) -> @Sendable (Data) async throws -> [String: String] {
        let box = ProviderBox(provider)
        return { body in
            // A relay without device memory for this app refuses the registration: stop asking this run.
            guard !box.gaveUp, box.provider.isSupported else { return [:] }
            guard (try? await box.provider.attestKey()) != nil else { box.gaveUp = true; return [:] }
            guard let token = try? await box.provider.attestToken(requestData: body) else { return [:] }
            return ["X-Attest-Platform": "ios", "X-Attest-Token": String(decoding: token, as: UTF8.self)]
        }
    }

    /// How one request reaches the relay: (path under ledgerBase, exact body, headers) -> (status, JSON).
    public typealias Relay = @Sendable (String, Data, [String: String]) async throws -> (Int, [String: Any])

    /// Posts raw bytes (application/octet-stream, so the consumer proxy forwards them untouched).
    public static func relay(ledgerBase: String, session: URLSession = .shared) -> Relay {
        let root = ledgerBase.hasSuffix("/") ? String(ledgerBase.dropLast()) : ledgerBase
        return { path, body, headers in
            guard let url = URL(string: root + path) else { throw EnclaveAttestationError.invalidURL }
            var req = URLRequest(url: url)
            req.httpMethod = "POST"
            req.httpBody = body
            req.setValue(path == "/device-clear" ? "application/json" : "application/octet-stream", forHTTPHeaderField: "Content-Type")
            for (k, v) in headers { req.setValue(v, forHTTPHeaderField: k) }
            let (data, response) = try await session.data(for: req)
            return ((response as? HTTPURLResponse)?.statusCode ?? 0, (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:])
        }
    }

    /// Sends the tripwire report under an assertion over its bytes. Returns whether the relay now
    /// holds this key as blocked.
    @discardableResult
    public static func reportIntegrity(_ report: DeviceIntegrityReport = DeviceIntegrity.assess(), keyId: String,
                                       assertion: @Sendable (Data) async throws -> String, relay: Relay) async throws -> Bool {
        var report = report
        if report.deviceToken == nil { report.deviceToken = await DeviceIntegrity.deviceCheckToken() }
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        let body = try encoder.encode(report)
        let (status, out) = try await relay("/attest/integrity", body, ["X-Attest-Platform": "ios", "X-Attest-Token": try await assertion(body)])
        guard (200..<300).contains(status) else { throw TwoListRefusal(status: status, body: out) }
        return out["blocked"] as? Bool ?? false
    }

    /// Clears this phone's blocked key. proof: the tenant's identity source (["id_token": ...] on a
    /// sign-in tenant; SplitKey.diditProof(device:, scope: clearScope(tenant:)) right after a fresh
    /// DiditConnect scan on a Didit tenant). Returns true when the relay cleared the key.
    @discardableResult
    public static func clear(keyId: String, ledger: String, tenant: String, proof: [String: Any],
                             enclave: NotesClient.Enclave, assertion: @Sendable (Data) async throws -> String,
                             relay: Relay) async throws -> Bool {
        var ask = proof
        ask["ledger"] = ledger; ask["tenant"] = tenant; ask["key_id"] = keyId
        if proof["id_token"] == nil { ask["scope"] = clearScope(tenant: tenant) }
        let (code, approved) = try await enclave("/attest/tenant/clear", ask)
        guard (200..<300).contains(code), let approval = approved["approval"] as? [String: Any],
              approval["contract"] as? String == clearContract, approval["tenant"] as? String == tenant,
              approval["ledger"] as? String == ledger, approval["key_id"] as? String == keyId
        else { throw TwoListRefusal(status: code == 200 ? 502 : code, body: approved) }

        let (raCode, cosigned) = try await relay("/device-clear", try JSONSerialization.data(withJSONObject: ["approval": approval]), [:])
        guard (200..<300).contains(raCode), let raSig = cosigned["ra_sig"] as? String else { throw TwoListRefusal(status: raCode, body: cosigned) }

        var body: [String: Any] = ["approval": approval, "ra_sig": raSig]
        if let token = await DeviceIntegrity.deviceCheckToken() { body["device_token"] = token }
        let bytes = try JSONSerialization.data(withJSONObject: body, options: .sortedKeys)
        let (status, out) = try await relay("/attest/clear", bytes, ["X-Attest-Platform": "ios", "X-Attest-Token": try await assertion(bytes)])
        guard (200..<300).contains(status) else { throw TwoListRefusal(status: status, body: out) }
        return out["cleared"] as? Bool ?? true
    }

    /// The same two calls with the phone's own App Attest key.
    @discardableResult
    public static func reportIntegrity(provider: AppAttestProvider, ledgerBase: String, session: URLSession = .shared) async throws -> Bool {
        let keyId = try await provider.attestKey()
        let box = ProviderBox(provider)
        return try await reportIntegrity(keyId: keyId, assertion: { String(decoding: try await box.provider.attestToken(requestData: $0), as: UTF8.self) },
                                         relay: relay(ledgerBase: ledgerBase, session: session))
    }

    @discardableResult
    public static func clear(provider: AppAttestProvider, ledgerBase: String, ledger: String, tenant: String, proof: [String: Any],
                             enclave: NotesClient.Enclave, session: URLSession = .shared) async throws -> Bool {
        let keyId = try await provider.attestKey()
        let box = ProviderBox(provider)
        return try await clear(keyId: keyId, ledger: ledger, tenant: tenant, proof: proof, enclave: enclave,
                               assertion: { String(decoding: try await box.provider.attestToken(requestData: $0), as: UTF8.self) },
                               relay: relay(ledgerBase: ledgerBase, session: session))
    }

    private final class ProviderBox: @unchecked Sendable {
        let provider: AppAttestProvider
        var gaveUp = false
        init(_ p: AppAttestProvider) { provider = p }
    }
}
