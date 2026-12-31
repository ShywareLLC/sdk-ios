// SplitKey.swift -- a key split between the IDV enclave and the tenant's reconciling authority,
// so neither alone holds it, re-derived on any device from the config's identity check (web
// clients/utilities/splitKey.js, Android SplitKey.kt).
//
//   1. The enclave (POST /split-key, Oblivious HTTP only) answers its half and a five-minute
//      ticket naming the person by a pseudonym it keys per scope, for a one-time ML-KEM-768 key.
//   2. The RA (its server's /wire-half, no sign-in) checks the ticket and returns its half sealed
//      to that one-time key.
//   3. key = sha256(label || enclave half || RA half).
//   4. With a passkey factor (OwnerFactor): owner key = sha256("shyware-owner-key-v1\0" || key || F).
//
// Scopes: "<tenant>/notes/wire" (a person's wire key, NotesClient) and
// "<tenant>/store/<bucket>/seal" (a store's default sealer, SealedVault).

import CryptoKit
import Foundation

public enum SplitKey {
    public static let storeSealLabel = "shyware-store-seal-key-v1\0"

    public static func storeSealScope(tenant: String, bucket: String) -> String { "\(tenant)/store/\(bucket)/seal" }

    public struct Halves: @unchecked Sendable {
        public let enclaveHalfHex: String
        public let raHalfHex: String
        /// The enclave's ticket (it names the person's pseudonym) and the owner-factor wraps the RA keeps.
        public let ticket: [String: Any]
        public let factorWraps: [OwnerFactor.Wrap]
        public init(enclaveHalfHex: String, raHalfHex: String, ticket: [String: Any] = [:], factorWraps: [OwnerFactor.Wrap] = []) {
            self.enclaveHalfHex = enclaveHalfHex; self.raHalfHex = raHalfHex; self.ticket = ticket; self.factorWraps = factorWraps
        }
    }

    /// The owner key and the split key it extends (web ownerKeysFor).
    public struct OwnerKeys: Sendable { public let key: Data; public let splitKey: Data }

    /// The owner key for scope: the split key, plus the passkey factor when factor is given. post sends
    /// a JSON body to the RA (raHalfURL for the half, raHalfURL + "/factor" to add a wrap).
    public static func ownerKeys(enclave: NotesClient.Enclave, raHalfURL: String, ledger: String, tenant: String, scope: String,
                                 proof: [String: Any], label: String = storeSealLabel, factor: PasskeyFactor?,
                                 post: @escaping @Sendable (String, [String: Any]) async throws -> [String: Any]) async throws -> OwnerKeys {
        let halves = try await fetchHalves(enclave: enclave, ledger: ledger, tenant: tenant, scope: scope, proof: proof) { ticket in
            try await post(raHalfURL, ["ticket": ticket])
        }
        let split = try key(label: label, halves)
        guard let factor else { return OwnerKeys(key: split, splitKey: split) }
        let ticketJSON = try JSONSerialization.data(withJSONObject: halves.ticket)
        let f = try await factor.unlock(tenant: tenant, person: halves.ticket["person"] as? String ?? "", wraps: halves.factorWraps) { w in
            let ticket = (try JSONSerialization.jsonObject(with: ticketJSON)) as? [String: Any] ?? [:]
            _ = try await post(raHalfURL + "/factor", ["ticket": ticket, "cred": w.cred, "wrap": w.wrap])
        }
        return OwnerKeys(key: try OwnerFactor.ownerKey(splitKey: split, factor: f), splitKey: split)
    }

    /// sha256(label || enclave half || RA half).
    public static func key(label: String, _ h: Halves) throws -> Data {
        guard let e = Data(hexString: h.enclaveHalfHex), e.count == 32, let r = Data(hexString: h.raHalfHex), r.count == 32 else {
            throw Notes.Refusal(message: "each half is 32 bytes")
        }
        return Data(SHA256.hash(data: Data(label.utf8) + e + r))
    }

    /// The key for scope, its RA half fetched from raHalfURL (a consumer's mountWireHalfRoute,
    /// no sign-in), as web splitKeyFor; with factor, the owner key (split key + passkey part).
    public static func keyFor(enclave: NotesClient.Enclave, raHalfURL: URL, ledger: String, tenant: String, scope: String,
                              proof: [String: Any], label: String = storeSealLabel, factor: PasskeyFactor? = nil,
                              session: URLSession = .shared) async throws -> Data {
        try await ownerKeys(enclave: enclave, raHalfURL: raHalfURL.absoluteString, ledger: ledger, tenant: tenant, scope: scope, proof: proof,
                            label: label, factor: factor) { url, body in
            guard let u = URL(string: url) else { throw Notes.Refusal(message: "bad RA URL") }
            var req = URLRequest(url: u)
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = try JSONSerialization.data(withJSONObject: body)
            let (data, response) = try await session.data(for: req)
            let out = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
            let status = (response as? HTTPURLResponse)?.statusCode ?? 0
            guard (200..<300).contains(status) else { throw Notes.Refusal(message: out["error"] as? String ?? "RA HTTP \(status)") }
            return out
        }.key
    }

    /// A Didit tenant's proof for one split-key request: this device's credential over a fresh
    /// ML-DSA-65 key (kept nowhere) and the scope.
    public static func diditProof(device: DiditDevice, scope: String) throws -> [String: Any] {
        let pub = TenantEnrollment.newDeviceKey().pubHex
        var p: [String: Any] = try TenantEnrollment.deviceProof(device: device, devicePubHex: pub, scope: scope)
        p["voter_pub_key"] = pub
        return p
    }

    /// Both halves for scope. enclave: a sealed way to the enclave (NotesClient.sealedEnclave). proof: the
    /// tenant's identity source for the scope (["id_token": ...] on sign-in tenants, a Didit device proof on
    /// Didit tenants). raHalf posts the ticket to the tenant's RA.
    public static func fetchHalves(enclave: NotesClient.Enclave, ledger: String, tenant: String, scope: String, proof: [String: Any],
                                   raHalf: ([String: Any]) async throws -> [String: Any]) async throws -> Halves {
        var seed = Data(count: 64)
        let status = seed.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 64, $0.baseAddress!) }
        guard status == errSecSuccess else { throw Notes.Refusal(message: "no randomness") }
        let kemPub = Notes.hex(try Notes.oneTimeKemPublicKey(seed: seed))
        var body = proof; body["ledger"] = ledger; body["tenant"] = tenant; body["scope"] = scope; body["kem_pub"] = kemPub
        let (code, out) = try await enclave("/split-key", body)
        guard (200..<300).contains(code) else { throw Notes.Refusal(message: out["error"] as? String ?? "Enclave HTTP \(code)") }
        guard let half = out["half"] as? String, Data(hexString: half)?.count == 32, let ticket = out["ticket"] as? [String: Any],
              ticket["tenant"] as? String == tenant, ticket["kem_pub"] as? String == kemPub, let person = ticket["person"] as? String,
              Data(hexString: person)?.count == 32
        else { throw Notes.Refusal(message: "unexpected split key response") }
        let sealed = try await raHalf(ticket)
        return Halves(enclaveHalfHex: half, raHalfHex: try Notes.openRaHalf(sealed, oneTimeSeed: seed, tenant: tenant, person: person),
                      ticket: ticket, factorWraps: OwnerFactor.wraps(in: sealed))
    }
}
