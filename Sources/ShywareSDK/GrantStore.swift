// GrantStore.swift -- the client of a grant store (web clients/grants createGrantStore, server
// adapters/server/grants.cjs mountGrantStore; Android GrantStore.kt): one sealed item per
// account, granted by owner-signed grants to addresses in the store's key directory. Nothing
// is stored here: the owner's key and a grantee's directory keys come from the account's split
// key (SplitKey.keyFor), re-derived on each device.
//
//   owner:   publish(ownerKey, entry) -> grantAll(ownerKey, purpose) -> grants() / revoke / erase()
//   grantee: register(keys) once, then access(keys) -> the entries granted and released, plus held
//
// keys = SealedVault.recipientKeys(sealKey:) of the grantee's own split key.

import Foundation

public struct GrantStoreError: Error, LocalizedError, Sendable {
    public let status: Int
    public let code: String?
    public let message: String
    public var errorDescription: String? { message }
}

public actor GrantStore {
    public typealias Headers = @Sendable () async throws -> [String: String]

    /// A grantee listed in the store's key directory.
    public struct Grantee: Sendable { public let address: String; public let kemPubHex: String; public let label: String? }
    /// One of the owner's grants, as the server lists it (with its read count).
    public struct Grant: Sendable, Identifiable {
        public let id: String
        public let grantee: String
        public let label: String?
        public let purpose: String
        public let createdAt: String?
        public let reads: Int
    }
    /// What was granted to this account and released, opened here.
    public struct Access { public let items: [(grant: [String: Any], entry: [String: Any])]; public let held: Int }

    public let scope: String
    private let base: String
    private let headers: Headers
    private let session: URLSession
    private var mine: SealedVault.OwnItem?

    /// base: the store's routes, e.g. "https://vote.thumbprint.us/api/solicitations".
    public init(base: String, scope: String, session: URLSession = .shared, headers: @escaping Headers) {
        self.base = base.hasSuffix("/") ? String(base.dropLast()) : base
        self.scope = scope
        self.session = session
        self.headers = headers
    }

    /// The account's own item, opened, or nil.
    public func item(ownerKey: Data) async throws -> SealedVault.OwnItem? {
        mine = try await ownItem(ownerKey)
        return mine
    }

    /// The item signer's public key (hex), for a store that asks for a vouch (mountGrantStore vouchSigner).
    public static func signerPublicKeyHex(ownerKey: Data) throws -> String { TenantBallot.pubHex(try SealedVault.grantSigner(ownerKey: ownerKey)) }

    /// Seals entry as the account's item, keeping the item (and so its grants) when one opens.
    /// vouch: the config's proof that the signer is this account's, when the store asks for one.
    @discardableResult
    public func publish(ownerKey: Data, entry: [String: Any], vouch: String? = nil) async throws -> SealedVault.OwnItem {
        let was: SealedVault.OwnItem?
        if let mine { was = mine } else { was = try await ownItem(ownerKey) }
        let it = was?.item ?? SealedVault.newItem()
        var body: [String: Any] = ["sealed": try SealedVault.sealItem(ownerKey: ownerKey, scope: scope, item: it, entry: entry)]
        if let vouch { body["vouch"] = vouch }
        _ = try await call("PUT", "/item", body)
        let own = SealedVault.OwnItem(item: it, entry: entry)
        mine = own
        return own
    }

    /// The addresses this account may grant to; `for` names one account, where the store allows it.
    public func grantees(for account: String? = nil) async throws -> [Grantee] {
        let path = account.map { "/keys?for=" + ($0.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? "") } ?? "/keys"
        return ((try await call("GET", path))["grantees"] as? [[String: Any]] ?? []).compactMap { g in
            guard let a = g["address"] as? String, let k = g["kem_pub"] as? String else { return nil }
            return Grantee(address: a, kemPubHex: k, label: g["label"] as? String)
        }
    }

    @discardableResult
    public func grant(ownerKey: Data, to grantee: Grantee, purpose: String) async throws -> [String: Any] {
        let it: SealedVault.OwnItem?
        if let mine { it = mine } else { it = try await ownItem(ownerKey) }
        guard let it else { throw GrantStoreError(status: 0, code: "no_item", message: "Publish the item first") }
        return try await call("POST", "/grants", ["grant": try SealedVault.makeGrant(ownerKey: ownerKey, scope: scope, item: it.item,
                                                                                      granteeKemPubHex: grantee.kemPubHex, purpose: purpose)])
    }

    /// Grants the item to every listed grantee (the server answers `already` for a live one).
    @discardableResult
    public func grantAll(ownerKey: Data, purpose: String) async throws -> [[String: Any]] {
        var out: [[String: Any]] = []
        for g in try await grantees() {
            var r = try await grant(ownerKey: ownerKey, to: g, purpose: purpose)
            r["address"] = g.address
            if let l = g.label { r["label"] = l }
            out.append(r)
        }
        return out
    }

    public func grants() async throws -> [Grant] {
        ((try await call("GET", "/grants"))["grants"] as? [[String: Any]] ?? []).compactMap { g in
            guard let id = g["grant_id"] as? String else { return nil }
            return Grant(id: id, grantee: g["grantee"] as? String ?? "", label: g["label"] as? String, purpose: g["purpose"] as? String ?? "",
                         createdAt: g["created_at"] as? String, reads: Int(Self.int64(g["reads"])))
        }
    }

    @discardableResult
    public func revoke(ownerKey: Data, grantId: String) async throws -> [String: Any] {
        let ts = SealedVault.now()
        let sig = try SealedVault.grantSigner(ownerKey: ownerKey).signature(for: SealedVault.revokeMessage(scope: scope, grantId: grantId, timestamp: ts))
        return try await call("POST", "/grants/revoke", ["grant_id": grantId, "timestamp": ts, "signature": sig.base64EncodedString()])
    }

    /// Revokes every live grant, then drops the item.
    @discardableResult
    public func erase() async throws -> [String: Any] {
        mine = nil
        return try await call("DELETE", "/item")
    }

    /// Publishes the grantee's directory key here, signed by its directory owner key.
    @discardableResult
    public func register(keys: SealedVault.RecipientKeys) async throws -> [String: Any] {
        let ts = SealedVault.now()
        let sig = try keys.owner.signature(for: SealedVault.directoryMessage(scope: scope, kemPubHex: keys.kem.kemPubHex, ownerPubHex: keys.ownerPubHex, timestamp: ts))
        return try await call("POST", "/keys", ["kem_pub": keys.kem.kemPubHex, "owner_pub": keys.ownerPubHex, "timestamp": ts, "signature": sig.base64EncodedString()])
    }

    /// What was granted to this account and released, opened with its keys; held = granted, not yet released.
    public func access(keys: SealedVault.RecipientKeys) async throws -> Access {
        let ts = SealedVault.now()
        let sig = try keys.owner.signature(for: SealedVault.accessMessage(scope: scope, address: keys.address, timestamp: ts))
        let out = try await call("POST", "/access", ["address": keys.address, "timestamp": ts, "signature": sig.base64EncodedString()])
        var items: [(grant: [String: Any], entry: [String: Any])] = []
        for row in out["items"] as? [[String: Any]] ?? [] {
            guard let grant = row["grant"] as? [String: Any], let sealed = row["sealed"] as? String,
                  let o = SealedVault.itemOf(sealed), o["item_id"] as? String == grant["item_id"] as? String, let ct = o["ct"] as? String,
                  let key = try? SealedVault.openGrant(keys: keys.kem, grant: grant),
                  let entry = try? SealedVault.openVault(key: key, scope: SealedVault.itemScope(scope), sealed: ct) else { continue }
            items.append((grant, entry))
        }
        return Access(items: items, held: Int(Self.int64(out["held"])))
    }

    // MARK: - internals

    private func ownItem(_ ownerKey: Data) async throws -> SealedVault.OwnItem? {
        guard let item = (try await call("GET", "/item"))["item"] as? [String: Any], let sealed = item["sealed"] as? String, !sealed.isEmpty else { return nil }
        return try? SealedVault.openOwnItem(ownerKey: ownerKey, scope: scope, sealed: sealed)
    }

    private static func int64(_ v: Any?) -> Int64 {
        if let n = v as? NSNumber { return n.int64Value }
        if let s = v as? String, let n = Int64(s) { return n }
        return 0
    }

    private func call(_ method: String, _ path: String, _ body: [String: Any]? = nil) async throws -> [String: Any] {
        guard let url = URL(string: base + path) else { throw GrantStoreError(status: 0, code: nil, message: "bad store URL") }
        var req = URLRequest(url: url)
        req.httpMethod = method
        for (k, v) in try await headers() { req.setValue(v, forHTTPHeaderField: k) }
        if let body {
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = try JSONSerialization.data(withJSONObject: body)
        }
        let (data, response) = try await session.data(for: req)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        let out = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        guard (200..<300).contains(status) else {
            throw GrantStoreError(status: status, code: out["code"] as? String, message: out["error"] as? String ?? "HTTP \(status)")
        }
        return out
    }
}
