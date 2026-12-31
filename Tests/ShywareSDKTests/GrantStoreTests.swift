import CryptoKit
import XCTest
@testable import ShywareSDK

/// An in-memory grant store (adapters/server/grants.cjs routes), one owner and one grantee told apart by the bearer.
private final class GrantStoreStub: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var items: [String: String] = [:]          // uid -> sealed
    nonisolated(unsafe) static var keys: [(uid: String, address: String, kemPub: String)] = []
    nonisolated(unsafe) static var grants: [[String: Any]] = []           // grant + owner
    nonisolated(unsafe) static var released = true
    nonisolated(unsafe) static var reads = 0
    static func reset() { items = [:]; keys = []; grants = []; released = true; reads = 0 }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        var body: [String: Any] = [:]
        if let stream = request.httpBodyStream {
            stream.open(); defer { stream.close() }
            var data = Data(); var buf = [UInt8](repeating: 0, count: 65536)
            while stream.hasBytesAvailable { let n = stream.read(&buf, maxLength: buf.count); if n <= 0 { break }; data.append(buf, count: n) }
            body = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        }
        let uid = (request.value(forHTTPHeaderField: "Authorization") ?? "").replacingOccurrences(of: "Bearer ", with: "")
        let (status, out) = route(request.httpMethod ?? "GET", request.url!.path, uid, body)
        let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: ["Content-Type": "application/json"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: try! JSONSerialization.data(withJSONObject: out))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}

    private func route(_ method: String, _ path: String, _ uid: String, _ b: [String: Any]) -> (Int, [String: Any]) {
        let scope = "test/solicitations"
        switch (method, path.replacingOccurrences(of: "/api/s", with: "")) {
        case ("GET", "/item"): return (200, ["item": Self.items[uid].map { ["sealed": $0] } as Any? ?? NSNull()])
        case ("PUT", "/item"):
            let sealed = b["sealed"] as! String
            if let was = Self.items[uid].flatMap(SealedVault.itemOf), was["item_id"] as? String != SealedVault.itemOf(sealed)?["item_id"] as? String {
                Self.grants.removeAll { $0["item_id"] as? String == was["item_id"] as? String }
            }
            Self.items[uid] = sealed; return (200, ["ok": true])
        case ("DELETE", "/item"):
            Self.grants.removeAll { $0["_owner"] as? String == uid }; Self.items[uid] = nil; return (200, ["ok": true])
        case ("POST", "/keys"):
            let kem = b["kem_pub"] as! String, owner = b["owner_pub"] as! String, ts = (b["timestamp"] as! NSNumber).int64Value
            guard let sig = Data(base64Encoded: b["signature"] as! String), let pub = Data(hexString: owner),
                  (try? VoterKey.PublicKey(rawRepresentation: pub).isValidSignature(sig, for: SealedVault.directoryMessage(scope: scope, kemPubHex: kem, ownerPubHex: owner, timestamp: ts))) == true
            else { return (403, ["error": "bad signature"]) }
            Self.keys.append((uid, SealedVault.addressOf(kemPubHex: kem), kem)); return (200, ["ok": true])
        case ("GET", "/keys"):
            return (200, ["grantees": Self.keys.filter { $0.uid != uid }.map { ["address": $0.address, "kem_pub": $0.kemPub, "label": "Campaign"] }])
        case ("POST", "/grants"):
            var g = b["grant"] as! [String: Any]
            guard let sig = Data(base64Encoded: g["sig"] as! String), let pub = Data(hexString: g["signer"] as! String),
                  (try? VoterKey.PublicKey(rawRepresentation: pub).isValidSignature(sig, for: SealedVault.grantMessage(g))) == true else { return (403, ["error": "bad grant"]) }
            if let have = Self.grants.first(where: { $0["item_id"] as? String == g["item_id"] as? String && $0["grantee"] as? String == g["grantee"] as? String }) {
                return (200, ["ok": true, "grant_id": have["grant_id"]!, "already": true])
            }
            g["_owner"] = uid; Self.grants.append(g); return (200, ["ok": true, "grant_id": g["grant_id"]!])
        case ("GET", "/grants"):
            return (200, ["grants": Self.grants.filter { $0["_owner"] as? String == uid }.map {
                ["grant_id": $0["grant_id"]!, "grantee": $0["grantee"]!, "label": "Campaign", "purpose": $0["purpose"]!, "reads": Self.reads] }])
        case ("POST", "/grants/revoke"):
            Self.grants.removeAll { $0["grant_id"] as? String == b["grant_id"] as? String }; return (200, ["ok": true])
        case ("POST", "/access"):
            let address = b["address"] as! String
            let mine = Self.grants.filter { $0["grantee"] as? String == address }
            guard Self.released else { return (200, ["items": [], "held": mine.count]) }
            Self.reads += mine.count
            return (200, ["items": mine.map { g -> [String: Any] in
                var clean = g; clean["_owner"] = nil
                return ["grant": clean, "sealed": Self.items[g["_owner"] as! String]!] }, "held": 0])
        default: return (404, ["error": "no route"])
        }
    }
}

final class GrantStoreTests: XCTestCase {
    /// Web vectors (clients/sealedVault recipientKeys and clients/grants directoryMessage).
    func testRecipientKeysAndDirectoryMessageMatchWeb() throws {
        let k = try SealedVault.recipientKeys(sealKey: Data(repeating: 7, count: 32))
        XCTAssertEqual(k.address, "9fed2ee260edfe9b890a87b0cf86045829edc0e36afc3a0ea77e8aa0c59f7728")
        XCTAssertEqual(Notes.hex(Data(SHA256.hash(data: k.owner.publicKey.rawRepresentation))), "a82a043f00438a7a76bbd0a29bc88ffa5035b2cfc2eebeca8d51d2e69d714c82")
        XCTAssertEqual(Notes.hex(SealedVault.directoryMessage(scope: "thumbprint/solicitations", kemPubHex: "ab", ownerPubHex: "cd", timestamp: 1700000000)),
                       "58cd5e760e2f1f50fed8f004af6058d825c8dda996f0f78e875a6cf3a0754815")
    }

    private func store(_ uid: String) -> GrantStore {
        let c = URLSessionConfiguration.ephemeral
        c.protocolClasses = [GrantStoreStub.self]
        return GrantStore(base: "https://example.invalid/api/s", scope: "test/solicitations", session: URLSession(configuration: c)) { ["Authorization": "Bearer \(uid)"] }
    }

    func testOwnerGrantsAndGranteeOpens() async throws {
        GrantStoreStub.reset()
        let ownerKey = Data(repeating: 1, count: 32)
        let campaign = try SealedVault.recipientKeys(sealKey: Data(repeating: 2, count: 32))
        let seller = store("seller"), buyer = store("campaign")

        _ = try await buyer.register(keys: campaign)
        let first = try await seller.publish(ownerKey: ownerKey, entry: ["v": 1, "email": "a@example.invalid"])
        let granted = try await seller.grantAll(ownerKey: ownerKey, purpose: "solicitation")
        XCTAssertEqual(granted.count, 1)
        XCTAssertNil(granted[0]["already"])
        let twice = try await seller.grantAll(ownerKey: ownerKey, purpose: "solicitation")
        XCTAssertEqual(twice[0]["already"] as? Bool, true)
        XCTAssertFalse(GrantStoreStub.items["seller"]!.contains("a@example.invalid"))

        GrantStoreStub.released = false
        let held = try await buyer.access(keys: campaign)
        XCTAssertEqual(held.items.count, 0); XCTAssertEqual(held.held, 1)

        GrantStoreStub.released = true
        let open = try await buyer.access(keys: campaign)
        XCTAssertEqual(open.items.first?.entry["email"] as? String, "a@example.invalid")

        // A re-seal keeps the item and its grant.
        let again = try await seller.publish(ownerKey: ownerKey, entry: ["v": 1, "email": "b@example.invalid"])
        XCTAssertEqual(again.item.id, first.item.id)
        let updated = try await buyer.access(keys: campaign)
        XCTAssertEqual(updated.items.first?.entry["email"] as? String, "b@example.invalid")
        // A fresh store (new device) re-opens the owner's card from the same key.
        let reopened = try await store("seller").item(ownerKey: ownerKey)
        XCTAssertEqual(reopened?.entry["email"] as? String, "b@example.invalid")

        let mine = try await seller.grants()
        XCTAssertEqual(mine.count, 1); XCTAssertEqual(mine[0].reads, 2)
        _ = try await seller.revoke(ownerKey: ownerKey, grantId: mine[0].id)
        let afterRevoke = try await buyer.access(keys: campaign)
        XCTAssertEqual(afterRevoke.items.count, 0)

        _ = try await seller.grantAll(ownerKey: ownerKey, purpose: "solicitation")
        _ = try await seller.erase()
        XCTAssertNil(GrantStoreStub.items["seller"]); XCTAssertTrue(GrantStoreStub.grants.isEmpty)
    }

    func testDiditProofCoversAFreshKey() throws {
        let device = DiditDevice(userId: "u", deviceId: "d", secretHex: String(repeating: "11", count: 32), identityKeyHex: String(repeating: "22", count: 32))
        let p = try SplitKey.diditProof(device: device, scope: "thumbprint/store/solicitations/seal")
        XCTAssertEqual((p["voter_pub_key"] as? String)?.count, 3904)
        XCTAssertEqual(p["user_id"] as? String, "u"); XCTAssertEqual((p["mac"] as? String)?.count, 64)
    }
}
