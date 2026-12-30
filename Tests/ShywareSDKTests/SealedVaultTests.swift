import CryptoKit
import XCTest
@testable import ShywareSDK

/// Vectors from @shyware/sdk (adapters/server/sealedVault.cjs, clients/utilities/ballotRules.js canonical), as Android's SealedVaultTest.
final class SealedVaultTests: XCTestCase {
    private func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }

    // Parsed by JSONSerialization, as a vault arrives from the server.
    private func vault() throws -> [String: Any] {
        let json = #"{"sessions":[],"history":[{"url":"https://duckduckgo.com/?q=caf%C3%A9","title":"café \"quoted\" \\ /slash\n","query":"café","at":1798636000123}],"details":{"name":"Zoë","email":"z@example.com"},"bookmarks":[{"url":"https://example.org","title":"Ex","at":1798636000124}],"b":true,"n":null}"#
        return try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
    }

    func testCanonicalMatchesTheWeb() throws {
        XCTAssertEqual(try SealedProgram.canonicalValue(try vault()),
            #"{"b":true,"bookmarks":[{"at":1798636000124,"title":"Ex","url":"https://example.org"}],"details":{"email":"z@example.com","name":"Zoë"},"history":[{"at":1798636000123,"query":"café","title":"café \"quoted\" \\ /slash\n","url":"https://duckduckgo.com/?q=caf%C3%A9"}],"n":null,"sessions":[]}"#)
    }

    func testCanonicalOfSwiftBuiltValues() throws {
        let built: [String: Any] = ["b": true, "a": [Int64(1), "x", NSNull()], "c": ["z": false]]
        XCTAssertEqual(try SealedProgram.canonicalValue(built), #"{"a":[1,"x",null],"b":true,"c":{"z":false}}"#)
        XCTAssertThrowsError(try SealedProgram.canonicalValue(["f": 1.5]))
    }

    func testSealMessageMatchesTheServer() throws {
        XCTAssertEqual(hex(try SealedVault.sealMessage(domain: "browser", tenant: "shybrowser-demo", bucket: "vault-1", timestamp: 1798636000,
                                                       vault: try vault(), replaces: String(repeating: "ab", count: 32))),
                       "1985b22a53027380165c10a1b9630bd499a2249a3f86a7c5deab4480c9a8fb96")
        XCTAssertEqual(hex(try SealedVault.sealMessage(domain: "browser", tenant: "shybrowser-demo", bucket: "vault-1", timestamp: 1798636000,
                                                       vault: try vault(), replaces: nil)),
                       "697eca714db102b5b0fd2032bb9733a4e23d0d7d1ff6988c1bc7a8f17414fc27")
    }

    func testOwnerHashAndKeyMessage() {
        XCTAssertEqual(SealedVault.ownerHash(devicePubHex: String(repeating: "cd", count: 16), scope: "shybrowser-demo/store/vault-1"),
                       "ab30a2e553678b711c93329e50efe885783905f78420829fa95adb49d9cadc6b")
        XCTAssertEqual(SealedVault.keyMessage(domain: "browser", op: "open", tenant: "shybrowser-demo", bucket: "vault-1", timestamp: 1798636000),
                       "browser-vault-open-v1:shybrowser-demo:vault-1:1798636000")
    }

    func testStoreReplaceEnvelope() throws {
        let key = VoterKey()
        let enrollment = ScopeAttestation(identityHash: String(repeating: "ee", count: 32), signatureHex: "sig", signedScope: nil, weight: nil)
        let beacon = TenantBallot.Beacon(hash: String(repeating: "AA", count: 32), height: 7)
        let env = try MessengerCrypto.twoListEnvelope(op: "replace", scope: "shybrowser-demo/store/vault-1", scopingId: "vault-1", key: key,
            enrollment: enrollment, beacon: beacon, payloadJSON: SealedVault.payloadJSON(String(repeating: "12", count: 32)),
            oldSubmissionId: String(repeating: "34", count: 32))
        let data = try XCTUnwrap(env.envelope["data"] as? [String: Any])
        XCTAssertEqual(env.envelope["op"] as? String, "replace")
        XCTAssertEqual(data["old_submission_id"] as? String, String(repeating: "34", count: 32))
        XCTAssertEqual(data["payload_json"] as? String, "{\"content_commitment\":\"\(String(repeating: "12", count: 32))\"}")
        XCTAssertThrowsError(try MessengerCrypto.twoListEnvelope(op: "replace", scope: "s", scopingId: "v", key: key, enrollment: enrollment, beacon: beacon, payloadJSON: "{}"))
        XCTAssertThrowsError(try MessengerCrypto.envelope(op: "replace", tenant: "t", conversationId: "c", key: key, enrollment: enrollment, beacon: beacon,
                                                          payloadJSON: "{}", oldSubmissionId: String(repeating: "34", count: 32)))
    }
}
