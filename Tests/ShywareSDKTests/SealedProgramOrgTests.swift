import XCTest
@testable import ShywareSDK

final class SealedProgramOrgTests: XCTestCase {
    func testSealedTermsMessageMatchesWeb() {
        let m = SealedProgram.sealedTermsMessage(domain: "yard", tenant: "shylots-yard", pollId: "l1", ballotId: String(repeating: "c", count: 64), sealed: "SEALED", grantId: String(repeating: "ab", count: 16))
        XCTAssertEqual(m.map { String(format: "%02x", $0) }.joined(), "eadd114ad7f8adcbcb85eb3ee8c14eaed01526e9b3f959667ab380c6d4be7ec2")
        XCTAssertEqual(SealedProgram.termsScope(tenant: "shylots-yard", domain: "yard", pollId: "l1"), "shylots-yard/yard/l1/terms")
    }

    func testTermsSealedToAnOrgOpenWithTheOrgKeyAndTheOwnerKey() throws {
        let owner = Data(repeating: 7, count: 32)
        let org = try SealedVault.recipientKeys(sealKey: Data(repeating: 5, count: 32))
        let scope = SealedProgram.termsScope(tenant: "shylots-yard", domain: "yard", pollId: "l1")
        let entry: [String: Any] = ["terms": ["choice": "bid", "amount_cents": 500], "salt": String(repeating: "d", count: 64)]
        let item = SealedVault.newItem()
        let sealed = try SealedVault.sealItem(ownerKey: owner, scope: scope, item: item, entry: entry)
        let grant = try SealedVault.makeGrant(ownerKey: owner, scope: scope, item: item, granteeKemPubHex: org.kem.kemPubHex, purpose: "yard terms")
        XCTAssertEqual(grant["grantee"] as? String, org.address)
        let outer = try JSONSerialization.jsonObject(with: Data(base64Encoded: sealed)!) as! [String: Any]
        XCTAssertFalse(String(data: Data(base64Encoded: sealed)!, encoding: .utf8)!.contains("amount_cents"))
        let key = try SealedVault.openGrant(keys: org.kem, grant: grant)
        let opened = try SealedVault.openVault(key: key, scope: SealedVault.itemScope(scope), sealed: outer["ct"] as! String)
        XCTAssertEqual((opened["terms"] as? [String: Any])?["amount_cents"] as? Int, 500)
        let own = try SealedVault.openOwnItem(ownerKey: owner, scope: scope, sealed: sealed)
        XCTAssertEqual((own.entry["terms"] as? [String: Any])?["choice"] as? String, "bid")
    }
}
