import XCTest
@testable import ShywareSDK

final class MembershipTests: XCTestCase {
    // Shared with core protocol/zkmembership and the web SDK.
    func testHashesAreTheChains() throws {
        XCTAssertEqual(try Membership.commitment(secretHex: String(repeating: "01", count: 32)), "6d0101331c05483ff041c34d3585cb4b85ba374a193add249a06de21548a7475")
        XCTAssertEqual(try Membership.tag(secretHex: String(repeating: "01", count: 32), pollId: "poll-1"), "f736db73797906612df2c03e6b2f776447487048d41af8093c36ee719daac86c")
    }

    func testAMemberProvesACastAndNothingElseVerifies() throws {
        let mine = Membership.newSecret()
        let leaves = [try Membership.commitment(secretHex: Membership.newSecret()), try Membership.commitment(secretHex: mine), try Membership.commitment(secretHex: Membership.newSecret())]
        let root = try Membership.root(leaves: leaves)
        let pub = String(repeating: "ab", count: 1952), nonce = String(repeating: "cd", count: 32)
        let t0 = Date()
        let p = try Membership.prove(secretHex: mine, leaves: leaves, expectedRoot: root, pollId: "p1", voterPubHex: pub, nonceHex: nonce)
        print("membership proof: \(Data(base64Encoded: p.proofBase64)!.count) bytes in \(Date().timeIntervalSince(t0))s")
        XCTAssertTrue(Membership.verify(p, pollId: "p1", voterPubHex: pub, nonceHex: nonce))
        XCTAssertFalse(Membership.verify(p, pollId: "p2", voterPubHex: pub, nonceHex: nonce))
        XCTAssertFalse(Membership.verify(p, pollId: "p1", voterPubHex: pub, nonceHex: String(repeating: "ef", count: 32)))
        XCTAssertThrowsError(try Membership.prove(secretHex: Membership.newSecret(), leaves: leaves, expectedRoot: root, pollId: "p1", voterPubHex: pub, nonceHex: nonce))
    }
}
