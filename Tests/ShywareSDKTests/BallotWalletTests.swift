import XCTest
@testable import ShywareSDK

final class BallotWalletTests: XCTestCase {
    /// The ledger names a ballot's key the way the core and the Android SDK do (one rule, VotingClient).
    func testOwnerHashMatchesTheCoreRule() {
        // sha256("partition-migration-auth:ab:poll-1"), as Android's ballotOwnerCommitment computes it.
        XCTAssertEqual(VotingClient.ballotOwnerCommitment(publicKeyHex: "ab", pollId: "poll-1"), "f588e74e09ea90d01b746f9eb41a69e9d082b192850137fcb00e29702047fbe9")
        XCTAssertEqual(VotingClient.ballotOwnerCommitment(publicKeyHex: "ab", pollId: "poll-1").count, 64)
        XCTAssertNotEqual(VotingClient.ballotOwnerCommitment(publicKeyHex: "ab", pollId: "poll-1"), VotingClient.ballotOwnerCommitment(publicKeyHex: "ab", pollId: "poll-2"))
    }

    func testANewWalletIsNotVerifiedAndKeysAreStablePerPoll() throws {
        let w = BallotWallet(tenant: "vau-money-test-\(UUID().uuidString.prefix(8))", apiBase: "https://vau.test", gateBase: "https://gate.test",
                             authHeaders: { [:] }, idToken: { "" })
        XCTAssertFalse(w.didit.isVerified)
        XCTAssertEqual(try w.key("p1").publicKeyHex, try w.key("p1").publicKeyHex)
        XCTAssertNotEqual(try w.key("p1").publicKeyHex, try w.key("p2").publicKeyHex)
    }
}
