import CryptoKit
import XCTest
@testable import ShywareSDK

/// The commitment the chain stores per ballot, and picking this key's current ballot.
final class FindMyBallotTests: XCTestCase {
    func testCommitmentMatchesTheChain() {
        // sha256("partition-migration-auth:" + "ab"*32 + ":POLL"), as the Go and JS tests compute it.
        let pub = String(repeating: "ab", count: 32)
        let expected = SHA256.hash(data: Data("partition-migration-auth:\(pub):POLL".utf8)).map { String(format: "%02x", $0) }.joined()
        XCTAssertEqual(VotingClient.ballotOwnerCommitment(publicKeyHex: pub, pollId: "POLL"), expected)
    }

    func testPicksOnlyThisKeysCurrentBallot() {
        let pub = String(repeating: "aa", count: 32)
        let mine = VotingClient.ballotOwnerCommitment(publicKeyHex: pub, pollId: "P")
        let votes = [
            VoteRecord(ballotId: "old", choices: ["yes"], voterPubKeyHash: mine, superseded: true),
            VoteRecord(ballotId: "cur", choices: ["no"], voterPubKeyHash: mine),
            VoteRecord(ballotId: "other", choices: ["yes"], voterPubKeyHash: String(repeating: "f", count: 64)),
        ]
        XCTAssertEqual(VotingClient.ownBallot(in: votes, publicKeyHex: pub, pollId: "P")?.ballotId, "cur")
        XCTAssertEqual(VotingClient.ownBallot(in: votes, publicKeyHex: pub, pollId: "P")?.choices, ["no"])
        XCTAssertNil(VotingClient.ownBallot(in: [votes[2]], publicKeyHex: pub, pollId: "P"))
        XCTAssertNil(VotingClient.ownBallot(in: votes, publicKeyHex: pub, pollId: "other poll"))
    }

    func testDecodesTheLedgersBallotMap() throws {
        let json = #"{"b1":{"ballot_id":"b1","choices":["yes"],"voter_pub_key_hash":"h","superseded":true}}"#
        let decoded = try JSONDecoder().decode(VotesResponse.self, from: Data(json.utf8))
        XCTAssertEqual(decoded.votes.first?.voterPubKeyHash, "h")
        XCTAssertEqual(decoded.votes.first?.superseded, true)
    }
}
