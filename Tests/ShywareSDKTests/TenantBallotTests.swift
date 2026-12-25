import CryptoKit
import XCTest
@testable import ShywareSDK

final class TenantBallotTests: XCTestCase {
    let beacon = TenantBallot.Beacon(hash: String(repeating: "AB", count: 32), height: 9)
    let enrollment = ScopeAttestation(identityHash: String(repeating: "11", count: 32), signatureHex: String(repeating: "cd", count: 3309), signedScope: "bigglom/voting/o1-p", weight: 3)

    func testCastCarriesWeightAndDeviceSignature() throws {
        let key = VoterKey()
        let b = try TenantBallot.cast(pollId: "o1-p", key: key, enrollment: enrollment, beacon: beacon, choices: ["yes"])
        let d = b.envelope["data"] as! [String: Any]
        XCTAssertEqual(b.envelope["type"] as? Int, 2)
        XCTAssertEqual(d["weight"] as? Int, 3)
        XCTAssertEqual(d["beacon_block_hash"] as? String, String(repeating: "ab", count: 32))
        let sig = Data(base64Encoded: d["voter_sig"] as! String)!
        XCTAssertTrue(key.publicKey.isValidSignature(sig, for: BallotSigMessage.cast(nonce: d["submission_nonce"] as! String, pollId: "o1-p", choices: ["yes"])))
        XCTAssertEqual(b.submissionId, TenantBallot.submissionId(beaconHashHex: String(repeating: "ab", count: 32), nonceHex: d["submission_nonce"] as! String))
    }

    func testBallotsCarryOneMlDsaKeyAndSignature() throws {
        let key = VoterKey()
        let d = try TenantBallot.cast(pollId: "o1-p", key: key, enrollment: enrollment, beacon: beacon, choices: ["yes"]).envelope["data"] as! [String: Any]
        XCTAssertEqual((d["voter_pub_key"] as? String)?.count, 3904)
        XCTAssertEqual(Data(base64Encoded: d["voter_sig"] as! String)?.count, 3309)
        XCTAssertTrue(d.keys.allSatisfy { !$0.hasSuffix("_pq") })
    }

    func testChangeAndRecoveryTarget() throws {
        let key = VoterKey()
        let b = try TenantBallot.change(pollId: "o1-p", key: key, enrollment: enrollment, beacon: beacon, choices: ["no"], oldSubmissionId: String(repeating: "22", count: 32))
        let d = b.envelope["data"] as! [String: Any]
        XCTAssertTrue(key.publicKey.isValidSignature(Data(base64Encoded: d["voter_sig"] as! String)!,
                                                     for: BallotSigMessage.update(nonce: d["new_submission_nonce"] as! String, pollId: "o1-p", choices: ["no"])))
        let body = try TenantBallot.recoveryTargetRequest(tenant: "bigglom", pollId: "o1-p", key: key, enrollment: enrollment, now: 77)
        XCTAssertTrue(key.publicKey.isValidSignature(Data(base64Encoded: body["device_sig"] as! String)!,
                                                     for: Data("shyware-recovery-target:v1:bigglom/voting/o1-p:\(String(repeating: "11", count: 32)):77".utf8)))
    }

    func testSealedCommitmentMatchesCoreAndWeb() {
        XCTAssertEqual(BallotSigMessage.sealedCommitment(pollId: "poll", choices: ["yes"], saltHex: String(repeating: "5", count: 64)),
                       "3a2d24f43ed843d8558c962db33262b49866257a0b58b95381be287a66f9320c")
    }

    func testSealedCastCarriesOnlyTheCommitmentAndRevealOpensIt() throws {
        let key = VoterKey()
        let b = try TenantBallot.cast(pollId: "o1-p", key: key, enrollment: enrollment, beacon: beacon, choices: ["yes"], sealed: true)
        let d = b.envelope["data"] as! [String: Any]
        let s = try XCTUnwrap(b.sealed)
        XCTAssertEqual((d["choices"] as? [String])?.count, 0)
        XCTAssertEqual(d["commitment"] as? String, BallotSigMessage.sealedCommitment(pollId: "o1-p", choices: ["yes"], saltHex: s.salt))
        XCTAssertTrue(key.publicKey.isValidSignature(Data(base64Encoded: d["voter_sig"] as! String)!,
            for: BallotSigMessage.sealed(update: false, nonce: d["submission_nonce"] as! String, pollId: "o1-p", commitment: s.commitment)))
        let r = try TenantBallot.reveal(pollId: "o1-p", key: key, beacon: beacon, ballotId: b.submissionId, sealed: s)
        let rd = r.envelope["data"] as! [String: Any]
        XCTAssertEqual(r.envelope["type"] as? Int, 8)
        XCTAssertEqual(r.submissionId, b.submissionId)
        XCTAssertTrue(key.publicKey.isValidSignature(Data(base64Encoded: rd["voter_sig"] as! String)!,
            for: BallotSigMessage.reveal(ballotId: b.submissionId, pollId: "o1-p", choices: ["yes"], saltHex: s.salt)))
    }

    func testSealedChangeRecommitsAndASealedWithdrawalHasNoCommitment() throws {
        let key = VoterKey()
        let c = try TenantBallot.change(pollId: "o1-p", key: key, enrollment: enrollment, beacon: beacon, choices: ["no"],
                                        oldSubmissionId: String(repeating: "22", count: 32), sealed: true)
        let d = c.envelope["data"] as! [String: Any]
        XCTAssertEqual((d["new_choices"] as? [String])?.count, 0)
        XCTAssertTrue(key.publicKey.isValidSignature(Data(base64Encoded: d["voter_sig"] as! String)!,
            for: BallotSigMessage.sealed(update: true, nonce: d["new_submission_nonce"] as! String, pollId: "o1-p", commitment: c.sealed!.commitment)))
        let w = try TenantBallot.change(pollId: "o1-p", key: key, enrollment: enrollment, beacon: beacon, choices: [],
                                        oldSubmissionId: String(repeating: "22", count: 32), sealed: true)
        XCTAssertNil((w.envelope["data"] as! [String: Any])["commitment"])
        XCTAssertNil(w.sealed)
    }
}
