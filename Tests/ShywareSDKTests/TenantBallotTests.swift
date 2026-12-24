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
}
