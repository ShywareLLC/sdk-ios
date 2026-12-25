import CryptoKit
import XCTest
@testable import ShywareSDK

final class MessengerTests: XCTestCase {
    let key = Data(repeating: 7, count: 32)
    let scope = "shychat/chat/c-" + String(repeating: "a", count: 32)
    // Sealed by the web SDK (WebCrypto AES-GCM, iv 09*12, key 07*32).
    let webPayload: [String: Any] = ["v": "shychat-message-v1", "iv": "CQkJCQkJCQkJCQkJ",
        "ct": "XKfw8caE41uCCq5UioWDPUgjQd8WiIWvAox8hLQYaBm2x8vhgyYIKl2BlSRyGdLmUWarwCKklH5VVTGneCZKvjZd9T+hD7XzCOLbSq6H8a0iBO4="]

    func testOpensWebSealedMessage() throws {
        let m = try XCTUnwrap(MessengerCrypto.open(key: key, scope: scope, payload: webPayload))
        XCTAssertEqual(m["text"] as? String, "hello ✓")
        XCTAssertEqual(m["from"] as? String, "alice")
        XCTAssertEqual(m["at"] as? String, "2026-12-25T00:00:00.000Z")
    }

    func testRefusesOtherScopeOrKey() {
        XCTAssertNil(MessengerCrypto.open(key: key, scope: "shychat/chat/c-" + String(repeating: "b", count: 32), payload: webPayload))
        XCTAssertNil(MessengerCrypto.open(key: Data(repeating: 8, count: 32), scope: scope, payload: webPayload))
        XCTAssertNil(MessengerCrypto.open(key: key, scope: scope, payload: ["v": "other"]))
    }

    func testSealMatchesWebWithSameIv() throws {
        // Same key, iv, AAD and plaintext bytes give the web's ciphertext: identical AES-GCM.
        let iv = Data(repeating: 9, count: 12)
        let box = try AES.GCM.seal(Data(#"{"text":"hello ✓","from":"alice","at":"2026-12-25T00:00:00.000Z"}"#.utf8), using: SymmetricKey(data: key),
                                   nonce: AES.GCM.Nonce(data: iv), authenticating: Data(scope.utf8))
        XCTAssertEqual((box.ciphertext + box.tag).base64EncodedString(), webPayload["ct"] as? String)
        let a = try MessengerCrypto.seal(key: key, scope: scope, message: ["text": "hi"])
        let b = try MessengerCrypto.seal(key: key, scope: scope, message: ["text": "hi"])
        XCTAssertNotEqual(a["iv"], b["iv"])
        XCTAssertEqual(MessengerCrypto.open(key: key, scope: scope, payload: a)?["text"] as? String, "hi")
    }

    func testDeviceMessageMatchesWeb() {
        XCTAssertEqual(MessengerCrypto.deviceMessage(op: "submit", nonceHex: String(repeating: "ab", count: 32), scope: scope, payloadJSON: #"{"v":"x"}"#),
                       "submit:" + String(repeating: "ab", count: 32) + ":\(scope):ead8b0e4e25c233a81aaac4223ee52cabcd6a21873abc5aaf5fe9886bdb132cf")
        XCTAssertEqual(MessengerCrypto.deviceMessage(op: "withdraw", nonceHex: "00", scope: scope, payloadJSON: nil), "withdraw:00:\(scope):")
    }

    func testEnvelopeIsSignedOverTheDeviceMessage() throws {
        let device = VoterKey()
        let enrollment = ScopeAttestation(identityHash: String(repeating: "cd", count: 32), signatureHex: "sig", signedScope: nil)
        let beacon = TenantBallot.Beacon(hash: String(repeating: "EF", count: 32), height: 42)
        let id = "c-" + String(repeating: "a", count: 32)
        let env = try MessengerCrypto.envelope(op: "submit", tenant: "shychat", conversationId: id, key: device, enrollment: enrollment,
                                               beacon: beacon, payloadJSON: #"{"v":"x"}"#)
        let d = env.envelope["data"] as! [String: Any]
        XCTAssertEqual(d["beacon_block_hash"] as? String, String(repeating: "ef", count: 32))
        let nonce = d["submission_nonce"] as! String
        XCTAssertEqual(env.submissionId, TenantBallot.submissionId(beaconHashHex: String(repeating: "ef", count: 32), nonceHex: nonce))
        let msg = Data(MessengerCrypto.deviceMessage(op: "submit", nonceHex: nonce, scope: scope, payloadJSON: #"{"v":"x"}"#).utf8)
        XCTAssertTrue(device.publicKey.isValidSignature(Data(base64Encoded: d["device_sig"] as! String)!, for: msg))
        let w = try MessengerCrypto.envelope(op: "withdraw", tenant: "shychat", conversationId: id, key: try VoterKey(rawRepresentation: device.rawRepresentation),
                                             enrollment: enrollment, beacon: beacon, oldSubmissionId: env.submissionId)
        let wd = w.envelope["data"] as! [String: Any]
        XCTAssertEqual(wd["old_submission_id"] as? String, env.submissionId)
        XCTAssertNil(wd["payload_json"])
    }
}
