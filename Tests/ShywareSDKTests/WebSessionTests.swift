import CryptoKit
import XCTest
@testable import ShywareSDK

final class WebSessionTests: XCTestCase {
    func testPendingWebSessionDecodesTheRelayList() throws {
        let json = Data(#"{"session_id":"abc","created_at":1800000000,"expires_at":1800000300}"#.utf8)
        let session = try JSONDecoder().decode(PendingWebSession.self, from: json)
        XCTAssertEqual(session.id, "abc")
        XCTAssertEqual(session.expiresAt.timeIntervalSince(session.createdAt), 300)
    }

    // The web SDK's vector (sdk/test/browser-delegation.test.mjs): the same
    // ephemeral key and nonce must seal to exactly the same bytes.
    func testDelegatedCredentialSealsExactlyAsTheWebSDK() throws {
        let expected = "BBi1B6tOfl1JxFUfl5TmEKdbPQI4q0nb_KHeSx0qn6ODzLGrPGO3h2kMJc27oP4SWjVga2ETdeMoslauHsS6b-cBAQEBAQEBAQEBAQEp530Rw6Bnq05WK_lpMc_71pK_r3w1Ta2JWVKaad9n9jbPWv1Qz87U36pDvg2CejlvKUUiQzuLzf_Pdt_7MOti-70g7c_soLUnqv3tE0U4_qoTUI3zI8DaRKGmmir3FomzU-xPEOdntCFnXxwFxZUWSkHfxpTFw2ncUyk5BrWBgW_Kqgucy30vvR5WGt4Gg5hoS2beQIzSDumvpOuKl4m5hc8vE5ZWzcFg1TPjiMhR6ef8gO3FZUbLgYrDFJaDcZsVsUcICYM5qv8aEg43eOwojW2ZIMwSwO9RoYYZmkK1LF5Br1jJSS8yll4WldGktaahSisZz-1CDvcCEdVWE1XOBxtuz75ojvnzdHHZNtw38gA9"
        let credential = ["device_id": "0b1c2d3e-4f50-4617-8899-aabbccddeeff", "secret_hex": String(repeating: "11", count: 32),
                          "identity_key_hex": String(repeating: "22", count: 32), "expires_at": "2026-12-11T12:00:00.000Z"]
        let ephemeral = try P256.KeyAgreement.PrivateKey(rawRepresentation: Data(base64URLEncoded: "7Zl4b0Yy7S0b8m2l1k0q9a8v6c5x4z3w2e1r0t9y8u4")!)
        let sealed = try BrowserDelegation.seal(browserKey: "BPwdZNPxhZ_HFR1GQE8cRwQJG3zEpcK9929F6QAvXbBlLLfPmWTBwxlLVL-otPvOahFQlxQiPqKCHnDvfl1ARtg",
                                                sessionId: "sess-1", credential: credential,
                                                ephemeral: ephemeral, nonce: try AES.GCM.Nonce(data: Data(repeating: 1, count: 12)))
        XCTAssertEqual(sealed, expected)
        XCTAssertNil(BrowserDelegation.browserKey("not-a-key"))
        XCTAssertNil(BrowserDelegation.browserKey(Data(repeating: 4, count: 65).base64URLEncodedString()))
    }

    func testReceiptAndQRMatchTheWebSDK() {
        XCTAssertEqual(BrowserDelegation.receipt(secretHex: String(repeating: "11", count: 32), sessionId: "sess-1"),
                       "0c46c427c740e98de90992ea62364caf2855955959ac0c4cd4c0e2edfd149878")
        let key = "BPwdZNPxhZ_HFR1GQE8cRwQJG3zEpcK9929F6QAvXbBlLLfPmWTBwxlLVL-otPvOahFQlxQiPqKCHnDvfl1ARtg"
        XCTAssertEqual(BrowserDelegation.parseQR("shyware-approve:v1:AbCdEfGhIjKlMnOpQrStUv.42.\(key)")?.browserKey, key)
        XCTAssertNil(BrowserDelegation.parseQR("https://example.com"))
        XCTAssertNil(BrowserDelegation.parseQR("shyware-approve:v1:AbCdEfGhIjKlMnOpQrStUv.42.nope"))
    }
}
