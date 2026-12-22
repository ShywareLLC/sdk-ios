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


/// v2 browser delegation (X-Wing), against the web SDK's vector (test/browser-delegation.test.mjs VECTOR_V2).
@available(iOS 26.0, macOS 26.0, *)
final class BrowserDelegationV2Tests: XCTestCase {
    private let seed = "q4CW0dNTU1cf788tPZ0WNn07ydntkclAV6QnSlOW5EU"
    private let publicKey = "SUUhXcsxxPhiTwxUyyyxPhTFJPwXluyIMxIrq8VKQtHOiFnFhXPO_yMdhrOtc9eferV6fuJfiSMwJ8uVXYuQH4mTYOcJQ5KdSpoUKNy_ctCR2ohSeiZg3nGApLdvcIQ8-uyh4sPE6cFKfDm2O8qLR_cH9jZEXZtXPFN5fxRC8uWeIMDMVoazMFIB4yxzjzgt2GEJOny1b8yg2kmUmlRv06XIw5gGolqBGhca-xSnYPWyH7I8z3bIgCOAKsy5k8sGDRikJPeW7yHKFKK7LaVfp2YUsImNqee08pZT9WV_-iOj85Ca2ooRhPhmg6aF6WI_rZgtgfS1p2kUGInIjxmGq8DBQWHEGeclD-DMEVZ824FFx2PLHEdBxfppl0SpRJKQCXZDwmaQEHiCy5S-d4UgRXixa-tlHMgobgoz2bSSCah_cNaLRgsTNfpIJBWg-dOZJppUw4SdyVOzcWWuVAuoIQqJfHZL-fY93cghWqtftzG3ZsRmLziP_Ltgfrhbwhsz-4qgs0uYozKjh1u2VGOahQXE4mfJXXKzRwhpgotya3XBEtVIe6yg38WRWiHOpSSSKpaHXjZZ2QXIxQhSTGNg6PM9AHEVn4sacSoXAVAN_8QdcTui45e88oKv6zkCt1WklnmYADwriUZmMOFuesMba-VsE2xCfngIUFXIcCaYDmMPQGWwcPaxRYQ-tuwqANVLx4NgQbl3QbuC5HUlVmtz7KZFmVIdwMpNVbKtwXfPtGUT33KedIF7Ckp9aQRnXbFG5St3AoMYsgGqzzkZ0maKo9hUADaYx3qnj4QgApU_9STFwcmaoYy7SZdGmxPE75EPSih3rLRsoIAvrLvFAgqNWDkoFbF8jjR59txbl5h9hFnGJ2w4jWFzlLSBEcUjvOFob6pQq-ZuKOHIGAh9QOI55fst6aqYiZBK9oW0ria4DuhtWrLMtghX3PjI5UWmXZozyTAx0kmY9hE7HYkcZhKwxoB0LRsVDmeeMKkDmArC0jhMJ5Zxjkiw9yuPVAUOLDutOsGXkapjqPVFMWdI3jQTy5QavHqfmUIBA4NkkuEYDfN1gfjEm1h4QWBcjfI7x5QaLvIhIXd7Aqew0jOBVUa5y1cbL8QLHboJyBgVAzlC7XqRbqIUzZBCUGVkbluwVXrE1imO8Qh6X7icYDyGKIAeCBTDgni7RKI9LDNoa3XFDnJTL9QRJLylcZB7FZSh1qQf_SI96-i6fCiLRccLw8xLUKqJCRQlx9NUv-t4iTdshIQCD-t-ClYHNRoHDge4vQvQpVKFECIZMlM1AxoWkqE95aA90RByjJcjnDtWXbIti7YfNbsazmqw6byIq4BVW6U8VqPL65KcgNR5m1FCkxAUZPtyGHuXfAtM19I9F1Qc0MUwoGYf-MQD6CUJ41cmQehBkiMBM5os_EsFH0RJGrVbOdsZEyMp5dCdMRy-0jRexanKJ-SODmRCcIGuqDV5pLHL74gI0lZRwKXFDLUQ1ddLMVx9fHd4ZZaLOrFBvMU4TeUJGMtSl_ZfJ7wCsMJIsKulynE79loNu4Y6S02s359G9GBFvAfPa0LTVx9jSj9zHGUAt5PigsJJrnRdJ63-PShmvveSSaECwozZC-fdXmh3cQ"
    private let credential = ["device_id": "0b1c2d3e-4f50-4617-8899-aabbccddeeff", "secret_hex": String(repeating: "11", count: 32),
                              "identity_key_hex": String(repeating: "22", count: 32), "expires_at": "2026-12-11T12:00:00.000Z"]

    func testTheCommitmentMatchesTheWebSDKs() {
        XCTAssertEqual(BrowserDelegation.commitment(ofBrowserKey: publicKey), "hZoDeoNL2JPh4kac-qd-Hx1IgiTaM0AaY4S4aN27EDY")
        XCTAssertTrue(BrowserDelegation.browserKeyMatches(publicKey, commitment: "hZoDeoNL2JPh4kac-qd-Hx1IgiTaM0AaY4S4aN27EDY"))
        XCTAssertFalse(BrowserDelegation.browserKeyMatches(publicKey, commitment: "AZoDeoNL2JPh4kac-qd-Hx1IgiTaM0AaY4S4aN27EDY"))
    }

    func testASealedCredentialOpensOnlyWithTheBrowsersKeyForItsSession() throws {
        let sealed = try BrowserDelegation.sealV2(browserKeyXWing: publicKey, sessionId: "sess-1", credential: credential)
        if ProcessInfo.processInfo.environment["PRINT_VECTOR"] != nil { print("V2_SEALED_IOS \(sealed)") }
        let bytes = try XCTUnwrap(Data(base64URLEncoded: sealed))
        XCTAssertEqual(bytes.first, 2)
        XCTAssertLessThan(sealed.count, 4096)
        let key = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: try XCTUnwrap(Data(base64URLEncoded: seed)), publicKey: nil)
        var recipient = try HPKE.Recipient(privateKey: key, ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256,
                                           info: Data("shyware-web-delegation-v2".utf8), encapsulatedKey: bytes.subdata(in: 1..<1121))
        let plain = try recipient.open(bytes.dropFirst(1121), authenticating: Data("sess-1".utf8))
        XCTAssertEqual(plain, try BrowserDelegation.plaintext(credential))
        var wrong = try HPKE.Recipient(privateKey: key, ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256,
                                       info: Data("shyware-web-delegation-v2".utf8), encapsulatedKey: bytes.subdata(in: 1..<1121))
        XCTAssertThrowsError(try wrong.open(bytes.dropFirst(1121), authenticating: Data("sess-2".utf8)))
    }

    func testAV2QRCodeParses() {
        let qr = BrowserDelegation.parseQR("shyware-approve:v2:AbCdEfGhIjKlMnOpQrStUv.07.hZoDeoNL2JPh4kac-qd-Hx1IgiTaM0AaY4S4aN27EDY")
        XCTAssertEqual(qr?.version, 2)
        XCTAssertEqual(qr?.browserKey, "hZoDeoNL2JPh4kac-qd-Hx1IgiTaM0AaY4S4aN27EDY")
        XCTAssertNil(BrowserDelegation.parseQR("shyware-approve:v2:AbCdEfGhIjKlMnOpQrStUv.07.short"))
        XCTAssertNil(BrowserDelegation.parseQR("shyware-approve:v3:AbCdEfGhIjKlMnOpQrStUv.07.hZoDeoNL2JPh4kac-qd-Hx1IgiTaM0AaY4S4aN27EDY"))
    }

    func testAPendingSessionDecodesTheBrowsersKey() throws {
        let json = #"{"session_id":"s","created_at":1,"expires_at":2,"browser_key_xwing":"abc"}"#
        XCTAssertEqual(try JSONDecoder().decode(PendingWebSession.self, from: Data(json.utf8)).browserKeyXWing, "abc")
    }
}
