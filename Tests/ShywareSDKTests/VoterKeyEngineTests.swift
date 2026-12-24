import XCTest
import CryptoKit
@testable import ShywareSDK

/// The pre-26 engine (bundled noble in JavaScriptCore) against CryptoKit and
/// the cross-platform vector: same key from the same seed, and each verifies
/// the other's signatures. Run here by forcing the engine on 26.
final class VoterKeyEngineTests: XCTestCase {
    private let seed = Data(repeating: 7, count: 32)
    private let message = Data("shyware-ballot-v1\nscope\nchoice".utf8)

    private func sha256Hex(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }

    func testJavaScriptEngineGivesTheCrossPlatformKey() throws {
        let key = try VoterKey(seed: seed, engine: .javaScript)
        XCTAssertTrue(key.usesJavaScriptEngine)
        XCTAssertEqual(key.publicKey.rawRepresentation.count, VoterKey.publicKeyBytes)
        XCTAssertEqual(sha256Hex(key.publicKey.rawRepresentation),
                       "d3a1e51ecf491b79ca7691bd269271f8d8e8d94313a6abcc6c8ae8bc34b5f9aa", "the Node, web, Android and CryptoKit vector")
    }

    func testJavaScriptSignaturesVerifyAndTamperingFails() throws {
        let key = try VoterKey(seed: seed, engine: .javaScript)
        let signature = try key.signature(for: message)
        XCTAssertEqual(signature.count, VoterKey.signatureBytes)
        XCTAssertTrue(MLDSAJavaScript.shared.isValidSignature(signature, for: message, publicKey: key.publicKey.rawRepresentation))
        XCTAssertFalse(MLDSAJavaScript.shared.isValidSignature(signature, for: message + Data([0]), publicKey: key.publicKey.rawRepresentation))
        var flipped = signature; flipped[10] ^= 1
        XCTAssertFalse(MLDSAJavaScript.shared.isValidSignature(flipped, for: message, publicKey: key.publicKey.rawRepresentation))
        // Hedged: two signatures of one message differ, both valid.
        XCTAssertNotEqual(signature, try key.signature(for: message))
    }

    func testEnginesAgreeWithCryptoKit() throws {
        guard #available(iOS 26.0, macOS 26.0, *) else { throw XCTSkip("CryptoKit MLDSA65 needs 26") }
        let script = try VoterKey(seed: seed, engine: .javaScript)
        let native = try VoterKey(rawRepresentation: seed)
        XCTAssertFalse(native.usesJavaScriptEngine)
        XCTAssertEqual(script.publicKey.rawRepresentation, native.publicKey.rawRepresentation)
        // CryptoKit verifies the engine's signature, and the engine CryptoKit's.
        XCTAssertTrue(native.publicKey.isValidSignature(try script.signature(for: message), for: message))
        XCTAssertTrue(MLDSAJavaScript.shared.isValidSignature(try native.signature(for: message), for: message,
                                                              publicKey: native.publicKey.rawRepresentation))
    }

    func testSigningIsFastEnoughForABallot() throws {
        let key = try VoterKey(seed: seed, engine: .javaScript)
        let start = Date()
        for _ in 0..<5 { _ = try key.signature(for: message) }
        XCTAssertLessThan(Date().timeIntervalSince(start) / 5, 1.0, "one ballot signature well under a second")
    }
}
