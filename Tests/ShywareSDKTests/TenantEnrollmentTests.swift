import CryptoKit
import XCTest
@testable import ShywareSDK

final class TenantEnrollmentTests: XCTestCase {
    private let device = DiditDevice(userId: "bigglom:u1", deviceId: "dev-1", secretHex: String(repeating: "11", count: 32), identityKeyHex: String(repeating: "22", count: 32))

    /// Same bytes as the web SDK's deviceProof (expected value computed with Node's crypto).
    func testDeviceProofMatchesTheWebSDK() throws {
        let now = ISO8601DateFormatter.withFractions.date(from: "2026-12-20T18:00:00.000Z")!
        let proof = try TenantEnrollment.deviceProof(device: device, devicePubHex: String(repeating: "aa", count: 1952), scope: "bigglom/recovery/holder", now: now)
        XCTAssertEqual(proof["timestamp"], "2026-12-20T18:00:00.000Z")
        XCTAssertEqual(proof["mac"], "3b428426a56e87946801923f444b3014b85a2a50be848ecace6eaff48aed3b28")
        XCTAssertEqual(proof["user_id"], "bigglom:u1")
        XCTAssertEqual(proof["identity_key"], String(repeating: "22", count: 32))
    }

    func testNewDeviceKeyIsMlDsa65WithHexPublicKey() throws {
        let (key, pubHex) = TenantEnrollment.newDeviceKey()
        XCTAssertEqual(pubHex.count, 3904)
        let sig = try key.signature(for: Data("m".utf8))
        XCTAssertTrue(key.publicKey.isValidSignature(sig, for: Data("m".utf8)))
    }

    func testRecoveryScopeAndSignatureBase64() {
        XCTAssertEqual(TenantEnrollment.recoveryScope("bigglom"), "bigglom/recovery/holder")
        XCTAssertEqual(ScopeAttestation(identityHash: "x", signatureHex: "0102ff", signedScope: nil).signatureBase64, "AQL/")
    }
}
