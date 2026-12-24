import CryptoKit
import XCTest
@testable import ShywareSDK

final class TenantEnrollmentTests: XCTestCase {
    private let device = DiditDevice(userId: "bigglom:u1", deviceId: "dev-1", secretHex: String(repeating: "11", count: 32), identityKeyHex: String(repeating: "22", count: 32))

    /// Same bytes as the web SDK's deviceProof (expected value computed with Node's crypto).
    func testDeviceProofMatchesTheWebSDK() throws {
        let now = ISO8601DateFormatter.withFractions.date(from: "2026-12-20T18:00:00.000Z")!
        let proof = try TenantEnrollment.deviceProof(device: device, devicePubHex: String(repeating: "aa", count: 32), scope: "bigglom/recovery/holder", now: now)
        XCTAssertEqual(proof["timestamp"], "2026-12-20T18:00:00.000Z")
        XCTAssertEqual(proof["mac"], "7106c7cf831457e3eac721d01150a75b3e9d99aa9e0b8ddc75c5a50e5b9974ea")
        XCTAssertEqual(proof["user_id"], "bigglom:u1")
        XCTAssertEqual(proof["identity_key"], String(repeating: "22", count: 32))
    }

    /// A hybrid key: the MAC covers the ML-DSA-65 public key's hash (vector from the enclave's own code).
    func testHybridDeviceProofCoversThePqKeyHash() throws {
        let now = ISO8601DateFormatter.withFractions.date(from: "2026-12-22T00:00:00.000Z")!
        let proof = try TenantEnrollment.deviceProof(device: device, devicePubHex: String(repeating: "aa", count: 32), scope: "bigglom/voting/p1", now: now,
                                                     devicePqPubHex: String(repeating: "ab", count: 1952))
        XCTAssertEqual(proof["mac"], "826f953ac163aced4730c5c3a801ddde8fd29724b95fa1d2b0bbb84976d3a444")
    }

    func testNewDeviceKeyIsEd25519WithHexPublicKey() throws {
        let (key, pubHex) = TenantEnrollment.newDeviceKey()
        XCTAssertEqual(pubHex.count, 64)
        let sig = try key.signature(for: Data("m".utf8))
        XCTAssertTrue(key.publicKey.isValidSignature(sig, for: Data("m".utf8)))
    }

    func testRecoveryScopeAndSignatureBase64() {
        XCTAssertEqual(TenantEnrollment.recoveryScope("bigglom"), "bigglom/recovery/holder")
        XCTAssertEqual(ScopeAttestation(identityHash: "x", signatureHex: "0102ff", signedScope: nil).signatureBase64, "AQL/")
    }
}
