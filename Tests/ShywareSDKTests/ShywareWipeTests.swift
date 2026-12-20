import XCTest
@testable import ShywareSDK

final class ShywareWipeTests: XCTestCase {
    let appId = "wipe-test-\(UUID().uuidString.prefix(8))"

    func testErasesTheSDKsKeychainItemsBetweenTheAppsSteps() async throws {
        let uid = "u1"
        let receipt = BallotReceipt(pollId: "p1", ballotId: "b", ballotNonce: "n", choice: "yes", identityHash: "ih", beaconBlockHash: "h")
        try KeychainReceiptStore(appId: appId).save(receipt)
        try KeychainReceiptStore(appId: appId, storageScope: uid).save(receipt)
        _ = try KeychainVoterKeyStore(appId: appId, storageScope: uid).keypair(forPollId: "p1")
        // KeychainPersonSecretStore needs an access-control entitlement that `swift test`
        // on macOS lacks (-34018); erase calls its wipeAll(), as the app did before.
        _ = try EnrollmentSecretStore.commitment(for: "\(appId):\(uid)")

        var order: [String] = []
        let report = await ShywareWipe.erase(appId: appId, storageScopes: [uid],
            before: [.init("revoke") {
                order.append("revoke")
                XCTAssertNotNil(try KeychainReceiptStore(appId: self.appId).load(pollId: "p1"), "before runs while data still exists")
            }],
            after: [.init("sign-out") { order.append("sign-out") }])

        XCTAssertTrue(report.ok, "\(report.steps)")
        XCTAssertEqual(order, ["revoke", "sign-out"])
        XCTAssertEqual(report.steps.first?.step, "revoke")
        XCTAssertEqual(report.steps.last?.step, "sign-out")
        XCTAssertNil(try KeychainReceiptStore(appId: appId).load(pollId: "p1"))
        XCTAssertNil(try KeychainReceiptStore(appId: appId, storageScope: uid).load(pollId: "p1"))
        XCTAssertNil(try KeychainVoterKeyStore(appId: appId, storageScope: uid).existingKey(forPollId: "p1"))
        XCTAssertNil(EnrollmentSecretStore.secretHex(for: "\(appId):\(uid)"))
    }

    func testAFailingStepIsReportedAndTheRestStillRun() async {
        struct Offline: Error {}
        let report = await ShywareWipe.erase(appId: appId,
            before: [.init("revoke") { throw Offline() }],
            after: [.init("sign-out") {}])
        XCTAssertFalse(report.ok)
        XCTAssertEqual(report.outcome("revoke")?.ok, false)
        XCTAssertEqual(report.outcome("receipts")?.ok, true)
        XCTAssertEqual(report.outcome("sign-out")?.ok, true)
    }
}
