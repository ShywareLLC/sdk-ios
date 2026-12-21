import XCTest
@testable import ShywareSDK

/// Fields the shyconfig schema leaves optional must decode when absent.
final class ShyConfigSchemaOptionalTests: XCTestCase {
    func testMinimalSharesManifestDecodes() throws {
        let json = """
        {"contract_version":"shyshares-v1","app":{"id":"t","chain_id":"c"},"domains":{},
         "api":{"base_url":"https://x","auth_scheme":"none"},
         "identity":{"provider":"identus","issuer_did":"did:prism:abc"},
         "signing":{"required":true,"backend":"aws_kms"},
         "anon_layer":{"black_box_required":true,"required_flows":["organization_read","membership_snapshot_read","proposal_create","weighted_ballot_submit","tally_read","action_queue_read","action_dispatch"]},
         "deployment":{"default_posture":"recoverable","runtime_fallbacks":{"write_only_on_missing_play_integrity":true,"write_only_on_untrusted_device_attestation":true,"write_only_on_hostile_network":true,"write_only_on_hsm_unavailable":true}}}
        """
        let config = try JSONDecoder().decode(ShyConfig.self, from: Data(json.utf8))
        XCTAssertFalse(config.api.requiresAuth)
        XCTAssertEqual(config.identity.mode, "")
        XCTAssertFalse(config.identity.kycRequired)
        XCTAssertEqual(config.identity.issuerDid, "did:prism:abc")
        XCTAssertEqual(config.receipts.highRiskRegionBlocklist, [])
        XCTAssertNoThrow(try SharesClient.from(config))
    }

    func testBigglomManifestDecodes() throws {
        let url = URL(fileURLWithPath: "/Users/nick/Desktop/Populist/Consumers/BIGGLOM/shyconfig.json")
        try XCTSkipUnless(FileManager.default.fileExists(atPath: url.path))
        XCTAssertNoThrow(try JSONDecoder().decode(ShyConfig.self, from: Data(contentsOf: url)))
    }
}
