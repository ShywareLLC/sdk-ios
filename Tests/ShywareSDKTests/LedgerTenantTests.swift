import XCTest
@testable import ShywareSDK

/// The same rule as the web SDK's tenancy.js and sdk-android's ShyConfig.ledgerTenant.
final class LedgerTenantTests: XCTestCase {
    private let repo = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .appendingPathComponent("../../../../").standardizedFileURL

    private func manifest(_ path: String) throws -> ShyConfig {
        let url = repo.appendingPathComponent(path)
        try XCTSkipUnless(FileManager.default.fileExists(atPath: url.path), "\(path) not in this checkout")
        return try JSONDecoder().decode(ShyConfig.self, from: Data(contentsOf: url))
    }

    func testSedaHaqqIsATenantOnTheCommunityLedger() throws {
        let seda = try manifest("Consumers/SEDA_HAQQ/shyconfig.json")
        XCTAssertEqual(try seda.ledgerTenant(), LedgerTenant(tenant: "seda-haqq", ledger: "community"))
        XCTAssertEqual(try seda.voteScope(pollId: "P1"), "seda-haqq/voting/P1")
    }

    func testThumbprintsOwnChainScopesByPollId() throws {
        let thumbprint = try manifest("Consumers/POP-U-LIST/mobile/ios/Populist/shyconfig.json")
        XCTAssertNil(try thumbprint.ledgerTenant())
        XCTAssertEqual(try thumbprint.voteScope(pollId: "P1"), "P1")
    }
}
