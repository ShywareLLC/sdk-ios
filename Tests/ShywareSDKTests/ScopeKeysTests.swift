import XCTest
@testable import ShywareSDK

final class ScopeKeysTests: XCTestCase {
    private func app() -> String { "scopekeys-test-\(UUID().uuidString.prefix(8))" }

    func testWriteOnlyByDefaultThenKeptAcrossCoresAndWipedTogether() throws {
        let id = app()
        let cam = ScopeKeys(appId: id, core: "cam")
        let k = try cam.keyFor("ch/1")
        XCTAssertEqual(try cam.keyFor("ch/1").publicKey.rawRepresentation, k.publicKey.rawRepresentation)
        XCTAssertFalse(cam.isStored("ch/1"), "write-only: nothing kept")
        try cam.setReadCache(true)
        XCTAssertTrue(cam.isStored("ch/1"), "the session key is kept")
        XCTAssertEqual(ScopeKeys(appId: id, core: "cam").existing("ch/1")?.publicKey.rawRepresentation, k.publicKey.rawRepresentation)
        let voting = ScopeKeys(appId: id)
        XCTAssertTrue(voting.readCache, "one switch per account")
        _ = try voting.keyFor("POLL")
        XCTAssertTrue(voting.isStored("POLL"))
        XCTAssertNotEqual(try ScopeKeys(appId: id, core: "chat").keyFor("ch/1").publicKey.rawRepresentation, k.publicKey.rawRepresentation)
        try voting.setReadCache(false)
        XCTAssertNil(voting.existing("POLL"))
        XCTAssertNil(cam.existing("ch/1"))
        XCTAssertFalse(cam.readCache)
    }

    func testVotingKeepsThumbprintsKeychainItems() throws {
        let id = app()
        let legacy = try KeychainVoterKeyStore(appId: id, storageScope: "u").keypair(forPollId: "P")
        XCTAssertEqual(ScopeKeys(appId: id, storageScope: "u").existing("P")?.publicKey.rawRepresentation, legacy.publicKey.rawRepresentation)
        KeychainVoterKeyStore(appId: id, storageScope: "u").deleteAll()
    }

    func testAWriteOnlyScopeIsNeverKept() throws {
        let keys = ScopeKeys(appId: app(), persistByDefault: { true })
        _ = try keys.keyFor("P")
        XCTAssertTrue(keys.isStored("P"))
        keys.markWriteOnly("P", keepExisting: false)
        XCTAssertFalse(keys.isStored("P"))
        _ = try keys.keyFor("P")
        XCTAssertFalse(keys.isStored("P"))
        XCTAssertTrue(keys.isWriteOnly("P"))
        try keys.setReadCache(false)
    }
}
