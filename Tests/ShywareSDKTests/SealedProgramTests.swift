import XCTest
@testable import ShywareSDK

/// Vectors from the web SDK's adapters/server/sealedProgram termsMessage / mineMessage.
final class SealedProgramTests: XCTestCase {
    private func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }

    func testVauTermsMatchTheServer() {
        let m = SealedProgram.termsMessage(domain: "vau", tenant: "vau-money", pollId: "p1", ballotId: String(repeating: "b", count: 64),
                                           terms: ["tranche": .string("senior"), "amount_cents": .int(300000), "mandate_ref": .null])
        XCTAssertEqual(hex(m), "b6f76286ef4ae5915385de68f345670e9ed853d4be1feb586263a0d4bafe9fc7")
    }

    func testYardTermsMatchTheServer() {
        let m = SealedProgram.termsMessage(domain: "yard", tenant: "shylots-yard", pollId: "l1", ballotId: String(repeating: "c", count: 64),
                                           terms: ["choice": .string("bid"), "amount_cents": .int(64000), "hold_ref": .string("hold \"x\"\n")])
        XCTAssertEqual(hex(m), "159e7a4149ad69f5ff72a51122611a3c952ca5ab696314094d8b1ad5cd1e3830")
    }

    func testBookTermsMatchTheServer() {
        let m = SealedProgram.termsMessage(domain: "book", tenant: "book-com", pollId: "e1", ballotId: String(repeating: "d", count: 64),
                                           terms: ["choice": .string("home:back"), "odds_x100": .int(250), "stake_cents": .int(1200), "funding_ref": .null])
        XCTAssertEqual(hex(m), "f1eb3cf91ff0dd8b1623d447c4655c20759a909f48f21ce4c197610d1554aa9b")
    }

    func testMineMessageIsTheServers() {
        XCTAssertEqual(SealedProgram.mineMessage(domain: "yard", tenant: "shylots-yard", pollId: "l1", timestamp: 1700000000),
                       "yard-mine-v1:shylots-yard:l1:1700000000")
    }
}
