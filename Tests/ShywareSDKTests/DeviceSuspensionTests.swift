import XCTest
@testable import ShywareSDK

final class DeviceSuspensionTests: XCTestCase {
    let leaf = String(repeating: "ab", count: 32)

    func testRequestNamesExactlyOneList() throws {
        let body = try DeviceSuspension.request(ledger: "community", tenant: "oneway-wiki", suspend: nil, keep: [leaf], proof: ["user_id": "u"])
        XCTAssertEqual(body["keep"] as? [String], [leaf]); XCTAssertNil(body["suspend"]); XCTAssertEqual(body["user_id"] as? String, "u")
        XCTAssertEqual(body["tenant"] as? String, "oneway-wiki")
        XCTAssertThrowsError(try DeviceSuspension.request(ledger: "c", tenant: "t", suspend: [leaf], keep: [leaf], proof: [:]))
        XCTAssertThrowsError(try DeviceSuspension.request(ledger: "c", tenant: "t", suspend: [], keep: nil, proof: [:]))
        XCTAssertThrowsError(try DeviceSuspension.request(ledger: "c", tenant: "t", suspend: ["xyz"], keep: nil, proof: [:]))
    }

    func testSomeoneElsesLeavesAreNotOwnedAndNothingIsPosted() async throws {
        let enclave: NotesClient.Enclave = { _, _ in (404, ["error": "None of these registrations are yours"]) }
        do {
            _ = try await DeviceSuspension.suspend(enclave: enclave, txURL: URL(string: "https://127.0.0.1:1/suspend")!, ledger: "community", tenant: "t", suspend: [leaf], proof: [:])
            XCTFail("expected NotOwner")
        } catch is DeviceSuspension.NotOwner {}
    }

    func testAnUnexpectedTransactionIsRefusedBeforePosting() async throws {
        let enclave: NotesClient.Enclave = { _, _ in (200, ["type": 16, "data": ["commitments": [String(repeating: "ab", count: 32)]]]) }
        do {
            _ = try await DeviceSuspension.suspend(enclave: enclave, txURL: URL(string: "https://127.0.0.1:1/suspend")!, ledger: "community", tenant: "t", keep: [leaf], proof: [:])
            XCTFail("expected a refusal")
        } catch let r as DeviceSuspension.Refusal { XCTAssertTrue(r.message.contains("unexpected")) }
    }
}
