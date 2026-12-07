import XCTest
@testable import ShywareSDK

final class WebSessionTests: XCTestCase {
    func testPendingWebSessionDecodesTheRelayList() throws {
        let json = Data(#"{"session_id":"abc","created_at":1800000000,"expires_at":1800000300}"#.utf8)
        let session = try JSONDecoder().decode(PendingWebSession.self, from: json)
        XCTAssertEqual(session.id, "abc")
        XCTAssertEqual(session.expiresAt.timeIntervalSince(session.createdAt), 300)
    }
}
