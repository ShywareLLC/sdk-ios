import XCTest
@testable import ShywareSDK

/// Live, opt-in: SCYTALE_LIVE_DIR names a directory with alice.idtoken and
/// bob.idtoken (two shychat accounts). Alice opens a conversation, Bob joins,
/// both send from this client, both read, Bob unsends; the conversation id is
/// written to conversation-ios.txt there so the web SDK can read it too.
final class MessengerLiveTests: XCTestCase {
    func testTwoAccountsConverseOnTheLedger() async throws {
        guard let dirPath = ProcessInfo.processInfo.environment["SCYTALE_LIVE_DIR"] else { throw XCTSkip("SCYTALE_LIVE_DIR not set") }
        let dir = URL(fileURLWithPath: dirPath)
        let base = ProcessInfo.processInfo.environment["SCYTALE_BASE"] ?? "https://scytale.fyi"
        func client(_ who: String) throws -> Messenger {
            let token = try String(contentsOf: dir.appendingPathComponent("\(who).idtoken"), encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
            return Messenger(tenant: "shychat", ledger: "community", gateBase: "https://attest.thumbprint.us:8443", apiBase: "\(base)/api/messenger",
                             idToken: { token }, headers: { ["Authorization": "Bearer \(token)"] })
        }
        let alice = try client("alice"), bob = try client("bob")
        let c = try await alice.createConversation(title: "ios live")
        _ = try await bob.join(code: try await alice.invite(c.id))
        let listed = try await bob.listConversations().first { $0.id == c.id }
        let title = try await bob.titleOf(try XCTUnwrap(listed))
        XCTAssertEqual(title, "ios live")
        let a = try await alice.send(c.id, text: "from ios alice", from: "alice")
        let b = try await bob.send(c.id, text: "from ios bob", from: "bob", keep: true)
        var read: [ChatMessage] = []
        for _ in 0..<36 where read.count < 2 { try await Task.sleep(nanoseconds: 5_000_000_000); read = try await alice.read(c.id) }
        XCTAssertEqual(Set(read.map(\.submissionId)), [a.submissionId, b.submissionId])
        try await bob.unsend(c.id, kept: try XCTUnwrap(b.kept))
        for _ in 0..<36 where read.count > 1 { try await Task.sleep(nanoseconds: 5_000_000_000); read = try await alice.read(c.id) }
        XCTAssertEqual(read.map(\.text), ["from ios alice"])
        try c.id.write(to: dir.appendingPathComponent("conversation-ios.txt"), atomically: true, encoding: .utf8)
    }
}
