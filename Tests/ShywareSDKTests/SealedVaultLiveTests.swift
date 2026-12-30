import XCTest
@testable import ShywareSDK

/// Live, opt-in: SEALED_VAULT_LIVE_DIR names a directory with alice.idtoken and bob.idtoken (two accounts in
/// Theoretical's pool), as Android's SealedVaultLiveTest. Alice saves from one run's key, a second run's key takes
/// the entry over by sign-in and opens the same vault, the first key then reads nothing, Bob finds none. The vault
/// is left saved and its marker written to marker.txt there, for the web SDK to open and erase.
final class SealedVaultLiveTests: XCTestCase {
    func testASecondRunTakesTheVaultOverBySignIn() async throws {
        guard let path = ProcessInfo.processInfo.environment["SEALED_VAULT_LIVE_DIR"] else { throw XCTSkip("SEALED_VAULT_LIVE_DIR not set") }
        let dir = URL(fileURLWithPath: path)
        let base = ProcessInfo.processInfo.environment["SEALED_VAULT_BASE"] ?? "https://search.theoretical.click"
        func vault(_ who: String) throws -> SealedVault {
            let token = try String(contentsOf: dir.appendingPathComponent("\(who).idtoken"), encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
            return try SealedVault(tenant: "shybrowser-demo", bucket: "vault-1", domain: "browser", apiBase: base, idToken: { token })
        }
        let marker = "ios-\(Int64(Date().timeIntervalSince1970 * 1000))"
        let v: [String: Any] = ["history": [["url": "https://duckduckgo.com/?q=\(marker)", "title": marker, "query": marker, "at": Int64(Date().timeIntervalSince1970 * 1000)]],
                                "bookmarks": [Any](), "details": ["name": "Zoë Test"], "sessions": [Any]()]
        let first = try vault("alice")
        _ = try await first.load()
        let commitment = try await first.save(v)
        XCTAssertEqual(commitment.count, 64)

        let opened = try await vault("alice").load()
        XCTAssertEqual(((opened?["history"] as? [[String: Any]])?.first)?["title"] as? String, marker)
        XCTAssertEqual((opened?["details"] as? [String: Any])?["name"] as? String, "Zoë Test")
        let stale = try await first.peek()
        XCTAssertNil(stale, "the first run's key no longer owns the entry")
        let bob = try await vault("bob").load()
        XCTAssertNil(bob, "another account finds no vault")
        try marker.write(to: dir.appendingPathComponent("marker.txt"), atomically: true, encoding: .utf8)
    }
}
