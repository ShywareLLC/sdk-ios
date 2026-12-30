import CryptoKit
import XCTest
@testable import ShywareSDK

/// The recipient class, against vectors from web @shyware/sdk 0.13.87 (sealedVaultClient), as Android's SealedVaultRecipientTest.
final class SealedVaultRecipientTests: XCTestCase {
    private func bytes(_ hex: String) -> Data { Data(hexString: hex)! }
    private let scope = "informant-stream/store/desk-1"
    private let webReply = #"{"v":"shymail-v1","kem_ct":"Tvk73tMhmPioscGjzCM60d8dlEBS1WgqL8V4Exqr6OeZ0JF+lmDOadxqE3euFIGvoHlScLAvYh9+HUldJYa971AdRzIEO9ySAHplQppe5G131OUr8YMDYoc66Ygy6CqNZ5nfJuwbKjS7KjwKu//mOKY+9ET09nMO8Neh/g5gHBBBR6xXIroG4K0A4LaIaac9fOUNKPjpBlklW3FIdQuwUX2fOLk1TAkfOpvK9xLftXO4I/vIFkdo81XCZ86CHW/CDuX5/4/ZExsXAXROtbRggWIxZxdV/h7AJL6ekuNdKIvdEycTVtlgcpGag799gC6voDHiLHLOrOYbc04YIe/s/qVa2aIoT18g9oUCI0b5HTjDepYFBCoTXaZwzhLAOkWddTvHisErXFxMxxMgY9a1L1x8pHqR9GEOTfiFGHdwl4I7GJ5PEd9mMTl+WtSQ9hOJ4NgLc2tRC1hx64DRd25UZdXGKf1X8tnHSUvJ7zUyy9ajxfEB3lM7895cOGEfTWw8RZ0+lYDLwoqMoLNhzekfSf4UrGkf9PgXFFSFteBF5tYbsXFVrFgnygPktY5nkyi1UVE6MT0hhNbZ4yQW1AatBGfzqkNijWrs9yg2o0S1hl8qd/eKVDKYzr/rR8G+ymXie72b/n1Dygn4LLFKxKBGEaMG3tBBOcH088AxjgVkdQQcAjEuLvlVwOFlPCpXkTq6oMgsxpqmRFqCZAvb6snANmVAl5N5NThQ4oPB9U3TYEfjF6W0A2jm3HWCGyKlUbUyc8KjYfhc2+3aO/qSL5r73vc9RAXFzJvkSaCJuludre9WCykuLlgsBNDW5OEW5Go6mPLiUht6F3swa0KrOkcTgBljiG8XMOUorkSRtKvMRqVFfQfr2I1U6iIcfry/HvE2Om/G6XMpvyQt7d+VgpeiDThyzpIEYxRKOmH+VKm2UwPQJaE5i3U6Tc/Fgbn3j6CibQUciPXWN7Q4G7EafjUN3DpGYxCGev4NXI3rDRvfQdOGLZ2Z/eiRFUDdKNUuJCgfGxVjn46GGjoqMWX4sFZajTZLEalygjcheFyDgVsN0K6oBTp3+LEQrbvH9Traj9fAQbJZ9jUF8rF6XzuaTNwkajIhYJR8j8vdZ0MWugz1WaKuyGk/rfx6/BgmeJaoMJeQZnxhyIRMUUvE1Lfq6I5AUv5KeCwHFXZR1bv05tb9tj/qazln4ambaah/tnIs43M1ZNfubLySxwp/LDzt06TRudEdbIYK31AOzNGc8bu/ifSH/pSLTAnvb7tfBkBvjeLRd53KytXVmxKVLKv5vCCAITfb+Nmu7PGbW6rg30IYpgjcz8DHWZaezGJbknbT7btaj/kbuf/4uhBD2Bou3jy3fzRJpQTrejp0p7migIBNVI0SIsi/QjSAyvVKDNafjn1F2DOHiyrNn4JhjvsoZqg+l6csGzG7tKZw04hMKpUbcv8=","iv":"KCuLgbrryZ7IUtI2","ct":"RCeaHpQPJZLu34z1omYZefUVE852N4lzAbERtn5K0r9vTlBi9pGfF+AoB0q0JIz7pW5EfPeqorj570M3LMVQGebZ7yEWOHlW2Nva40acH7ygEVetkPP0TVzA+ak="}"#

    func testReplyKeyAndTagMatchWeb() throws {
        let r = try SealedVault.replyKeys(sealKey: bytes(String(repeating: "07", count: 32)))
        XCTAssertEqual(r.tag, "662c8f3d9d2650099011ed381fdcc02dcfa98ef56d8684e89f999a74f751c6e6")
        XCTAssertTrue(r.keys.kemPubHex.hasPrefix("4ad1a7bb58702dd88f809589137090bd"))
    }

    func testDeskKeyDerivationMatchesWeb() throws {
        let seed = Data(SHA512.hash(data: Data("shyware-store-recipient-kem-v1\0".utf8) + bytes(String(repeating: "0a", count: 32))))
        XCTAssertTrue(try SealedVault.MailKeys(seed: seed).kemPubHex.hasPrefix("d4e701bda2082f44233b9146be60b0bb"))
    }

    func testOpensAReplyTheWebSealed() throws {
        let r = try SealedVault.replyKeys(sealKey: bytes(String(repeating: "07", count: 32)))
        let payload = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(webReply.utf8)) as? [String: Any])
        let m = try XCTUnwrap(SealedVault.openMail(keys: r.keys, scope: SealedVault.replyScope(scope, tag: r.tag), payload: payload))
        XCTAssertEqual(m["text"] as? String, "Thank you. We looked at the dock.")
        XCTAssertNil(SealedVault.openMail(keys: r.keys, scope: SealedVault.replyScope(scope, tag: String(repeating: "00", count: 32)), payload: payload))
        let other = try SealedVault.replyKeys(sealKey: bytes(String(repeating: "09", count: 32)))
        XCTAssertNil(SealedVault.openMail(keys: other.keys, scope: SealedVault.replyScope(scope, tag: r.tag), payload: payload))
    }

    func testAnEntrySealedHereOpensForTheDeskAndTheAccount() throws {
        let seed = Data(SHA512.hash(data: Data("shyware-store-recipient-kem-v1\0".utf8) + bytes(String(repeating: "0a", count: 32))))
        let desk = try SealedVault.MailKeys(seed: seed)
        let mine = bytes(String(repeating: "0b", count: 32))
        let entry: [String: Any] = ["text": "report one", "category": "grievance", "thread": [["text": "report one", "at": "t"]]]
        let blob = try SealedVault.sealForRecipient(sealKey: mine, recipientKemPubHex: desk.kemPubHex, scope: scope, entry: entry)
        let packed = try XCTUnwrap(SealedVault.unpack(blob, SealedVault.recipientContract))
        let opened = try XCTUnwrap(SealedVault.openMail(keys: desk, scope: scope, payload: try XCTUnwrap(packed["to"] as? [String: Any])))
        XCTAssertEqual(opened["text"] as? String, "report one")
        XCTAssertEqual(opened["reply_kem_pub"] as? String, try SealedVault.replyKeys(sealKey: mine).keys.kemPubHex)
        let me = try SealedVault.openVault(key: mine, scope: scope, sealed: try XCTUnwrap(packed["self"] as? String))
        XCTAssertEqual(me["category"] as? String, "grievance")
        let r = try SealedVault.replyKeys(sealKey: mine)
        let reply = try SealedVault.sealMail(kemPubHex: r.keys.kemPubHex, scope: SealedVault.replyScope(scope, tag: r.tag), message: ["text": "seen", "at": "t"])
        XCTAssertEqual(SealedVault.openMail(keys: r.keys, scope: SealedVault.replyScope(scope, tag: r.tag), payload: reply)?["text"] as? String, "seen")
    }
}
