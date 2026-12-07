import XCTest
@testable import ShywareSDK

/// Same vectors as ballotrules.TestEncodeChoicesIsUnambiguous in ShywareLLC/core.
final class BallotSigMessageTests: XCTestCase {
    func testChoicesEncodeExactlyAsTheChainDoes() {
        XCTAssertEqual(BallotSigMessage.encodeChoices([]), "0")
        XCTAssertEqual(BallotSigMessage.encodeChoices(["yes"]), "1|3:yes")
        XCTAssertEqual(BallotSigMessage.encodeChoices(["a|1:b"]), "1|5:a|1:b")
        XCTAssertEqual(BallotSigMessage.encodeChoices(["a", "1:b"]), "2|1:a|3:1:b")
        XCTAssertEqual(BallotSigMessage.encodeChoices(["é"]), "1|2:é")
    }

    func testSignedMessagesCarryTheDirection() {
        XCTAssertEqual(String(decoding: BallotSigMessage.cast(nonce: "n1", pollId: "poll", choices: ["yes"]), as: UTF8.self), "n1:poll:1|3:yes")
        XCTAssertEqual(String(decoding: BallotSigMessage.update(nonce: "n2", pollId: "poll", choices: []), as: UTF8.self), "update:n2:poll:0")
    }
}
