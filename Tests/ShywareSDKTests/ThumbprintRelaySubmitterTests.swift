import XCTest
import CryptoKit
@testable import ShywareSDK

private final class RelayStub: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var seen: [(path: String, body: Data, token: String?)] = []
    nonisolated(unsafe) static var dispatchRoute = true
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        var body = request.httpBody ?? Data()
        if body.isEmpty, let stream = request.httpBodyStream {
            stream.open(); defer { stream.close() }
            var buf = [UInt8](repeating: 0, count: 65536)
            while stream.hasBytesAvailable { let n = stream.read(&buf, maxLength: buf.count); if n <= 0 { break }; body.append(buf, count: n) }
        }
        let path = request.url!.path
        Self.seen.append((path, body, request.value(forHTTPHeaderField: "X-Attest-Token")))
        let (code, text): (Int, String) = switch path {
        case "/dispatch": Self.dispatchRoute ? (200, #"{"status":200,"body":{"queued":true,"presence_challenge":"c-frame"}}"#) : (404, "{}")
        case "/ballots", "/ballots/update": (200, #"{"queued":true,"presence_challenge":"c-plain"}"#)
        default: (404, "{}")
        }
        client?.urlProtocol(self, didReceive: HTTPURLResponse(url: request.url!, statusCode: code, httpVersion: nil, headerFields: nil)!, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(text.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

private actor Replies { var all: [[String: Any]] = []; func add(_ r: [String: Any]) { all.append(r) } }

final class ThumbprintRelaySubmitterTests: XCTestCase {
    private let tx: [String: Any] = ["type": 2, "signature": "AQ==", "data": ["poll_id": "p1"]]
    private static func hex(_ d: Data) -> String { SHA256.hash(data: d).map { String(format: "%02x", $0) }.joined() }

    private func submitter(dispatch: Bool, replies: Replies) throws -> TwoListSubmitter {
        let c = URLSessionConfiguration.ephemeral; c.protocolClasses = [RelayStub.self]
        return try TwoListSubmitter(ledgerBase: "https://relay.test", core: "cast", session: URLSession(configuration: c),
                                    dispatch: dispatch, paths: ["cast": "/ballots", "update": "/ballots/update"],
                                    bodyHeaders: { ["X-Attest-Token": "token-over-" + Self.hex($0)] },
                                    onReply: { await replies.add($0) })
    }

    func testACastIsOneAttestedDispatchOfTheSameBytesVotingClientSentBefore() async throws {
        RelayStub.seen = []; RelayStub.dispatchRoute = true
        let replies = Replies()
        _ = try await submitter(dispatch: true, replies: replies).submit(tx, kind: "cast")
        let sent = try XCTUnwrap(RelayStub.seen.first)
        XCTAssertEqual(RelayStub.seen.count, 1)
        XCTAssertEqual(sent.path, "/dispatch")
        XCTAssertEqual(sent.body, try CoverTrafficAdapter.encode(kind: "cast", body: JSONSerialization.data(withJSONObject: tx)))
        XCTAssertEqual(sent.body.count, CoverTrafficAdapter.envelopeBytes)
        XCTAssertEqual(sent.token, "token-over-" + Self.hex(sent.body))
        let all = await replies.all
        XCTAssertTrue(all.contains { $0["presence_challenge"] as? String == "c-frame" })
    }

    func testWithoutCoverTrafficEachKindGoesPlainToItsPath() async throws {
        RelayStub.seen = []
        let s = try submitter(dispatch: false, replies: Replies())
        _ = try await s.submit(tx, kind: "cast"); _ = try await s.submit(tx, kind: "update")
        XCTAssertEqual(RelayStub.seen.map(\.path), ["/ballots", "/ballots/update"])
    }

    func testAnUnknownKindIsRefusedBeforeAnythingIsSent() async throws {
        RelayStub.seen = []
        do { _ = try await submitter(dispatch: true, replies: Replies()).submit(tx, kind: "store"); XCTFail("sent") } catch {}
        XCTAssertTrue(RelayStub.seen.isEmpty)
    }
}
