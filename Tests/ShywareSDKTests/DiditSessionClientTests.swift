import XCTest
@testable import ShywareSDK

private final class DiditStub: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var reply: (Int, String) = (200, "{}")
    nonisolated(unsafe) static var seen: URLRequest?
    nonisolated(unsafe) static var body: [String: Any] = [:]
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.seen = request
        if let stream = request.httpBodyStream {
            stream.open(); defer { stream.close() }
            var data = Data(); var buf = [UInt8](repeating: 0, count: 4096)
            while stream.hasBytesAvailable { let n = stream.read(&buf, maxLength: buf.count); if n <= 0 { break }; data.append(buf, count: n) }
            Self.body = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        }
        let response = HTTPURLResponse(url: request.url!, statusCode: Self.reply.0, httpVersion: nil, headerFields: ["Content-Type": "application/json"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(Self.reply.1.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

final class DiditSessionClientTests: XCTestCase {
    private func session() -> URLSession {
        let c = URLSessionConfiguration.ephemeral
        c.protocolClasses = [DiditStub.self]
        return URLSession(configuration: c)
    }

    func testStartsTheSessionBoundToTheCommitment() async throws {
        DiditStub.reply = (200, #"{"sessionId":"s1","userId":"oneway:u1","url":"https://verify.didit.me/s1"}"#)
        let s = try await DiditSessionClient(serverBase: "https://oneway.wiki/", session: session(), headers: { ["Authorization": "Bearer t"] })
            .start(deviceCommitment: String(repeating: "ab", count: 32))
        XCTAssertEqual(s, DiditSession(sessionId: "s1", userId: "oneway:u1", url: URL(string: "https://verify.didit.me/s1")!))
        XCTAssertEqual(DiditStub.seen?.url?.absoluteString, "https://oneway.wiki/api/identity/didit-session")
        XCTAssertEqual(DiditStub.seen?.value(forHTTPHeaderField: "Authorization"), "Bearer t")
        XCTAssertEqual(DiditStub.body["deviceCommitment"] as? String, String(repeating: "ab", count: 32))
        XCTAssertEqual(DiditStub.body["platform"] as? String, "ios")
    }

    func testARefusalCarriesTheServersError() async {
        DiditStub.reply = (401, #"{"error":"Authorization required"}"#)
        do {
            _ = try await DiditSessionClient(serverBase: "https://oneway.wiki", session: session()).start(deviceCommitment: "00")
            XCTFail("expected a refusal")
        } catch let r as EnrollmentRefusal {
            XCTAssertEqual(r.status, 401)
            XCTAssertEqual(r.message, "Authorization required")
        } catch { XCTFail("\(error)") }
    }
}
