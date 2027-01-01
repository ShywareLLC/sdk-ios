import XCTest
@testable import ShywareSDK

/// A fake ledger route: /dispatch answers with `dispatchReply`, /submit echoes {ok, via}.
private final class LedgerStub: URLProtocol, @unchecked Sendable {
    struct Sent { let path: String; let type: String?; let bytes: Data; let posture: String? }
    nonisolated(unsafe) static var dispatchReply: (Int, String) = (200, "{}")
    nonisolated(unsafe) static var sent: [Sent] = []
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        var data = request.httpBody ?? Data()
        if let stream = request.httpBodyStream {
            stream.open(); defer { stream.close() }
            var buf = [UInt8](repeating: 0, count: 65536)
            while stream.hasBytesAvailable { let n = stream.read(&buf, maxLength: buf.count); if n <= 0 { break }; data.append(buf, count: n) }
        }
        let path = request.url!.path
        Self.sent.append(Sent(path: path, type: request.value(forHTTPHeaderField: "Content-Type"), bytes: data,
                              posture: request.value(forHTTPHeaderField: "X-Shyware-Posture")))
        let (code, text): (Int, String) = path.hasSuffix("/dispatch") ? Self.dispatchReply
            : path.hasSuffix("/submit") ? (200, #"{"ok":true,"via":"submit"}"#)
            : path.hasSuffix("/presence") ? (200, #"{"location_assessed":true,"recovery_location_allowed":true,"presence_challenge":"ch1","restricted_regions":["IR"]}"#)
            : path.hasSuffix("/web-sessions/pending") ? (200, #"{"sessions":[{"session_id":"s1","created_at":1,"expires_at":301,"commitment":"ab12cd34ef"}]}"#)
            : path.hasSuffix("/web-sessions/approve") ? (200, #"{"state":"approved","approved_until":9999999999,"write_only":false,"allowed_actions":["submit","recover"]}"#)
            : path.hasSuffix("/web-sessions/deny") ? (200, #"{"state":"denied"}"#) : (404, "{}")
        let response = HTTPURLResponse(url: request.url!, statusCode: code, httpVersion: nil, headerFields: ["Content-Type": "application/json"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(text.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

final class TwoListSubmitterTests: XCTestCase {
    private func session() -> URLSession {
        LedgerStub.sent = []
        let c = URLSessionConfiguration.ephemeral
        c.protocolClasses = [LedgerStub.self]
        return URLSession(configuration: c)
    }
    private let envelope: [String: Any] = ["op": "submit", "data": ["submission_nonce": String(repeating: "ab", count: 32)]]

    func testAWriteIsOneFixedSizeDispatchOfItsCore() async throws {
        LedgerStub.dispatchReply = (200, #"{"status":200,"body":{"ok":true,"submission_id":"s1"}}"#)
        let s = try TwoListSubmitter(ledgerBase: "https://x.example/api/ledger/chat/", core: "chat", session: session(), writeOnly: { true })
        let out = try await s.submit(envelope)
        XCTAssertEqual(out["submission_id"] as? String, "s1")
        XCTAssertEqual(LedgerStub.sent.count, 1)
        let d = LedgerStub.sent[0]
        XCTAssertEqual(d.path, "/api/ledger/chat/dispatch")
        XCTAssertEqual(d.bytes.count, 131072)
        XCTAssertEqual(d.type, "application/octet-stream")
        XCTAssertEqual(d.posture, "write_only")
        let frame = try JSONSerialization.jsonObject(with: d.bytes) as? [String: Any]
        XCTAssertEqual(frame?["kind"] as? String, "chat")
        XCTAssertEqual(frame?["version"] as? Int, 1)
        XCTAssertEqual((frame?["body"] as? [String: Any])?["op"] as? String, "submit")
    }

    func testAnApprovalIsTheExactBytesWithThisDevicesPresenceVerdict() async throws {
        let s = try TwoListSubmitter(ledgerBase: "https://x.example/api/ledger", core: "store", session: session(), bodyHeaders: { _ in ["X-Attest-Token": "t"] })
        let pending = try await s.pendingWebSessions()
        XCTAssertEqual(pending.map(\.sessionId), ["s1"])
        XCTAssertEqual(pending[0].commitmentLabel, "ab12 cd34")
        let approval = try await s.approveWebSession(id: "s1", code: "42", commitment: pending[0].commitment) { regions, _ in
            XCTAssertEqual(regions, ["IR"])
            return DevicePresenceVerdict(vpnActive: false, locationKnown: true, inRestrictedRegion: false)
        }
        XCTAssertFalse(approval.writeOnly)
        XCTAssertEqual(approval.allowedActions, ["submit", "recover"])
        let sent = LedgerStub.sent.last!
        XCTAssertEqual(sent.path, "/api/ledger/web-sessions/approve")
        XCTAssertEqual(sent.type, "application/octet-stream")
        let body = try JSONSerialization.jsonObject(with: sent.bytes) as? [String: Any]
        XCTAssertEqual(body?["code"] as? String, "42")
        XCTAssertEqual(body?["commitment"] as? String, "ab12cd34ef", "the approval names the browser's leaf")
        XCTAssertEqual((body?["device_presence"] as? [String: Any])?["challenge"] as? String, "ch1")
        try await s.denyWebSession(id: "s1")
        XCTAssertEqual(LedgerStub.sent.last?.path, "/api/ledger/web-sessions/deny")
    }

    func testARefusedFrameThrowsItsStatusAndCode() async throws {
        LedgerStub.dispatchReply = (200, #"{"status":409,"body":{"error":"nonce used","code":"replay"}}"#)
        do {
            _ = try await TwoListSubmitter(ledgerBase: "https://x.example/api/notes", core: "notes", session: session()).submit(envelope)
            XCTFail("expected a refusal")
        } catch let e as TwoListRefusal {
            XCTAssertEqual(e.status, 409)
            XCTAssertEqual(e.code, "replay")
        }
    }

    func testAServerWithoutDispatchGetsSubmitFromThenOn() async throws {
        LedgerStub.dispatchReply = (404, "{}")
        let s = try TwoListSubmitter(ledgerBase: "https://x.example/cam", core: "cam", session: session())
        let first = try await s.submit(envelope), second = try await s.submit(envelope)
        XCTAssertEqual(first["via"] as? String, "submit")
        XCTAssertEqual(second["via"] as? String, "submit")
        XCTAssertEqual(LedgerStub.sent.map(\.path), ["/cam/dispatch", "/cam/submit", "/cam/submit"])
        XCTAssertNil(LedgerStub.sent[1].posture)
    }

    func testAReplyThatIsNotAFrameFallsBack() async throws {
        LedgerStub.dispatchReply = (200, #"{"ok":true}"#)
        let out = try await TwoListSubmitter(ledgerBase: "https://x.example/l", core: "voting", session: session()).submit(envelope)
        XCTAssertEqual(out["via"] as? String, "submit")
        XCTAssertEqual(LedgerStub.sent.map(\.path), ["/l/dispatch", "/l/submit"])
    }

    func testPresenceAndCoreChecks() async throws {
        let p = try await TwoListSubmitter(ledgerBase: "https://x.example/l", core: "store", session: session()).presence()
        XCTAssertEqual(p["recovery_location_allowed"] as? Bool, true)
        XCTAssertThrowsError(try TwoListSubmitter(ledgerBase: "https://x.example/l", core: "dummy"))
        XCTAssertThrowsError(try CoverTrafficAdapter.encode(kind: "chat", body: Data("{}".utf8)))
    }

    func testOrgClientBallotsGoOutAsVotingDispatches() async throws {
        LedgerStub.dispatchReply = (200, #"{"status":200,"body":{"ok":true}}"#)
        let org = OrgClient(apiBase: "https://quorum.example", session: session())
        _ = try await org.submitBallot(envelope)
        XCTAssertEqual(LedgerStub.sent.map(\.path), ["/api/ledger/voting/dispatch"])
        LedgerStub.dispatchReply = (200, #"{"status":403,"body":{"error":"not eligible","code":"eligibility"}}"#)
        do { _ = try await org.submitBallot(envelope); XCTFail("expected a refusal") }
        catch let r as EnrollmentRefusal { XCTAssertEqual(r.status, 403); XCTAssertEqual(r.code, "eligibility") }
    }
}
