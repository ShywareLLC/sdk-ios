import XCTest
@testable import ShywareSDK

/// A fake consumer: <membersBase>/registry lists `leaves`; the store ledger takes writes;
/// web-session routes answer as the relay does.
private final class ConsumerStub: URLProtocol, @unchecked Sendable {
    struct Sent { let path: String; let auth: String?; let bytes: Data }
    nonisolated(unsafe) static var leaves: [String] = []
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
        Self.sent.append(Sent(path: path, auth: request.value(forHTTPHeaderField: "Authorization"), bytes: data))
        let leaves = (try? JSONSerialization.data(withJSONObject: ["leaves": Self.leaves])).flatMap { String(data: $0, encoding: .utf8) } ?? "{}"
        let (code, text): (Int, String) = path.hasSuffix("/members/registry") ? (200, leaves)
            : path.hasSuffix("/dispatch") ? (200, #"{"status":200,"body":{"ok":true}}"#)
            : path.hasSuffix("/web-sessions/pending") ? (200, #"{"sessions":[{"session_id":"s1","created_at":1,"expires_at":301,"commitment":"ab12cd34ef"}]}"#)
            : path.hasSuffix("/presence") ? (200, #"{"location_assessed":true,"presence_challenge":"ch1","restricted_regions":[]}"#)
            : path.hasSuffix("/web-sessions/approve") ? (200, #"{"state":"approved","write_only":false,"allowed_actions":["register"]}"#)
            : (404, "{}")
        let response = HTTPURLResponse(url: request.url!, statusCode: code, httpVersion: nil, headerFields: ["Content-Type": "application/json"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(text.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

final class TenantDeviceTests: XCTestCase {
    private var tenant = ""
    private func session() -> URLSession {
        ConsumerStub.sent = []; ConsumerStub.leaves = []
        let c = URLSessionConfiguration.ephemeral
        c.protocolClasses = [ConsumerStub.self]
        return URLSession(configuration: c)
    }
    private func device(_ s: URLSession) -> TenantDevice {
        tenant = "device-test-\(UUID().uuidString.prefix(8))"
        return TenantDevice(tenant: tenant, apiBase: "https://x.example/", gateBase: "https://gate.example", idToken: { "tok" }, session: s)
    }
    override func tearDown() {
        KeychainNoteDeviceStore(appId: tenant).forget(tenant: "\(tenant)/device")
        UserDefaults.standard.dictionaryRepresentation().keys.filter { $0.hasPrefix("\(tenant).device.") }.forEach { UserDefaults.standard.removeObject(forKey: $0) }
    }

    func testTheLeafIsTheMembershipCommitmentOfOneKeptSecret() throws {
        let d = device(session())
        XCTAssertEqual(try d.leaf(), try d.leaf())
        XCTAssertEqual(try d.leaf().count, 64)
        XCTAssertEqual(d.membersBase, "https://x.example/api/members")
    }

    func testARegisteredPhoneRegistersAtOnceAndItsClientWritesThroughIt() async throws {
        let s = session()
        let d = device(s)
        ConsumerStub.leaves = [try d.leaf()]
        let submitter = try TwoListSubmitter(ledgerBase: "https://x.example/api/ledger", core: "store", session: s,
                                             bodyHeaders: { _ in ["X-Attest-Token": "t"] }, device: d)
        _ = try await submitter.submit(["op": "submit"])
        _ = try await submitter.submit(["op": "submit"])
        let paths = ConsumerStub.sent.map(\.path)
        XCTAssertEqual(paths.filter { $0 == "/api/members/registry" }.count, 1, "registration is checked once, before the first write")
        XCTAssertEqual(paths.filter { $0 == "/api/ledger/dispatch" }.count, 2)
        XCTAssertLessThan(paths.firstIndex(of: "/api/members/registry")!, paths.firstIndex(of: "/api/ledger/dispatch")!)
    }

    func testAnUnregisteredPhoneWithoutAppAttestWritesNothing() async throws {
        let s = session()
        let d = device(s)
        guard !d.provider.isSupported else { throw XCTSkip("App Attest is available here") }
        let submitter = try TwoListSubmitter(ledgerBase: "https://x.example/api/ledger", core: "chat", session: s, device: d)
        do { _ = try await submitter.submit(["op": "submit"]); XCTFail("an unattested phone wrote") } catch let e as TenantDevice.Failure {
            XCTAssertTrue(e.message.contains("App Attest"))
        }
        XCTAssertFalse(ConsumerStub.sent.contains { $0.path.hasSuffix("/dispatch") })
    }

    func testAPublishedLeafThatLeftTheRegistryIsSuspendedNotReRegistered() async throws {
        let s = session()
        let d = device(s)
        UserDefaults.standard.set(true, forKey: "\(tenant).device.published.\(try d.leaf())")
        do { try await d.register(); XCTFail("a suspended phone registered again") } catch let e as TenantDevice.Failure {
            XCTAssertTrue(e.message.contains("suspended"))
        }
        XCTAssertEqual(ConsumerStub.sent.map(\.path), ["/api/members/registry"])
    }

    func testApprovingABrowserNamesItsLeafBehindTheSignIn() async throws {
        let s = session()
        let d = device(s)
        let pending = try await d.pendingBrowsers()
        XCTAssertEqual(pending.first?.commitmentLabel, "ab12 cd34")
        _ = try await d.approveBrowser(pending[0], code: "42")
        let approve = ConsumerStub.sent.last { $0.path == "/api/members/web-sessions/approve" }!
        XCTAssertEqual(approve.auth, "Bearer tok")
        let body = try JSONSerialization.jsonObject(with: approve.bytes) as? [String: Any]
        XCTAssertEqual(body?["commitment"] as? String, "ab12cd34ef")
        XCTAssertEqual(body?["code"] as? String, "42")
    }
}
