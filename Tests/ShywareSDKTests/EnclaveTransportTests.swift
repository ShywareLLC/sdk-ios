import XCTest
@testable import ShywareSDK

private final class GatewayStub: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var seen: [URLRequest] = []
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.seen.append(request)
        let response = HTTPURLResponse(url: request.url!, statusCode: 503, httpVersion: nil, headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

final class EnclaveTransportTests: XCTestCase {
    func testPinsAreTheCallersThenTheSharedEnclavesThenNone() {
        XCTAssertEqual(EnclaveTransport.pins(gateBase: "https://gate.example", configsHex: ["01"]), ["01"])
        XCTAssertEqual(EnclaveTransport.pins(gateBase: "https://attest.thumbprint.us:8443"), EnclaveTransport.sharedOHTTPKeyConfigsHex)
        XCTAssertEqual(EnclaveTransport.pins(gateBase: "https://attest.thumbprint.us:8443", configsHex: []), EnclaveTransport.sharedOHTTPKeyConfigsHex)
        XCTAssertNil(EnclaveTransport.pins(gateBase: "https://gate.test"))
        XCTAssertNotNil(ObliviousHTTP.preferredConfig(EnclaveTransport.sharedOHTTPKeyConfigsHex.compactMap { Data(hexString: $0) }))
    }

    func testSharedEnclaveCallsLeaveSealedWithNoPinsGiven() async {
        GatewayStub.seen = []
        let c = URLSessionConfiguration.ephemeral
        c.protocolClasses = [GatewayStub.self]
        let client = TenantEnrollmentClient(gateBase: "https://attest.thumbprint.us:8443", session: URLSession(configuration: c))
        _ = try? await client.enrollWithAccount(idToken: "a.b.c", devicePubHex: String(repeating: "cd", count: 1952), scope: "keybox/store/vault-1", ledger: "community")
        XCTAssertEqual(GatewayStub.seen.map { $0.url?.path }, ["/ohttp"])
        XCTAssertEqual(GatewayStub.seen.first?.value(forHTTPHeaderField: "Content-Type"), "message/ohttp-req")
    }

    /// SHYWARE_LIVE=1: the shared enclave opens a sealed tenant call and answers inside the ciphertext.
    func testLiveSharedEnclaveAnswersSealed() async throws {
        try XCTSkipUnless(ProcessInfo.processInfo.environment["SHYWARE_LIVE"] == "1")
        let client = TenantEnrollmentClient(gateBase: "https://attest.thumbprint.us:8443")
        do {
            _ = try await client.enrollWithAccount(idToken: "not.a.token", devicePubHex: String(repeating: "cd", count: 1952), scope: "keybox/store/vault-1", ledger: "community")
            XCTFail("an unproven account was enrolled")
        } catch let r as EnrollmentRefusal {
            print("live sealed refusal: status=\(r.status) code=\(r.code ?? "-")")
            XCTAssertEqual(r.status, 403)
            XCTAssertEqual(r.code, "account_unproven")
        }
    }
}
