import XCTest
@testable import ShywareSDK

private final class OwnerStub: URLProtocol, @unchecked Sendable {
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

final class EntryOwnerTests: XCTestCase {
    private let device = DiditDevice(userId: "mux-com:u1", deviceId: "d1", secretHex: String(repeating: "11", count: 32), identityKeyHex: String(repeating: "22", count: 32))
    private func client() -> TenantEnrollmentClient {
        let c = URLSessionConfiguration.ephemeral
        c.protocolClasses = [OwnerStub.self]
        return TenantEnrollmentClient(gateBase: "https://gate.test", session: URLSession(configuration: c))
    }

    func testAsksForTheBatchWithTheDeviceProofAndReadsTheOwned() async throws {
        let id = String(repeating: "ab", count: 32), pub = String(repeating: "cd", count: 1952)
        OwnerStub.reply = (200, #"{"owned":[{"submission_id":"\#(id)","statement":"{}","signature":"ee"}]}"#)
        let owned = try await client().entryOwner(device: device, devicePubHex: pub, scope: "mux-com/cam/originals", ledger: "community", submissionIds: [id, String(repeating: "01", count: 32)])
        XCTAssertEqual(owned, [EntryOwnership(submissionId: id, statement: "{}", signature: "ee")])
        XCTAssertEqual(OwnerStub.seen?.url?.absoluteString, "https://gate.test/entry/owner")
        XCTAssertEqual(OwnerStub.body["submission_ids"] as? [String], [id, String(repeating: "01", count: 32)])
        XCTAssertEqual(OwnerStub.body["scope"] as? String, "mux-com/cam/originals")
        XCTAssertEqual(OwnerStub.body["voter_pub_key"] as? String, pub)
        XCTAssertNotNil(OwnerStub.body["mac"] as? String)
        XCTAssertEqual(owned.first?.json["submission_id"], id)
    }

    func testSignInOwnershipSendsOnlyTheIdToken() async throws {
        let id = String(repeating: "ab", count: 32)
        OwnerStub.reply = (200, #"{"owned":[{"submission_id":"\#(id)","statement":"{}","signature":"ee"}]}"#)
        let owned = try await client().entryOwner(idToken: "a.b.c", scope: "mux-com/cam/originals", ledger: "community", submissionIds: [id])
        XCTAssertEqual(owned.map(\.submissionId), [id])
        XCTAssertEqual(OwnerStub.body["id_token"] as? String, "a.b.c")
        XCTAssertNil(OwnerStub.body["mac"]); XCTAssertNil(OwnerStub.body["voter_pub_key"])
        XCTAssertEqual(OwnerStub.body["submission_ids"] as? [String], [id])
    }

    func testEnrollsFromTheSignInForOneEntry() async throws {
        let ih = String(repeating: "12", count: 32), nonce = String(repeating: "34", count: 32)
        OwnerStub.reply = (200, #"{"identity_hash":"\#(ih)","idv_attestation_sig":"c2ln"}"#)
        let a = try await client().enrollWithAccount(idToken: "a.b.c", devicePubHex: "cd", scope: "mux-com/cam/originals", ledger: "community", messageNonce: nonce)
        XCTAssertEqual(a.identityHash, ih)
        XCTAssertEqual(OwnerStub.seen?.url?.absoluteString, "https://gate.test/enroll/oidc")
        XCTAssertEqual(OwnerStub.body["message_nonce"] as? String, nonce)
        XCTAssertEqual(OwnerStub.body["id_token"] as? String, "a.b.c")
        XCTAssertEqual(OwnerStub.body["device_pub_key"] as? String, "cd")
    }

    func testRefusesBadIdsBeforeAsking() async {
        do {
            _ = try await client().entryOwner(device: device, devicePubHex: "00", scope: "s", ledger: "community", submissionIds: ["nothex"])
            XCTFail("expected a refusal")
        } catch is EnrollmentRefusal {} catch { XCTFail("\(error)") }
    }
}
