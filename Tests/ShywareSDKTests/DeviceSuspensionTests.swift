import XCTest
@testable import ShywareSDK

private final class RegistryStub: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var sent: [(path: String, body: Data, auth: String?)] = []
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
        Self.sent.append((path, data, request.value(forHTTPHeaderField: "Authorization")))
        let text = path == "/ra/membership-reinstate" ? #"{"reconciliation_signature":"R"}"# : #"{"committed":true}"#
        let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: ["Content-Type": "application/json"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(text.utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

final class DeviceSuspensionTests: XCTestCase {
    let leaf = String(repeating: "ab", count: 32)

    func testRequestNamesExactlyOneList() throws {
        let body = try DeviceSuspension.request(ledger: "community", tenant: "oneway-wiki", suspend: nil, keep: [leaf], proof: ["user_id": "u"])
        XCTAssertEqual(body["keep"] as? [String], [leaf]); XCTAssertNil(body["suspend"]); XCTAssertEqual(body["user_id"] as? String, "u")
        XCTAssertEqual(body["tenant"] as? String, "oneway-wiki")
        XCTAssertThrowsError(try DeviceSuspension.request(ledger: "c", tenant: "t", suspend: [leaf], keep: [leaf], proof: [:]))
        XCTAssertThrowsError(try DeviceSuspension.request(ledger: "c", tenant: "t", suspend: [], keep: nil, proof: [:]))
        XCTAssertThrowsError(try DeviceSuspension.request(ledger: "c", tenant: "t", suspend: ["xyz"], keep: nil, proof: [:]))
    }

    func testSomeoneElsesLeavesAreNotOwnedAndNothingIsPosted() async throws {
        let enclave: NotesClient.Enclave = { _, _ in (404, ["error": "None of these registrations are yours"]) }
        do {
            _ = try await DeviceSuspension.suspend(enclave: enclave, txURL: URL(string: "https://127.0.0.1:1/suspend")!, ledger: "community", tenant: "t", suspend: [leaf], proof: [:])
            XCTFail("expected NotOwner")
        } catch is DeviceSuspension.NotOwner {}
    }

    func testAnUnexpectedTransactionIsRefusedBeforePosting() async throws {
        let enclave: NotesClient.Enclave = { _, _ in (200, ["type": 16, "data": ["commitments": [String(repeating: "ab", count: 32)]]]) }
        do {
            _ = try await DeviceSuspension.suspend(enclave: enclave, txURL: URL(string: "https://127.0.0.1:1/suspend")!, ledger: "community", tenant: "t", keep: [leaf], proof: [:])
            XCTFail("expected a refusal")
        } catch let r as DeviceSuspension.Refusal { XCTAssertTrue(r.message.contains("unexpected")) }
    }

    func testAReinstatementNamesItsListAndAStaleDiditCredentialAsksForAFreshScan() async throws {
        let body = try DeviceSuspension.request(ledger: "community", tenant: "oneway-wiki", suspend: [leaf], keep: nil, proof: [:], verb: "reinstate")
        XCTAssertEqual(body["reinstate"] as? [String], [leaf]); XCTAssertNil(body["suspend"])
        let enclave: NotesClient.Enclave = { path, _ in
            XCTAssertEqual(path, "/membership/reinstate")
            return (428, ["error": "A fresh verification is required", "code": "fresh_scan_required"])
        }
        do {
            _ = try await DeviceSuspension.reinstate(enclave: enclave, raURL: URL(string: "https://127.0.0.1:1/ra")!, txURL: URL(string: "https://127.0.0.1:1/tx")!,
                                                     ledger: "community", tenant: "oneway-wiki", reinstate: [leaf], proof: [:])
            XCTFail("expected FreshScanRequired")
        } catch is DeviceSuspension.FreshScanRequired {}
    }

    func testSortedKeysReproduceTheBytesTheGateSigned() throws {
        // The enclave emits {commitments, contract, expected_root}; re-encoded with sorted keys, the same bytes.
        let signed = "{\"commitments\":[\"\(leaf)\"],\"contract\":\"shyware-membership-reinstate-v1\",\"expected_root\":\"\(leaf)\"}"
        let parsed = try JSONSerialization.jsonObject(with: Data(signed.utf8))
        let again = try JSONSerialization.data(withJSONObject: parsed, options: [.sortedKeys, .withoutEscapingSlashes])
        XCTAssertEqual(String(decoding: again, as: UTF8.self), signed)
    }

    // Thumbprint's relay and every tenant finish alike: the RA co-signs the gate's bytes, then tx 19.
    func testFinishSendsTheGatesBytesToTheRAThenPostsTx19() async throws {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [RegistryStub.self]
        let session = URLSession(configuration: config)
        RegistryStub.sent = []
        let gate: [String: Any] = ["reinstatement": ["commitments": [leaf], "contract": "shyware-membership-reinstate-v1", "expected_root": leaf], "signature": "G"]
        let r = try await DeviceSuspension.finish(gate: gate, raURL: URL(string: "https://relay.test/ra/membership-reinstate")!,
                                                  txURL: URL(string: "https://relay.test/membership/tx")!, session: session, headers: ["Authorization": "Bearer t"])
        XCTAssertEqual(r.suspended, [leaf])
        XCTAssertEqual(RegistryStub.sent.map(\.path), ["/ra/membership-reinstate", "/membership/tx"])
        XCTAssertEqual(RegistryStub.sent.map(\.auth), ["Bearer t", "Bearer t"], "Thumbprint's relay takes writes from signed-in accounts only")
        let signed = "{\"commitments\":[\"\(leaf)\"],\"contract\":\"shyware-membership-reinstate-v1\",\"expected_root\":\"\(leaf)\"}"
        XCTAssertEqual(String(decoding: RegistryStub.sent[0].body, as: UTF8.self), "{\"reinstatement\":\(signed),\"signature\":\"G\"}")
        XCTAssertEqual(String(decoding: RegistryStub.sent[1].body, as: UTF8.self),
                       "{\"data\":{\"reconciliation_signature\":\"R\",\"reinstatement\":\(signed)},\"signature\":\"G\",\"type\":19}")
    }
}
