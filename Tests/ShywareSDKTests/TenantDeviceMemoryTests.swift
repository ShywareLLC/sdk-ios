import XCTest
@testable import ShywareSDK

final class TenantDeviceMemoryTests: XCTestCase {
    actor Log { var calls: [(String, Data, [String: String])] = []; func add(_ c: (String, Data, [String: String])) { calls.append(c) } }

    func testClearGoesEnclaveThenRAThenRelayUnderAnAssertionOverTheExactBytes() async throws {
        let log = Log()
        let enclaveAsked = Log()
        let enclave: NotesClient.Enclave = { path, body in
            await enclaveAsked.add((path, try JSONSerialization.data(withJSONObject: body, options: .sortedKeys), [:]))
            return (200, ["approval": ["contract": "shyware-device-clear-v1", "ledger": "community", "tenant": "keybox", "key_id": body["key_id"] as! String,
                                       "person": String(repeating: "ab", count: 32), "expires_at": 1_800_000_120, "sig": "E"]])
        }
        let relay: TenantDeviceMemory.Relay = { path, body, headers in
            await log.add((path, body, headers))
            return path == "/device-clear" ? (200, ["ra_sig": "R"]) : (200, ["cleared": true])
        }
        let cleared = try await TenantDeviceMemory.clear(keyId: "key-id-0123456789", ledger: "community", tenant: "keybox", proof: ["id_token": "t"],
                                                         enclave: enclave, assertion: { "tok:" + String(data: $0, encoding: .utf8)!.prefix(8) }, relay: relay)
        XCTAssertTrue(cleared)
        let asked = await enclaveAsked.calls
        XCTAssertEqual(asked.first?.0, "/attest/tenant/clear")
        let ask = try JSONSerialization.jsonObject(with: asked[0].1) as! [String: Any]
        XCTAssertEqual(ask["id_token"] as? String, "t")
        XCTAssertNil(ask["scope"], "a sign-in clear names no Didit scope")
        let calls = await log.calls
        XCTAssertEqual(calls.map(\.0), ["/device-clear", "/attest/clear"])
        XCTAssertTrue(calls[0].2.isEmpty, "the RA co-sign needs no assertion")
        let body = try JSONSerialization.jsonObject(with: calls[1].1) as! [String: Any]
        XCTAssertEqual(body["ra_sig"] as? String, "R")
        XCTAssertEqual((body["approval"] as? [String: Any])?["sig"] as? String, "E")
        XCTAssertEqual(calls[1].2["X-Attest-Token"], "tok:" + String(data: calls[1].1, encoding: .utf8)!.prefix(8))
        XCTAssertEqual(calls[1].2["X-Attest-Platform"], "ios")
    }

    func testADiditClearNamesTheClearScopeAndARefusalStopsBeforeTheRA() async throws {
        let log = Log()
        let enclave: NotesClient.Enclave = { _, body in
            XCTAssertEqual(body["scope"] as? String, "vau-money/devices/clear")
            return (428, ["error": "A fresh verification is required", "code": "fresh_scan_required"])
        }
        let relay: TenantDeviceMemory.Relay = { p, b, h in await log.add((p, b, h)); return (200, [:]) }
        do {
            _ = try await TenantDeviceMemory.clear(keyId: "key-id-0123456789", ledger: "community", tenant: "vau-money", proof: ["device_id": "d"],
                                                   enclave: enclave, assertion: { _ in "t" }, relay: relay)
            XCTFail("expected a refusal")
        } catch let r as TwoListRefusal {
            XCTAssertEqual(r.status, 428); XCTAssertEqual(r.code, "fresh_scan_required")
        }
        let none = await log.calls
        XCTAssertTrue(none.isEmpty)
    }

    func testIntegrityReportIsSentAsTheAssertedBytes() async throws {
        let log = Log()
        let relay: TenantDeviceMemory.Relay = { p, b, h in await log.add((p, b, h)); return (200, ["blocked": true]) }
        let blocked = try await TenantDeviceMemory.reportIntegrity(DeviceIntegrityReport(build: "1(1)", textHash: "", signals: ["file:/var/jb"]),
                                                                   keyId: "k", assertion: { "a:\($0.count)" }, relay: relay)
        XCTAssertTrue(blocked)
        let c = await log.calls
        XCTAssertEqual(c[0].0, "/attest/integrity")
        XCTAssertEqual(c[0].2["X-Attest-Token"], "a:\(c[0].1.count)")
    }
}
