import XCTest
@testable import ShywareSDK

final class DeviceMemoryTests: XCTestCase {
    actor Log { var calls: [(String, Data, [String: String])] = []; func add(_ c: (String, Data, [String: String])) { calls.append(c) } }

    static func approval(_ keyId: String, tenant: String = "keybox") -> [String: Any] {
        ["contract": "shyware-device-reinstate-v1", "ledger": "community", "tenant": tenant, "key_id": keyId,
         "person": String(repeating: "ab", count: 32), "expires_at": 1_800_000_120, "sig": "E"]
    }

    func testATenantClearGoesEnclaveThenRAThenRelayUnderAnAssertionOverTheExactBytes() async throws {
        let log = Log(), asked = Log()
        let enclave: NotesClient.Enclave = { path, body in
            await asked.add((path, try JSONSerialization.data(withJSONObject: body, options: .sortedKeys), [:]))
            return (200, ["approval": Self.approval(body["key_id"] as! String)])
        }
        let relay: DeviceMemory.Relay = { path, body, headers in
            await log.add((path, body, headers))
            return path == "/device-reinstate" ? (200, ["ra_sig": "R"]) : (200, ["reinstated": true])
        }
        let keyId = "key-id-0123456789"
        let approval = try await DeviceMemory.tenantApproval(keyId: keyId, ledger: "community", tenant: "keybox", proof: ["id_token": "t"], enclave: enclave)
        let reinstated = try await DeviceMemory.reinstate(approval: approval, keyId: keyId, raPath: "/device-reinstate",
                                                   assertion: { "tok:" + String(data: $0, encoding: .utf8)!.prefix(8) }, relay: relay)
        XCTAssertTrue(reinstated)
        let a = await asked.calls
        XCTAssertEqual(a.first?.0, "/attest/tenant/reinstate")
        let ask = try JSONSerialization.jsonObject(with: a[0].1) as! [String: Any]
        XCTAssertEqual(ask["id_token"] as? String, "t")
        XCTAssertNil(ask["scope"], "a sign-in reinstatement names no Didit scope")
        let calls = await log.calls
        XCTAssertEqual(calls.map(\.0), ["/device-reinstate", "/attest/reinstate"])
        XCTAssertTrue(calls[0].2.isEmpty, "the RA co-sign needs no assertion")
        let body = try JSONSerialization.jsonObject(with: calls[1].1) as! [String: Any]
        XCTAssertEqual(body["ra_sig"] as? String, "R")
        XCTAssertEqual((body["approval"] as? [String: Any])?["sig"] as? String, "E")
        XCTAssertEqual(calls[1].2["X-Attest-Token"], "tok:" + String(data: calls[1].1, encoding: .utf8)!.prefix(8))
    }

    func testThumbprintsClearUsesTheSameTwoPartyStepsWithItsRelayRA() async throws {
        let log = Log()
        let relay: DeviceMemory.Relay = { p, b, h in await log.add((p, b, h)); return p == "/ra/device-reinstate" ? (200, ["ra_sig": "R"]) : (200, ["reinstated": true]) }
        let ok = try await DeviceMemory.reinstate(approval: Self.approval("k-thumb-0123456789", tenant: "thumbprint"), keyId: "k-thumb-0123456789",
                                              raPath: "/ra/device-reinstate", assertion: { _ in "a" }, relay: relay)
        XCTAssertTrue(ok)
        let paths = await log.calls.map(\.0)
        XCTAssertEqual(paths, ["/ra/device-reinstate", "/attest/reinstate"])
        do {
            _ = try await DeviceMemory.reinstate(approval: Self.approval("other-key-0123456"), keyId: "k-thumb-0123456789",
                                             raPath: "/ra/device-reinstate", assertion: { _ in "a" }, relay: relay)
            XCTFail("an approval for another key must not be sent")
        } catch is TwoListRefusal {}
    }

    func testADiditClearNamesTheClearScopeAndARefusalStopsBeforeTheRA() async throws {
        let enclave: NotesClient.Enclave = { _, body in
            XCTAssertEqual(body["scope"] as? String, "vau-money/devices/reinstate")
            return (428, ["error": "A fresh verification is required", "code": "fresh_scan_required"])
        }
        do {
            _ = try await DeviceMemory.tenantApproval(keyId: "key-id-0123456789", ledger: "community", tenant: "vau-money", proof: ["device_id": "d"], enclave: enclave)
            XCTFail("expected a refusal")
        } catch let r as TwoListRefusal {
            XCTAssertEqual(r.status, 428); XCTAssertEqual(r.code, "fresh_scan_required")
        }
    }

    func testIntegrityReportIsSentAsTheAssertedBytes() async throws {
        let log = Log()
        let relay: DeviceMemory.Relay = { p, b, h in await log.add((p, b, h)); return (200, ["suspended": true]) }
        let suspended = try await DeviceMemory.reportIntegrity(DeviceIntegrityReport(build: "1(1)", textHash: "", signals: ["file:/var/jb"]),
                                                             assertion: { "a:\($0.count)" }, relay: relay)
        XCTAssertTrue(suspended)
        let c = await log.calls
        XCTAssertEqual(c[0].0, "/attest/integrity")
        XCTAssertEqual(c[0].2["X-Attest-Token"], "a:\(c[0].1.count)")
    }
}
