import XCTest
@testable import ShywareSDK

final class DeviceMemoryTests: XCTestCase {
    actor Log { var calls: [(String, Data, [String: String])] = []; func add(_ c: (String, Data, [String: String])) { calls.append(c) } }

    static func approval(_ keyId: String, tenant: String = "keybox") -> [String: Any] {
        ["contract": "shyware-device-reinstate-v1", "ledger": "community", "tenant": tenant, "key_id": keyId,
         "person": String(repeating: "ab", count: 32), "expires_at": 1_800_000_120, "sig": "E"]
    }

    func testTheKeyTokenIsAskedUnderAnAssertionOverItsExactBytes() async throws {
        let log = Log()
        let relay: DeviceMemory.Relay = { path, body, headers in
            await log.add((path, body, headers))
            return (200, ["key_token": "{\"op\":\"key\"}", "key_token_sig": "S"])
        }
        let token = try await DeviceMemory.keyToken(assertion: { "tok:" + String(data: $0, encoding: .utf8)! }, relay: relay)
        XCTAssertEqual(token, ["key_token": "{\"op\":\"key\"}", "key_token_sig": "S"])
        let calls = await log.calls
        XCTAssertEqual(calls.map(\.0), ["/attest/key-token"])
        XCTAssertEqual(calls[0].2["X-Attest-Token"], "tok:{}")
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
