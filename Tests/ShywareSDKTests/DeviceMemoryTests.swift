import XCTest
@testable import ShywareSDK

final class DeviceMemoryTests: XCTestCase {
    actor Log { var calls: [(String, Data, [String: String])] = []; func add(_ c: (String, Data, [String: String])) { calls.append(c) } }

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
