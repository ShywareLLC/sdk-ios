import XCTest
@testable import ShywareSDK

/// Live seller leg against Thumbprint (node/solicitationGrants.cjs): skipped unless SOL_PHONE_STATE
/// ({token, campaignAddress, run}) and SOL_DEVICE (a Didit test device) name files.
final class GrantStoreLiveTests: XCTestCase {
    func testSellerSealsAndGrantsOnThumbprint() async throws {
        let env = ProcessInfo.processInfo.environment
        guard let statePath = env["SOL_PHONE_STATE"], let devicePath = env["SOL_DEVICE"] else { throw XCTSkip("live run only") }
        let st = try JSONSerialization.jsonObject(with: Data(contentsOf: URL(fileURLWithPath: statePath))) as! [String: Any]
        let device = try JSONDecoder().decode(DiditDevice.self, from: Data(contentsOf: URL(fileURLWithPath: devicePath)))
        let token = st["token"] as! String, run = st["run"] as! String, campaign = st["campaignAddress"] as! String
        let scope = "thumbprint/store/solicitations/seal"
        let enclave = EnclaveTransport.enclave(gateBase: "https://attest.thumbprint.us:8443")
        let ra = URL(string: "https://vote.thumbprint.us/api/solicitations/wire-half")!
        let key = try await SplitKey.keyFor(enclave: enclave, raHalfURL: ra, ledger: "thumbprint", tenant: "thumbprint", scope: scope,
                                            proof: try SplitKey.diditProof(device: device, scope: scope))
        let again = try await SplitKey.keyFor(enclave: enclave, raHalfURL: ra, ledger: "thumbprint", tenant: "thumbprint", scope: scope,
                                              proof: try SplitKey.diditProof(device: device, scope: scope))
        XCTAssertEqual(key, again, "the split key re-derives (nothing stored)")
        let store = GrantStore(base: "https://vote.thumbprint.us/api/solicitations", scope: "thumbprint/solicitations") { ["Authorization": "Bearer \(token)"] }
        try await store.publish(ownerKey: key, entry: ["v": 1, "email": "ios-seller-\(run)@example.invalid", "phone": "+15555550123"])
        let granted = try await store.grantAll(ownerKey: key, purpose: "solicitation")
        XCTAssertEqual(granted.filter { $0["address"] as? String == campaign }.count, 1)
        let reopened = try await GrantStore(base: "https://vote.thumbprint.us/api/solicitations", scope: "thumbprint/solicitations") { ["Authorization": "Bearer \(token)"] }.item(ownerKey: key)
        XCTAssertEqual(reopened?.entry["phone"] as? String, "+15555550123")
    }
}
