import XCTest
import CryptoKit
@testable import ShywareSDK

/// Wire notes v4, pinned to the web SDK's, Android's and core's vectors, on both
/// engines (CryptoKit on 26, the bundled JavaScriptCore engine forced here).
final class NotesTests: XCTestCase {
    private func sha256Hex(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }
    private func h(_ s: String) -> String { sha256Hex(Data(s.utf8)) }
    private func random32() -> Data { Data((0..<32).map { _ in UInt8.random(in: 0...255) }) }
    private let beacon = Notes.Beacon(hash: String(repeating: "AB", count: 32), height: 41)

    private func address(_ k: WireKeys) -> [String: Any] {
        ["tenant": "oneway", "kem_pub": k.kemPubHex, "spend_point": k.spendPointHex, "holder": "aG9sZGVy", "sig": "c2ln"]
    }

    // The chain: append-only records, the note tree (transfer then output order), spent nullifiers, the registry.
    private final class Chain { var notes: [[String: Any]] = []; var tree: [String] = []; var spent: Set<String> = []; var registry: [String] = [] }
    private func publish(_ c: Chain, _ env: Notes.Envelope) {
        let d = env.envelope["data"] as! [String: Any]
        for (i, o) in (d["outputs"] as! [[String: Any]]).enumerated() {
            c.notes.append(["submission_id": env.noteIds[i], "owner_hash": o["owner_hash"]!, "payload": ["commitment": o["commitment"]!, "amount_ct": o["amount_ct"]!, "kem_ct": o["kem_ct"]!]])
            c.tree.append(Notes.noteLeaf(ownerHex: o["owner_hash"] as! String, valueHex: o["commitment"] as! String))
        }
        for n in d["nullifiers"] as? [String] ?? [] { c.spent.insert(n) }
    }
    private func records(_ c: Chain) -> [String: Any] { ["submissions": c.notes] }
    private let authority = VoterKey()
    @discardableResult private func mint(_ c: Chain, _ to: WireKeys, _ amounts: [Int64]) throws -> Notes.Envelope {
        let env = try Notes.buildMint(tenant: "oneway", assetId: "usd", beacon: beacon, issuanceId: Notes.hex(random32()),
                                      outputs: try amounts.map { try Notes.payTo(address: address(to), amount: $0) }) { try self.authority.signature(for: $0) }
        publish(c, env)
        return env
    }
    private func register(_ c: Chain, _ k: WireKeys) -> String {
        let d = Notes.hex(random32()); c.registry.append(Notes.deviceLeaf(deviceSecretHex: d, keys: k)); return d
    }
    private func verify(_ env: [String: Any], mint: UInt64 = 0, burn: UInt64 = 0, registryRoot: String? = nil) -> Bool {
        let d = env["data"] as! [String: Any]
        let nfs = (d["nullifiers"] as? [String] ?? []).reduce(Data()) { $0 + Data(hexString: $1)! }
        let outs = (d["outputs"] as! [[String: Any]]).reduce(Data()) { $0 + Data(hexString: $1["commitment"] as! String)! }
        let zero = Data(count: 32)
        return NoteSpend.verify(proof: Data(base64Encoded: d["proof"] as! String)!, nullifiers: nfs, inputCount: (d["nullifiers"] as? [String] ?? []).count,
                                notesRoot: Data(hexString: d["notes_root"] as? String ?? "") ?? zero, registryRoot: Data(hexString: registryRoot ?? d["registry_root"] as? String ?? "") ?? zero,
                                outs: outs, outputCount: (d["outputs"] as! [Any]).count, mint: mint, burn: burn, message: Notes.transferMessage(envelope: env))
    }

    func testVectorsMatchWebAndroidAndCoreOnBothEngines() throws {
        XCTAssertEqual(Notes.hex(try Notes.wireKey(enclaveHalfHex: String(repeating: "07", count: 32), raHalfHex: String(repeating: "09", count: 32))),
                       sha256Hex(Data("shynotes-wire-key-v1\0".utf8) + Data(repeating: 7, count: 32) + Data(repeating: 9, count: 32)))
        for engine in [VoterKey.Engine.automatic, .javaScript] {
            let k = try WireKeys(wireKey: Data(repeating: 7, count: 32), engine: engine)
            XCTAssertEqual(k.spendPointHex, "cb4c62575402824c8212726f02a3f26119ce001f54211a5fd9dd4c0b5cbcb04b")
            XCTAssertTrue(sha256Hex(k.kemPublicKey).hasPrefix("8d71ce49d35933e2"))
            XCTAssertTrue(sha256Hex(k.addressKey.publicKey.rawRepresentation).hasPrefix("a876cb503fad37df"))
            XCTAssertEqual(k.nullifier(tagHex: String(repeating: "09", count: 32)), "6ea3e36dbd037243e56a5228093be91e9712ce5cc74ee2617c02345aa3a78354")
            XCTAssertEqual(Notes.deviceLeaf(deviceSecretHex: String(repeating: "08", count: 32), keys: k), "daedea52df36556e5663b238ae34b1123b026f30e449f94740debb0c8ad82574")
        }
        let point = "cb4c62575402824c8212726f02a3f26119ce001f54211a5fd9dd4c0b5cbcb04b"
        XCTAssertEqual(Notes.noteOwner(spendPointHex: point, tagHex: String(repeating: "09", count: 32)), "d6b1372c8724b91ff4f3ce172fdf90233961d45bae92e8646a618a17dbe9f41c")
        XCTAssertEqual(Notes.noteValue(amount: 1234, blindHex: String(repeating: "07", count: 32)), "d55b4479d0c8d4742eba2a160a95216f8c179405ce37ba1bfeaab0672d08115e")
        XCTAssertEqual(Notes.noteValue(amount: 1 << 48, blindHex: String(repeating: "07", count: 32)), "")
        let k = Notes.amountKeys(secret: Data(repeating: 7, count: 32))
        XCTAssertEqual(k.blind, "24c54656130607a65485e8e80bacc660204853047fdeaae1bd0f86429d66a7b8")
        XCTAssertEqual(Notes.maskAmount(30, mask: k.mask), "zIR6ewxby7M=")
        XCTAssertEqual(Notes.unmaskAmount("zIR6ewxby7M=", mask: k.mask), 30)
        XCTAssertEqual(Notes.noteId(beaconHex: h("b"), nonceHex: h("n"), index: 1), "58a8cf0cb97d7b305556134fb8e0aec038f16e15e570b6da635f6ffd0b0ae44b")
        // core shynotes TestTransferVectors, and web's notesMessage.
        let note: [String: Any] = ["owner_hash": h("o"), "commitment": h("v"), "amount_ct": Data(count: 8).base64EncodedString(), "kem_ct": Data(count: 1088).base64EncodedString()]
        XCTAssertEqual(Notes.outputsHash([note]), "1d7ce44a828e5e39d630eb64b3752f858f96e3506f40f6928a287f29ae4ca877")
        var data: [String: Any] = ["scoping_id": "usd", "submission_nonce": h("n"), "beacon_block_hash": h("b"), "nullifiers": [h("i")], "notes_root": h("nr"), "registry_root": h("rr"), "outputs": [note]]
        XCTAssertEqual(Notes.hex(Notes.transferMessage(envelope: ["op": "pay", "data": data])), "812fc2f2f9efc67a310d7d37e5964294a398729435913abcf1cc2eafec69b6b2")
        data["burn"] = h("burn")
        XCTAssertEqual(Notes.hex(Notes.transferMessage(envelope: ["op": "pay", "data": data])), "283073591680888b05e42dfa14d566c7e0b6429509ccbbda831d7155f9fcfb69")
        XCTAssertEqual(Notes.hex(Notes.message(tenant: "oneway", envelope: ["op": "pay", "data": data])), "f02d84b46e8ec5b8302a0c08fea3541ef739595892e58175b6600089b81e908d")
        // The RA's half, sealed on the web to the one-time key from seed 07*64.
        let sealed: [String: Any] = ["kem_ct": "xk2W5MPBJShMFKVNn9YURVK26ZohmFoUfd7dEPNINT9o/g/bf+soNnFl3Fr7uT2ifDpZ4DUrebbyfwHgUhr9yHEKkK4QyeLW9qGILM+KCBlfFD02OAFRerybUQUTIbcHUEr0XIJeh4wfSRl7vz4a4dgDZCyzatR5iMbwLvWrx62V4D5xQSfys2LZz7U3fUKeJhf8PUnrvJXJNERq5YBdW49sdWXWzB5mKmd7LetBvm+GFgoWNqAE7T8IT30fW0MXdk+7Zz4SQ4g9JsmFTAWqCua+hc/QaYhfYCN9CrKJpQgbdZx6jijUeW2ymHDatDQsuiLjwXEKsPfBIQLSVzRruefiHzomPJbbxxFCGIK6EEjNjgdsRvDVRBDZz0JbJRGBhaDkukBuXlAqmcxExvb5eJqXDnzplolHGktRYcPDbnbE1x2I2N/D3zbYE9zxeZFawvr3LGn3dQKyrc6jVjV9J6KK2TCHjc2OyninAPicYhPRjDLkMP/OJD5JYXoxyaLJuIClA+VRpj6UnqkBWI6cFeBTDfLhq4JHPL6hBoLhYr+8Nyqdfs9p1vbkoIlDr2Or8mlE7Vzcf5e1NTL1wDXFsFHhwar2MW9jv2T5E2sjwp7/PVZNSOBxKH0IGx0dtO4+fI1iN36BUNlaxUiabgDVxKB1b1wMoZsBhWhcKRFIZGoF2JksSvs6GzyaQgyKuCFTs7fqmxhpeT/ku+jvYB6n7VgYamguVFmnIh/V5a6K1WLbtSl8ZNmHAP9/dO6f2lN7zIZYSOZhSe4UqHxhxK0iqD+5L/XjKnpfbgD+aYS2D074JFLoCfgsCjXsJR+ZbJfZfksiI0VSMRS3/DzO9IqYCmCXKIeRxOkLK0ScKmrUz75ANa7R0bPeTftUyLED0syVtKx1B/xA3rglxCSiC47IVzDEobgvi0lNJsxymRUMZ1iLXU0D6DW3d9IpZKPMZr8pxJxPHjDe8cpzQ2E7vL2BtWpooPmO5JRi9f00SRkM9ZIMmoij2uXiqTdQ58rEVCzuTGW3zB0QUFrVqqdls2YIipXrgglmIvkqxAPm3TaDrBApXKsQLrdJsI8d7CRJ9mL+1rrPUpLP8ZoZBcF+s87hKprGwpeazpeLicVm7SyGW50VmzHJCK+dg958chNeTvpgP9YF0+izNHYkW8s+8I+X9q2LA24whs6GWQQvzJ6L7P437pY+y20/6x3eRrN2QC+QtcDK5+umXcgP4VVRdBe7t6dRL+fj6EEpWiDKdWRqVNSNnaMYo2yfr9JNZtwYlQ3ytDF5ZFFClw7W4hnUSaWaNKYWwvlnGBpe+dmjwG9FKW346xbN3LfSLV/CUOdzzLz/al5TEmPe/euHIu+2zGV9rYQFoqb9boQVCs9QUpGUP/LO5LJmQjtgcZA102Rle3RRqKR+07E0Y4RSgDG/5ZgncKUHCaavn43UgyFsVkaEeho=", "iv": "AwMDAwMDAwMDAwMD", "ct": "QTQqzaJhpyGGTZhFv+tPl5OM3k0jghW+7hYYwkVSTHkI2t2SKfoCIuHPVZYVqnH9"]
        XCTAssertEqual(try Notes.openRaHalf(sealed, oneTimeSeed: Data(repeating: 7, count: 64), tenant: "oneway", person: String(repeating: "0c", count: 32)), String(repeating: "09", count: 32))
        XCTAssertThrowsError(try Notes.openRaHalf(sealed, oneTimeSeed: Data(repeating: 7, count: 64), tenant: "oneway", person: String(repeating: "0d", count: 32)))
    }

    func testEnginesInteroperateAndEveryDeviceOfThePersonFindsTheSameNotes() throws {
        let w = random32()
        let cryptoKit = try WireKeys(wireKey: w, engine: .automatic)
        let js = try WireKeys(wireKey: w, engine: .javaScript)
        XCTAssertEqual(cryptoKit.kemPubHex, js.kemPubHex)
        XCTAssertEqual(Notes.addressId(address(cryptoKit)), Notes.addressId(address(js)))
        let c = Chain()
        try mint(c, cryptoKit, [9])
        XCTAssertEqual(Notes.findMine(records: records(c), keys: js, tree: c.tree, spent: c.spent).map(\.amount), [9])
        let mine = Notes.findMine(records: records(c), keys: cryptoKit, tree: c.tree, spent: c.spent)
        XCTAssertEqual(mine.map(\.index), [0])
        XCTAssertTrue(Notes.findMine(records: records(c), keys: cryptoKit, tree: c.tree, spent: [mine[0].nullifier]).isEmpty, "a spent note drops out")
        XCTAssertTrue(Notes.findMine(records: records(c), keys: try WireKeys(wireKey: random32()), tree: c.tree, spent: c.spent).isEmpty, "no one else reads it")
    }

    func testPayNamesNullifiersAndRootsAndAnyRegisteredDeviceOfThePersonSpends() throws {
        let c = Chain()
        let alice = try WireKeys(wireKey: random32()), bob = try WireKeys(wireKey: random32())
        let phone = register(c, alice), laptop = register(c, alice), bobPhone = register(c, bob)
        try mint(c, alice, [60, 30])
        let mine = Notes.findMine(records: records(c), keys: alice, tree: c.tree, spent: c.spent)
        let plan = try Notes.planPayment(mine: mine, amount: 70, payee: address(bob), changeAddress: address(alice))
        XCTAssertEqual(plan.outputs.map(\.amount), [70, 20])
        XCTAssertThrowsError(try Notes.planPayment(mine: mine, amount: 91, payee: address(bob), changeAddress: address(alice)))
        let paid = try Notes.buildPay(assetId: "usd", beacon: beacon, keys: alice, deviceSecretHex: phone, registry: c.registry, tree: c.tree, spend: plan.spend, outputs: plan.outputs)
        let d = paid.envelope["data"] as! [String: Any]
        XCTAssertEqual(d["notes_root"] as? String, try Membership.root(leaves: c.tree))
        XCTAssertEqual(d["registry_root"] as? String, try Membership.root(leaves: c.registry))
        let json = String(data: try JSONSerialization.data(withJSONObject: paid.envelope), encoding: .utf8)!
        for leak in mine.map(\.noteId) + mine.map { $0.note["owner_hash"] as! String } + [phone, "\"amount\"", "\"inputs\""] { XCTAssertFalse(json.contains(leak), leak) }
        XCTAssertTrue(verify(paid.envelope))
        XCTAssertFalse(verify(paid.envelope, registryRoot: h("other")), "bound to the registry root")
        XCTAssertFalse(verify(paid.envelope, burn: 1), "bound to the burn")
        XCTAssertTrue(verify(try Notes.buildPay(assetId: "usd", beacon: beacon, keys: alice, deviceSecretHex: laptop, registry: c.registry, tree: c.tree, spend: plan.spend, outputs: plan.outputs).envelope))
        XCTAssertThrowsError(try Notes.buildPay(assetId: "usd", beacon: beacon, keys: bob, deviceSecretHex: bobPhone, registry: c.registry, tree: c.tree, spend: plan.spend, outputs: plan.outputs))
        XCTAssertThrowsError(try Notes.buildPay(assetId: "usd", beacon: beacon, keys: alice, deviceSecretHex: Notes.hex(random32()), registry: c.registry, tree: c.tree, spend: plan.spend, outputs: plan.outputs)) {
            XCTAssertTrue($0 is Notes.NotRegistered)
        }
        XCTAssertThrowsError(try Notes.buildPay(assetId: "usd", beacon: beacon, keys: alice, deviceSecretHex: phone, registry: c.registry, tree: c.tree, spend: plan.spend,
                                                outputs: [try Notes.payTo(address: address(bob), amount: 91)]), "value from nothing has no proof")
        publish(c, paid)
        XCTAssertEqual(Notes.findMine(records: records(c), keys: alice, tree: c.tree, spent: c.spent).map(\.amount), [20])
        XCTAssertEqual(Notes.findMine(records: records(c), keys: bob, tree: c.tree, spent: c.spent).map(\.amount), [70])
    }

    func testMintProvesItsTotalAndARedemptionBurnsWithTheAuthority() throws {
        let c = Chain()
        let alice = try WireKeys(wireKey: random32())
        let phone = register(c, alice)
        let minted = try mint(c, alice, [60, 40])
        let md = minted.envelope["data"] as! [String: Any]
        XCTAssertNil(md["nullifiers"])
        XCTAssertTrue(authority.publicKey.isValidSignature(Data(base64Encoded: md["authority_sig"] as! String)!, for: Notes.message(tenant: "oneway", envelope: minted.envelope)))
        XCTAssertTrue(verify(minted.envelope, mint: 100))
        XCTAssertFalse(verify(minted.envelope, mint: 101))
        let plan = try Notes.planRedemption(mine: Notes.findMine(records: records(c), keys: alice, tree: c.tree, spent: c.spent), amount: 100, changeAddress: address(alice))
        XCTAssertEqual(plan.outputs.map(\.amount), [0])
        let burn = try Notes.buildPay(assetId: "usd", beacon: beacon, keys: alice, deviceSecretHex: phone, registry: c.registry, tree: c.tree, spend: plan.spend, outputs: plan.outputs,
                                      burn: String(repeating: "0b", count: 32), burnAmount: 100)
        let signed = try Notes.signAsAuthority(tenant: "oneway", envelope: burn.envelope) { try self.authority.signature(for: $0) }
        XCTAssertTrue(verify(signed.envelope, burn: 100))
    }

    func testAWireTenantRegistersTheDeviceLeafBoundToThePersonAndTheKeychainKeepsTheSecret() throws {
        let alice = try WireKeys(wireKey: random32())
        let store = KeychainNoteDeviceStore(appId: "notes-test-\(UUID().uuidString.prefix(8))")
        defer { store.forget(tenant: "oneway") }
        let d = try store.secret(tenant: "oneway")
        XCTAssertEqual(try store.secret(tenant: "oneway"), d)
        let reg = try Membership.registration(secretHex: d, key: VoterKey(), enrollment: ScopeAttestation(identityHash: h("x"), signatureHex: String(repeating: "ab", count: 16), signedScope: nil),
                                              beacon: TenantBallot.Beacon(hash: String(repeating: "ab", count: 32), height: 41), pointHex: alice.spendPointHex)
        XCTAssertEqual((reg["data"] as! [String: Any])["commitment"] as? String, Notes.deviceLeaf(deviceSecretHex: d, keys: alice))
    }

    func testDeviceLinkOpensTheWebSealedVectorAndRoundTrips() throws {
        let opened = try DeviceLink.open(kemSeed: Data(repeating: 7, count: 64), linkId: "AAAAAAAAAAAAAAAAAAAAAA", sealed: Self.webLinkVector)
        XCTAssertEqual(opened.payload["kind"] as? String, "vector")
        XCTAssertEqual(opened.payload["n"] as? Int, 1)
        XCTAssertEqual(opened.confirmation, "773633")
        let pub = try DeviceLink.kemPublicKey(seed: Data(repeating: 9, count: 64))
        let sealed = try DeviceLink.seal(linkKey: pub, linkId: "BBBBBBBBBBBBBBBBBBBBBB", payload: ["x": 1])
        let back = try DeviceLink.open(kemSeed: Data(repeating: 9, count: 64), linkId: "BBBBBBBBBBBBBBBBBBBBBB", sealed: sealed.sealed)
        XCTAssertEqual(back.payload["x"] as? Int, 1); XCTAssertEqual(back.confirmation, sealed.confirmation)
        XCTAssertThrowsError(try DeviceLink.open(kemSeed: Data(repeating: 9, count: 64), linkId: "CCCCCCCCCCCCCCCCCCCCCC", sealed: sealed.sealed))
        let qr = DeviceLink.qr(linkId: "AAAAAAAAAAAAAAAAAAAAAA", commitment: DeviceLink.commitment(publicKey: pub))
        XCTAssertEqual(DeviceLink.parseQR(qr)?.commitment, DeviceLink.commitment(publicKey: pub))
    }

    // Sealed by the web SDK (test/device-link.test.mjs LINK_VECTOR) to the ML-KEM-768 key from seed 07*64.
    static let webLinkVector = "camO4obzcYZWhvNTzGQP9lr7w6xSs_T4rqZ8mzl-7pyGirXfCkIqn_7mYmMxb6oQVL5MZeYmSfhnXsutHQLZVurEtW9YLwL5wxVjIoCHvHBOIilNJbqbN_sil44rKE-OkY483-9-KHBQXr4GsNR-d65qoO8-uW789ZJq-ctdjH_sr5ElIdLmDP50idOIj-BO50IHVNnblk-g-2xcHCxOYUK85PsDV9Ki23OYJhsqKLHTg8JP7vvUoKlyIrtjLTitk4jLbiTmaG7MHCReTO4d14PKQR4PF8-1ld7T-vxQ8jLcxPQ2YQXIX-5s7pF5hf07kRCC8SFeWLSLlXJEj2QRUSruMwKArnRMenP1dQA_Ciecqu0Rtr0VfNryJYKomMkYTsCJO6VnLiF4tAR8FLW6A2dHL0DXo3f16-v98huJm4gKLH3xe-OVw8CE7nVLTWEuWj66LI-jdl7WvRmoSfcqpjeXMcJVcMuYGxv9ZzUnp8P2YjhMBI1BkIvclkbvUhlvn6NPSAbGlVhJJ2nfx0NMnlNr1JEN5jUt6fxM_P0IaqhxzLp5ogN3kXoIx7uzTDlnmjcLQjdDaIMBN-zxbEmEcZZUeW9vmeDZukVz9IYN6r0bEJjNznTG5Ua4B1V8zZb9sPnZr9yU9P-0rQUuU3pTCgwGH8fcrgqAQLmJ9UVW4rR9jj-WmTXEkvLjAS9Yi0meiXLMIQpTZO8a4L7rR3EGGxictLv2Oykpbx7kd9maqgAbL1S7gpi5gL4TL2pg1ppTPIikDImzliiA5huagSdUdWlIbLq_GjtBQXs3pxSTvg9YqOFE1l_jG23YGb3TQTJm0ZWxp9LOUcnPOVFvfzzDqcPk4pWp7LdvAS2RXeopZXe1zUlw1j730FT4MYKabsWoICmXt33hsZQKJmc0xpcc8kZqtSgPw4s7qheT9YeyEhCR47XN6AolVPA63bj9xzKNNLYkIS1sNqSNapAAHTp2nUwR0aSbSzFCFA7ZQeJWWD02Ye2xkZyAPnuBu4mx2w3z9cfaJCAV2P_UuUaXGFZ5pVxgC284TPKlIo6TJE5pjcBv9LjJHWA0QJ8eOQNCXQVG-I5W0O0xY8PsCSeJ0oUI9-u1D0UTdGg9SDtdD4KvDGPSq8rfMC_64B-bWQlnY7GfXj315pJO2vimjyR85xkWHi5O9GObeMC19RtweZH3q91GaWZP2m_OWC7Cuv7yfmtv2pcxX-QkLkarKsUo6CksSFmPHYL7eEqI1GoNYZYGyNdew0-fi5L8ESiGucs5Z4grqCBJmHhEDj91uYswyMAgyYrhe8W98OoLMJ1A52mZXVay60WO_qZ7UAEv8DNpMF5_dwvNSq9ky6TcMdlkOhfK43aI5zbQIKnS6hV-AJ4q1I8e24kims29OwmjUNRh8Sh4jTMQ_NwtVf_3D0FOpGt-XHUR8NHpFGqzTjaKZoUrUj_-BJkoaXDX0ogykkcl-RbIdth3jlJ_aC1dTlqIWWwzhROoRBbFvlj1Tcujc0jKOElKk9M"
}
