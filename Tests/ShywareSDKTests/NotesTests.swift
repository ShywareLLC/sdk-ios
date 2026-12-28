import XCTest
import CryptoKit
@testable import ShywareSDK

/// Wire notes, pinned to the web SDK's, Android's and core's vectors, on both
/// engines (CryptoKit on 26, the bundled JavaScriptCore engine forced here).
final class NotesTests: XCTestCase {
    private func sha256Hex(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }
    private func h(_ s: String) -> String { sha256Hex(Data(s.utf8)) }
    private let beacon = Notes.Beacon(hash: String(repeating: "AB", count: 32), height: 41)

    private func address(_ k: NoteKeys) -> [String: Any] {
        ["tenant": "oneway", "kem_pub": k.kemPubHex, "spend_pub": k.spendPubHex, "spend_point": k.spendPointHex, "holder": "aG9sZGVy", "sig": "c2ln"]
    }
    // A note on the ledger as the gate publishes it: commitment, masked amount, KEM ciphertext; no amount.
    private func published(_ p: Notes.Paid, _ id: String) -> [String: Any] {
        ["submission_id": id, "payload": ["commitment": p.output["commitment"]!, "amount_ct": p.output["amount_ct"]!, "kem_ct": p.output["kem_ct"]!], "owner_hash": p.output["owner_hash"]!]
    }
    private func id(_ n: Int) -> String { String(repeating: String(format: "%02d", n), count: 32) }
    private func ins(_ spend: [Notes.Spendable]) -> (Data, Data) {
        spend.reduce((Data(), Data())) { acc, s in (acc.0 + Data(hexString: s.owned.note["owner_hash"] as! String)!,
                                                    acc.1 + Data(hexString: (s.owned.note["payload"] as! [String: Any])["commitment"] as! String)!) }
    }
    private func outs(_ env: [String: Any]) -> Data {
        ((env["data"] as! [String: Any])["outputs"] as! [[String: Any]]).reduce(Data()) { $0 + Data(hexString: $1["commitment"] as! String)! }
    }

    func testVectorsMatchWebAndroidAndCoreOnBothEngines() throws {
        for engine in [VoterKey.Engine.automatic, .javaScript] {
            let k = try NoteKeys(spendSeed: Data(repeating: 7, count: 32), kemSeed: Data(repeating: 7, count: 64), engine: engine)
            XCTAssertEqual(sha256Hex(k.kemPublicKey), "c12e9e39db6758fc2ba63a638785b04f8efe3d7df23ba09803b4e39ba2fbc707")
            XCTAssertTrue(sha256Hex(k.spend.publicKey.rawRepresentation).hasPrefix("d3a1e51e"))
            XCTAssertEqual(Notes.hex(k.spendSecret), sha256Hex(Data("shynotes-spend-secret-v1\0".utf8) + Data(repeating: 7, count: 32)))
        }
        let point = Notes.hex(NoteSpend.point(Data(repeating: 7, count: 32)))
        XCTAssertEqual(point, "cb4c62575402824c8212726f02a3f26119ce001f54211a5fd9dd4c0b5cbcb04b")
        XCTAssertEqual(Notes.noteOwner(spendPointHex: point, tagHex: String(repeating: "09", count: 32)), "d6b1372c8724b91ff4f3ce172fdf90233961d45bae92e8646a618a17dbe9f41c")
        XCTAssertEqual(Notes.noteValue(amount: 1234, blindHex: String(repeating: "07", count: 32)), "d55b4479d0c8d4742eba2a160a95216f8c179405ce37ba1bfeaab0672d08115e")
        XCTAssertEqual(Notes.noteValue(amount: 1 << 48, blindHex: String(repeating: "07", count: 32)), "")
        let k = Notes.amountKeys(secret: Data(repeating: 7, count: 32))
        XCTAssertEqual(k.blind, "24c54656130607a65485e8e80bacc660204853047fdeaae1bd0f86429d66a7b8")
        XCTAssertEqual(Notes.maskAmount(30, mask: k.mask), "zIR6ewxby7M=")
        XCTAssertEqual(Notes.unmaskAmount("zIR6ewxby7M=", mask: k.mask), 30)
        let note: [String: Any] = ["owner_hash": h("o"), "commitment": h("v"), "amount_ct": Data(count: 8).base64EncodedString(), "kem_ct": Data(count: 1088).base64EncodedString()]
        XCTAssertEqual(Notes.outputsHash([note]), "1d7ce44a828e5e39d630eb64b3752f858f96e3506f40f6928a287f29ae4ca877")
        var data: [String: Any] = ["scoping_id": "usd", "submission_nonce": h("n"), "beacon_block_hash": h("b"), "inputs": [["note_id": h("i")]], "outputs": [note]]
        XCTAssertEqual(Notes.hex(Notes.transferMessage(envelope: ["op": "pay", "data": data])), "266d496c59c76bcd1b08b0cd8b2d224cf6a493c4bbf4fcfd72a2e676afb2a1dd")
        data["burn"] = h("burn")
        XCTAssertEqual(Notes.hex(Notes.transferMessage(envelope: ["op": "pay", "data": data])), "b4969809fdf9f3550ae48b1d55ea89454ce4f98cc0e9b9d22b562c69f1dcc8d3")
        XCTAssertEqual(Notes.hex(Notes.message(tenant: "oneway", envelope: ["op": "pay", "data": data])), "caef34eefeeffb18f5cfe14d5c48236f566310122cca18dc5e5acdc6c0661d1d")
        XCTAssertEqual(Notes.noteId(beaconHex: h("b"), nonceHex: h("n"), index: 1), "58a8cf0cb97d7b305556134fb8e0aec038f16e15e570b6da635f6ffd0b0ae44b")
    }

    func testEnginesInteroperate() throws {
        let cryptoKit = try NoteKeys(spendSeed: Data(repeating: 1, count: 32), kemSeed: Data(repeating: 2, count: 64), engine: .automatic)
        let js = try NoteKeys(spendSeed: Data(repeating: 1, count: 32), kemSeed: Data(repeating: 2, count: 64), engine: .javaScript)
        let out = try Notes.payTo(address: address(cryptoKit), amount: 9)
        let records: [String: Any] = ["submissions": [published(out, id(1))]]
        XCTAssertEqual(Notes.findMine(records: records, keys: js).first?.amount, 9)
        XCTAssertEqual(Notes.findMine(records: records, keys: cryptoKit).first?.tag, out.output["tag"] as? String)
    }

    func testPayeeOpensWhatItWasPaidAndPaysWithChangeByOneTransferProof() throws {
        let alice = NoteKeys(), bob = NoteKeys()
        let records: [String: Any] = ["submissions": [published(try Notes.payTo(address: address(alice), amount: 60), id(1)),
                                                      published(try Notes.payTo(address: address(alice), amount: 30), id(2)),
                                                      published(try Notes.payTo(address: address(bob), amount: 5), id(3))]]
        XCTAssertFalse(String(data: try JSONSerialization.data(withJSONObject: records), encoding: .utf8)!.contains("\"amount\""))
        let mine = Notes.findMine(records: records, keys: alice).map { Notes.Spendable(owned: $0, keys: alice, address: address(alice)) }
        XCTAssertEqual(mine.map(\.owned.amount).sorted(), [30, 60])
        let plan = try Notes.planPayment(mine: mine, amount: 70, payee: address(bob), changeAddress: address(alice))
        XCTAssertEqual(plan.outputs.map(\.amount), [70, 20])
        let pay = try Notes.buildPay(assetId: "usd", beacon: beacon, spend: plan.spend, outputs: plan.outputs)
        let d = pay.envelope["data"] as! [String: Any]
        XCTAssertEqual(d["beacon_block_hash"] as? String, String(repeating: "ab", count: 32))
        let proof = Data(base64Encoded: d["proof"] as! String)!
        let (owners, values) = ins(plan.spend)
        let m = Notes.transferMessage(envelope: pay.envelope)
        XCTAssertTrue(NoteSpend.verify(proof: proof, owners: owners, ins: values, inputCount: 2, outs: outs(pay.envelope), outputCount: 2, mint: 0, burn: 0, message: m))
        XCTAssertFalse(NoteSpend.verify(proof: proof, owners: owners, ins: values, inputCount: 2, outs: outs(pay.envelope), outputCount: 2, mint: 0, burn: 1, message: m))
        XCTAssertEqual(pay.noteIds.count, 2)
        XCTAssertThrowsError(try Notes.buildPay(assetId: "usd", beacon: beacon, spend: plan.spend, outputs: [try Notes.payTo(address: address(bob), amount: 91)]))
        XCTAssertThrowsError(try Notes.planPayment(mine: mine, amount: 91, payee: address(bob), changeAddress: address(alice)))
        // A forged masked amount doesn't open: skipped, it can't be spent.
        var forged = records["submissions"] as! [[String: Any]]
        var p = forged[0]["payload"] as! [String: Any]; p["amount_ct"] = "AAAAAAAAAAE="; forged[0]["payload"] = p
        XCTAssertEqual(Notes.findMine(records: ["submissions": [forged[0]]], keys: alice).count, 0)
    }

    func testMintProvesItsTotalAndARedemptionBurnsWithTheAuthority() throws {
        let alice = NoteKeys()
        let authority = VoterKey()
        let minted = [try Notes.payTo(address: address(alice), amount: 60), try Notes.payTo(address: address(alice), amount: 40)]
        let mint = try Notes.buildMint(tenant: "oneway", assetId: "usd", beacon: beacon, issuanceId: String(repeating: "0a", count: 32), outputs: minted) { try authority.signature(for: $0) }
        let md = mint.envelope["data"] as! [String: Any]
        XCTAssertTrue(authority.publicKey.isValidSignature(Data(base64Encoded: md["authority_sig"] as! String)!, for: Notes.message(tenant: "oneway", envelope: mint.envelope)))
        let mproof = Data(base64Encoded: md["proof"] as! String)!
        let mm = Notes.transferMessage(envelope: mint.envelope)
        XCTAssertTrue(NoteSpend.verify(proof: mproof, owners: Data(), ins: Data(), inputCount: 0, outs: outs(mint.envelope), outputCount: 2, mint: 100, burn: 0, message: mm))
        XCTAssertFalse(NoteSpend.verify(proof: mproof, owners: Data(), ins: Data(), inputCount: 0, outs: outs(mint.envelope), outputCount: 2, mint: 101, burn: 0, message: mm))
        let mine = Notes.findMine(records: ["submissions": [published(minted[0], id(3)), published(minted[1], id(4))]], keys: alice)
            .map { Notes.Spendable(owned: $0, keys: alice, address: address(alice)) }
        let plan = try Notes.planRedemption(mine: mine, amount: 100, changeAddress: address(alice))
        XCTAssertEqual(plan.outputs.map(\.amount), [0])
        let burn = try Notes.buildPay(assetId: "usd", beacon: beacon, spend: plan.spend, outputs: plan.outputs, burn: String(repeating: "0b", count: 32), burnAmount: 100)
        let cosigned = try Notes.signAsAuthority(tenant: "oneway", envelope: burn.envelope) { try authority.signature(for: $0) }
        let d = cosigned.envelope["data"] as! [String: Any]
        XCTAssertTrue(authority.publicKey.isValidSignature(Data(base64Encoded: d["authority_sig"] as! String)!, for: Notes.message(tenant: "oneway", envelope: cosigned.envelope)))
        let (owners, values) = ins(plan.spend)
        XCTAssertTrue(NoteSpend.verify(proof: Data(base64Encoded: d["proof"] as! String)!, owners: owners, ins: values, inputCount: 2, outs: outs(cosigned.envelope), outputCount: 1,
                                       mint: 0, burn: 100, message: Notes.transferMessage(envelope: cosigned.envelope)))
    }

    func testKeychainStoreKeepsKeysAndALinkedDeviceAdoptsThem() throws {
        let store = KeychainNoteKeyStore(appId: "notes-test-\(UUID().uuidString.prefix(8))")
        let laptop = KeychainNoteKeyStore(appId: "notes-test-\(UUID().uuidString.prefix(8))")
        defer { store.forget(tenant: "oneway"); laptop.forget(tenant: "oneway") }
        let first = try store.keys(tenant: "oneway")
        XCTAssertEqual(first.spendPubHex, try XCTUnwrap(store.existing(tenant: "oneway")).spendPubHex)
        let payload = try Notes.linkPayload(tenant: "oneway", keys: first, address: address(first))
        let roundTrip = try JSONSerialization.jsonObject(with: try JSONSerialization.data(withJSONObject: payload)) as! [String: Any]
        let (keys, a) = try Notes.fromLink(roundTrip, tenant: "oneway")
        try laptop.adopt(keys: keys, address: a, tenant: "oneway")
        let held = try XCTUnwrap(laptop.existing(tenant: "oneway"))
        XCTAssertEqual(held.spendPointHex, first.spendPointHex)
        XCTAssertEqual(laptop.address(tenant: "oneway")?["kem_pub"] as? String, first.kemPubHex)
        let records: [String: Any] = ["submissions": [published(try Notes.payTo(address: address(first), amount: 12), id(1))]]
        XCTAssertEqual(Notes.findMine(records: records, keys: held).map(\.amount), [12])
        XCTAssertThrowsError(try Notes.fromLink(roundTrip, tenant: "vaults"))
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
