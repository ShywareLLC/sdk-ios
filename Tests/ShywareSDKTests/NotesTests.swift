import XCTest
import CryptoKit
@testable import ShywareSDK

/// Wire notes, pinned to the web SDK's and Android's vectors, on both engines
/// (CryptoKit on 26, the bundled JavaScriptCore engine forced here).
final class NotesTests: XCTestCase {
    private func sha256Hex(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }
    private let beacon = Notes.Beacon(hash: String(repeating: "AB", count: 32), height: 41)

    private func address(_ k: NoteKeys) -> [String: Any] {
        ["tenant": "oneway", "kem_pub": k.kemPubHex, "spend_pub": k.spendPubHex, "spend_point": k.spendPointHex, "holder": "aG9sZGVy", "sig": "c2ln"]
    }
    private func published(_ o: [String: Any], _ id: String) -> [String: Any] {
        ["submission_id": id, "payload": ["amount": o["amount"]!, "kem_ct": o["kem_ct"]!], "owner_hash": o["owner_hash"]!]
    }

    func testVectorsMatchWebAndAndroidOnBothEngines() throws {
        for engine in [VoterKey.Engine.automatic, .javaScript] {
            let k = try NoteKeys(spendSeed: Data(repeating: 7, count: 32), kemSeed: Data(repeating: 7, count: 64), engine: engine)
            XCTAssertEqual(sha256Hex(k.kemPublicKey), "c12e9e39db6758fc2ba63a638785b04f8efe3d7df23ba09803b4e39ba2fbc707")
            XCTAssertTrue(sha256Hex(k.spend.publicKey.rawRepresentation).hasPrefix("d3a1e51e"))
            XCTAssertEqual(Notes.hex(k.spendSecret), sha256Hex(Data("shynotes-spend-secret-v1\0".utf8) + Data(repeating: 7, count: 32)))
        }
        // Spend point and owner (Poseidon2), pinned by the crate, core, web and Android.
        let point = Notes.hex(NoteSpend.point(Data(repeating: 7, count: 32)))
        XCTAssertEqual(point, "cb4c62575402824c8212726f02a3f26119ce001f54211a5fd9dd4c0b5cbcb04b")
        XCTAssertEqual(Notes.noteOwner(spendPointHex: point, tagHex: String(repeating: "09", count: 32)), "d6b1372c8724b91ff4f3ce172fdf90233961d45bae92e8646a618a17dbe9f41c")
        let a: [String: Any] = ["tenant": "oneway", "kem_pub": String(repeating: "ab", count: 1184), "spend_pub": String(repeating: "cd", count: 1952), "holder": "aG9sZGVy", "sig": "x"]
        let env: [String: Any] = ["op": "pay", "data": [
            "scoping_id": "usd", "submission_nonce": String(repeating: "22", count: 32), "beacon_block_hash": String(repeating: "11", count: 32),
            "inputs": [["note_id": String(repeating: "01", count: 32)]],
            "outputs": [["amount": 5, "kem_ct": "Y3Q=", "owner_hash": String(repeating: "ee", count: 32), "address": a]],
            "burn": String(repeating: "0b", count: 32)] as [String: Any]]
        XCTAssertEqual(Notes.hex(Notes.message(tenant: "oneway", envelope: env)), "9fbc150e697b4177f8099023a284650ef984e5b30a943c2298c99f51a5c87d10")
        XCTAssertEqual(Notes.hex(Notes.payMessage(envelope: env)), "97408d44a29a61f15f4b0f5e7ad489713da3333f68346656060eef3f90b52e32")
        XCTAssertEqual(Notes.noteId(beaconHex: String(repeating: "11", count: 32), nonceHex: String(repeating: "22", count: 32), index: 1),
                       sha256Hex(Data(repeating: 0x11, count: 32) + Data(repeating: 0x22, count: 32) + Data([0, 0, 0, 1])))
    }

    func testEnginesInteroperate() throws {
        let cryptoKit = try NoteKeys(spendSeed: Data(repeating: 1, count: 32), kemSeed: Data(repeating: 2, count: 64), engine: .automatic)
        let js = try NoteKeys(spendSeed: Data(repeating: 1, count: 32), kemSeed: Data(repeating: 2, count: 64), engine: .javaScript)
        let out = try Notes.payTo(address: address(cryptoKit), amount: 9)
        let records: [String: Any] = ["submissions": [published(out, String(repeating: "01", count: 32))]]
        XCTAssertEqual(Notes.findMine(records: records, keys: js).first?.tag, out["tag"] as? String)
        XCTAssertEqual(Notes.findMine(records: records, keys: cryptoKit).count, 1)
    }

    func testPayeeFindsWhatItWasPaidAndPaysWithChange() throws {
        let alice = NoteKeys(), bob = NoteKeys()
        let a = try Notes.payTo(address: address(alice), amount: 60), b = try Notes.payTo(address: address(alice), amount: 30)
        let other = try Notes.payTo(address: address(bob), amount: 5)
        let records: [String: Any] = ["submissions": [published(a, String(repeating: "01", count: 32)), published(b, String(repeating: "02", count: 32)), published(other, String(repeating: "03", count: 32))]]
        let mine = Notes.findMine(records: records, keys: alice).map { Notes.Spendable(owned: $0, keys: alice, address: address(alice)) }
        XCTAssertEqual(mine.map(\.owned.amount).sorted(), [30, 60])
        let plan = try Notes.planPayment(mine: mine, amount: 70, payee: address(bob), changeAddress: address(alice))
        XCTAssertEqual(plan.outputs.map { $0["amount"] as? Int64 }, [70, 20])
        let pay = try Notes.buildPay(tenant: "oneway", assetId: "usd", beacon: beacon, spend: plan.spend, outputs: plan.outputs)
        let d = pay.envelope["data"] as! [String: Any]
        XCTAssertEqual(d["beacon_block_hash"] as? String, String(repeating: "ab", count: 32))
        let proof = Data(base64Encoded: d["proof"] as! String)!
        let owners = plan.spend.map { Data(hexString: $0.owned.note["owner_hash"] as! String)! }
        XCTAssertTrue(NoteSpend.verify(proof: proof, owners: owners, message: Notes.payMessage(envelope: pay.envelope)))
        XCTAssertFalse(NoteSpend.verify(proof: proof, owners: Array(owners.prefix(1)), message: Notes.payMessage(envelope: pay.envelope)))
        XCTAssertNil(d["signatures"])
        XCTAssertEqual(pay.noteIds.count, 2)
        XCTAssertThrowsError(try Notes.planPayment(mine: mine, amount: 91, payee: address(bob), changeAddress: address(alice)))
    }

    func testARecoveryMovesTheNamedNotesIntoOneNoteForTheNewAddress() throws {
        let fresh = NoteKeys()
        let inputs = [String(repeating: "01", count: 32), String(repeating: "02", count: 32)]
        let r = try Notes.buildRecover(assetId: "usdce", beacon: beacon, inputs: inputs, amount: 100, address: address(fresh))
        let d = r.envelope["data"] as! [String: Any]
        XCTAssertEqual(r.envelope["op"] as? String, "recover")
        XCTAssertEqual(d["inputs"] as? [String], inputs)
        let outs = d["outputs"] as! [[String: Any]]
        XCTAssertEqual(outs.count, 1)
        XCTAssertEqual(outs[0]["amount"] as? Int64, 100)
        XCTAssertEqual(r.noteIds, [Notes.noteId(beaconHex: String(repeating: "ab", count: 32), nonceHex: d["submission_nonce"] as! String, index: 0)])
        let records: [String: Any] = ["submissions": [published(outs[0], r.noteIds[0])]]
        XCTAssertEqual(Notes.findMine(records: records, keys: fresh).first?.amount, 100)
        XCTAssertEqual(Notes.recoveryTargetMessage(tenant: "oneway", assetId: "usdce", identityHash: String(repeating: "e", count: 64), timestamp: 7),
                       "shyware-recovery-target:v1:oneway/notes/usdce:\(String(repeating: "e", count: 64)):7")
        XCTAssertThrowsError(try Notes.buildRecover(assetId: "usdce", beacon: beacon, inputs: [], amount: 1, address: address(fresh)))
    }

    func testMintAndBurnCarryTheAuthoritySignature() throws {
        let alice = NoteKeys(), authority = VoterKey()
        let mint = try Notes.buildMint(tenant: "oneway", assetId: "usd", beacon: beacon, issuanceId: String(repeating: "0a", count: 32),
                                       outputs: [try Notes.payTo(address: address(alice), amount: 100)], sign: authority.signature(for:))
        let md = mint.envelope["data"] as! [String: Any]
        XCTAssertTrue(authority.publicKey.isValidSignature(Data(base64Encoded: md["authority_sig"] as! String)!, for: Notes.message(tenant: "oneway", envelope: mint.envelope)))
        let out = (md["outputs"] as! [[String: Any]])[0]
        let owned = try XCTUnwrap(Notes.findMine(records: ["submissions": [published(out, String(repeating: "03", count: 32))]], keys: alice).first)
        let burn = try Notes.buildPay(tenant: "oneway", assetId: "usd", beacon: beacon, spend: [.init(owned: owned, keys: alice, address: address(alice))],
                                      outputs: [try Notes.payTo(address: address(alice), amount: 40)], burn: String(repeating: "0b", count: 32))
        let cosigned = try Notes.signAsAuthority(tenant: "oneway", envelope: burn.envelope, sign: authority.signature(for:))
        let d = cosigned.envelope["data"] as! [String: Any]
        let m = Notes.message(tenant: "oneway", envelope: cosigned.envelope)
        XCTAssertTrue(authority.publicKey.isValidSignature(Data(base64Encoded: d["authority_sig"] as! String)!, for: m))
        XCTAssertTrue(NoteSpend.verify(proof: Data(base64Encoded: d["proof"] as! String)!, owners: [Data(hexString: owned.note["owner_hash"] as! String)!],
                                       message: Notes.payMessage(envelope: cosigned.envelope)))
    }

    func testKeychainStoreKeepsTheSameKeysAndAddress() throws {
        let store = KeychainNoteKeyStore(appId: "notes-test-\(UUID().uuidString.prefix(8))")
        defer { store.forget(tenant: "oneway") }
        let first = try store.keys(tenant: "oneway")
        let again = try XCTUnwrap(store.existing(tenant: "oneway"))
        XCTAssertEqual(first.spendPubHex, again.spendPubHex)
        XCTAssertEqual(first.kemPubHex, again.kemPubHex)
        try store.saveAddress(["kem_pub": first.kemPubHex, "tenant": "oneway"], tenant: "oneway")
        XCTAssertEqual(store.address(tenant: "oneway")?["kem_pub"] as? String, first.kemPubHex)
        store.forget(tenant: "oneway")
        XCTAssertNil(store.existing(tenant: "oneway"))
        XCTAssertNil(store.address(tenant: "oneway"))
    }

    // A committed note as the ledger keeps it: commitment, masked amount, KEM ciphertext; no amount.
    private func publishedCommitted(_ o: [String: Any], _ id: String) -> [String: Any] {
        ["submission_id": id, "payload": ["commitment": o["commitment"]!, "amount_ct": o["amount_ct"]!, "kem_ct": o["kem_ct"]!], "owner_hash": o["owner_hash"]!]
    }

    func testCommittedVectorsMatchWebAndAndroid() {
        let k = Notes.amountKeys(secret: Data(repeating: 7, count: 32))
        XCTAssertEqual(k.blind, "24c54656130607a65485e8e80bacc660204853047fdeaae1bd0f86429d66a7b8")
        XCTAssertEqual(Notes.hex(k.mask), "cc847a7b0c5bcbad")
        XCTAssertEqual(Notes.maskAmount(30, mask: k.mask), "zIR6ewxby7M=")
        XCTAssertEqual(Notes.unmaskAmount("zIR6ewxby7M=", mask: k.mask), 30)
        XCTAssertEqual(Notes.amountCommitment(assetId: "usdce", amount: 30, blindHex: k.blind), "5ba7bd98ecebdfcdf20a1fffdbf8406f7ebd9dd3d95f6f2395f1124128e8f926")
        let a: [String: Any] = ["tenant": "oneway", "kem_pub": String(repeating: "ab", count: 1184), "spend_pub": String(repeating: "cd", count: 1952), "holder": "aG9sZGVy", "sig": "x"]
        let env: [String: Any] = ["op": "pay", "data": [
            "scoping_id": "usd", "submission_nonce": String(repeating: "22", count: 32), "beacon_block_hash": String(repeating: "11", count: 32),
            "inputs": [["note_id": String(repeating: "01", count: 32)]],
            "outputs": [["amount": 5, "kem_ct": "Y3Q=", "owner_hash": String(repeating: "ee", count: 32), "address": a,
                         "commitment": String(repeating: "aa", count: 32), "amount_ct": "zIR6ewxby7M="]],
            "burn": String(repeating: "0b", count: 32)] as [String: Any]]
        XCTAssertEqual(Notes.hex(Notes.message(tenant: "oneway", envelope: env)), "99e9ada725224e794ea9623349ba9bf7311b52956c5a8313fa944c7817ddeca0")
        XCTAssertEqual(Notes.hex(Notes.payMessage(envelope: env)), "a9935f18c9c467a364e245901ba522f58da1d46a0cc770a006e6fa6fc180086b")
    }

    func testACommittedPayeeOpensItsNoteAndSpendsItWithTheOpening() throws {
        let alice = NoteKeys(), bob = NoteKeys()
        let out = try Notes.payTo(address: address(alice), amount: 40, committedAsset: "usdce")
        XCTAssertEqual(out["commitment"] as? String, Notes.amountCommitment(assetId: "usdce", amount: 40, blindHex: out["blind"] as! String))
        let records: [String: Any] = ["period": ["period_id": "usdce"], "submissions": [publishedCommitted(out, String(repeating: "01", count: 32))]]
        let mine = Notes.findMine(records: records, keys: alice)
        XCTAssertEqual(mine.count, 1)
        XCTAssertEqual(mine.first?.amount, 40)
        XCTAssertEqual(mine.first?.blind, out["blind"] as? String)
        XCTAssertTrue(Notes.findMine(records: records, keys: bob).isEmpty)
        var forgedNote = publishedCommitted(out, String(repeating: "01", count: 32))
        var payload = forgedNote["payload"] as! [String: Any]; payload["amount_ct"] = "AAAAAAAAAAE="; forgedNote["payload"] = payload
        XCTAssertTrue(Notes.findMine(records: ["period": ["period_id": "usdce"], "submissions": [forgedNote]], keys: alice).isEmpty)

        let plan = try Notes.planPayment(mine: mine.map { Notes.Spendable(owned: $0, keys: alice, address: address(alice)) }, amount: 25,
                                         payee: address(bob), changeAddress: address(alice), committedAsset: "usdce")
        XCTAssertEqual(plan.outputs.map { ($0["amount"] as? NSNumber)?.int64Value }, [25, 15])
        XCTAssertTrue(plan.outputs.allSatisfy { $0["commitment"] != nil && $0["amount_ct"] != nil && $0["blind"] != nil })
        let input = ((try Notes.buildPay(tenant: "oneway", assetId: "usdce", beacon: beacon, spend: plan.spend, outputs: plan.outputs)
            .envelope["data"] as! [String: Any])["inputs"] as! [[String: Any]])[0]
        XCTAssertEqual((input["amount"] as? NSNumber)?.int64Value, 40)
        XCTAssertEqual(input["blind"] as? String, out["blind"] as? String)
    }
}
