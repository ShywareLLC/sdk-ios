import CryptoKit
import XCTest
@testable import ShywareSDK

final class ShycamTests: XCTestCase {
    func h32(_ s: String) -> String { ShycamCrypto.hex(SHA256.hash(data: Data(s.utf8))) }

    // Pinned in core domain/state/shycam/vector_test.go, the web SDK and sdk-android.
    func testSharedVectors() throws {
        XCTAssertEqual(try ShycamCrypto.segmentRoot(["seg0", "seg1", "seg2"].map(h32)), "088d3db8feee649c71275480c86b44f12eb4a34d8a5564135b32cc6613c851c1")
        XCTAssertEqual(ShycamCrypto.recordHash(.init(channelId: "live", streamId: h32("stream-1"), seq: 1, prev: h32("p"), root: h32("r"), first: 3, count: 2,
                                                     startMs: 1000, endMs: 7000, final: true)),
                       "75dac427d187ea2de7e7cebdf7c0ebf3f3d7b03cfc010db9ecf00035bf39d9c2")
        XCTAssertEqual(ShycamCrypto.recordHash(.init(channelId: "live", streamId: h32("stream-1"), seq: 0, root: h32("r"), first: 0, count: 1, startMs: 0, endMs: 0)),
                       "817cb9058e59eae123bf8a8e04b468d395bd2d0fa4c3704d5e6726534d2aca25")
        XCTAssertEqual(String(decoding: ShycamCrypto.appendMessage(chainId: "chain-x", tenant: "pass", dataJSON: #"{"channel_id":"live","seq":0}"#), as: UTF8.self),
                       "shycam-append-v1:chain-x:pass:ce8145c71e72fbed1258eeab0be981cd99875a0f1bb152e788656f3b4c142564")
        XCTAssertEqual(ShycamCrypto.segmentHash(Data("seg0".utf8)), h32("seg0"))
    }

    func testChainVerifiesAndCatchesCutsAndSwaps() throws {
        let key = VoterKey()
        let streamId = h32("s1")
        let signer = try ShycamCrypto.RecordSigner(chainId: "chain-x", tenant: "pass", channelId: "live", streamId: streamId, key: key)
        let segs = (0..<7).map { h32("segment \($0)") }
        let a = try signer.next(segmentHashes: Array(segs[0..<4]), startMs: 0, endMs: 24_000)
        let b = try signer.next(segmentHashes: Array(segs[4..<7]), startMs: 24_000, endMs: 42_000, final: true)

        let d0 = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(a.dataJSON.utf8)) as? [String: Any])
        let d1 = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(b.dataJSON.utf8)) as? [String: Any])
        XCTAssertEqual(d0["key"] as? String, key.publicKeyHex)
        XCTAssertNil(d1["key"])
        XCTAssertEqual(d1["prev"] as? String, a.hash)
        XCTAssertTrue(key.publicKey.isValidSignature(Data(base64Encoded: a.signatureBase64)!,
                                                     for: ShycamCrypto.appendMessage(chainId: "chain-x", tenant: "pass", dataJSON: a.dataJSON)))
        XCTAssertTrue(a.txJSON.hasSuffix(#""data":\#(a.dataJSON)}"#))

        let records = [
            ShycamCrypto.Record(channelId: "live", streamId: streamId, seq: 0, root: d0["root"] as! String, first: 0, count: 4, startMs: 0, endMs: 24_000, hash: a.hash),
            ShycamCrypto.Record(channelId: "live", streamId: streamId, seq: 1, prev: a.hash, root: d1["root"] as! String, first: 4, count: 3,
                                startMs: 24_000, endMs: 42_000, final: true, hash: b.hash),
        ]
        let ok = ShycamCrypto.verifyRecords(records)
        XCTAssertTrue(ok.ok); XCTAssertEqual(ok.segments, 7); XCTAssertTrue(ok.final)
        var broken = records[1]; broken.prev = h32("x")
        XCTAssertFalse(ShycamCrypto.verifyRecords([records[0], broken]).ok)
        XCTAssertFalse(ShycamCrypto.verifyRecords([records[1]]).ok)

        XCTAssertEqual(try ShycamCrypto.verifySegments(records, segmentHashes: segs).checked, 2)
        var swapped = segs; swapped.swapAt(5, 6)
        XCTAssertEqual(try ShycamCrypto.verifySegments(records, segmentHashes: swapped).mismatch, 1)
        XCTAssertEqual(try ShycamCrypto.verifySegments(records, segmentHashes: Array(segs[0..<3] + segs[4..<7])).mismatch, 0)

        XCTAssertThrowsError(try signer.next(segmentHashes: [segs[0]], startMs: 42_000, endMs: 43_000))
        let upload = try ShycamCrypto.RecordSigner(chainId: "chain-x", tenant: "pass", channelId: "live", streamId: h32("u"), key: key, kind: "upload")
        XCTAssertThrowsError(try upload.next(segmentHashes: [segs[0]], startMs: 0, endMs: 1))
    }

    func testAnUploadSignedAtRegistrationIsTheRecordTheLedgerHeadWouldGive() throws {
        let key = VoterKey()
        let segs = (0..<3).map { h32("p\($0)") }
        let early = try ShycamCrypto.RecordSigner(chainId: "chain-x", tenant: "pass", channelId: "originals", streamId: h32("s"), key: key, kind: "upload")
            .next(segmentHashes: segs, startMs: 5, endMs: 5, final: true)
        let later = try ShycamCrypto.RecordSigner(chainId: "chain-x", tenant: "pass", channelId: "originals", streamId: h32("s"), key: key, kind: "upload",
                                                  head: ShycamCrypto.Head(records: 0, kind: "upload")).next(segmentHashes: segs, startMs: 5, endMs: 5, final: true)
        XCTAssertEqual(early.dataJSON, later.dataJSON)
        XCTAssertEqual(early.hash, later.hash)
        XCTAssertTrue(early.txJSON.hasPrefix(#"{"type":3,"#) && early.txJSON.hasSuffix(early.dataJSON + "}"))
    }

    func testRegistrationBindsTheStreamKey() throws {
        let key = VoterKey()
        let env = try ShycamCrypto.registration(tenant: "pass", channelId: "live", key: key,
                                                enrollment: ScopeAttestation(identityHash: h32("id"), signatureHex: "ab", signedScope: nil),
                                                beacon: TenantBallot.Beacon(hash: h32("block"), height: 7), kind: "live", nonceHex: h32("nonce"))
        let data = try XCTUnwrap(env.envelope["data"] as? [String: Any])
        let payloadJSON = try XCTUnwrap(data["payload_json"] as? String)
        let payload = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(payloadJSON.utf8)) as? [String: String])
        XCTAssertEqual(Set(payload.keys), ["stream_key", "kind"])
        XCTAssertEqual(payload["stream_key"], ShycamCrypto.hex(SHA256.hash(data: key.publicKey.rawRepresentation)))
        XCTAssertEqual(env.submissionId, TenantBallot.submissionId(beaconHashHex: h32("block"), nonceHex: h32("nonce")))
        XCTAssertTrue(key.publicKey.isValidSignature(Data(base64Encoded: data["device_sig"] as! String)!,
                                                     for: Data(MessengerCrypto.deviceMessage(op: "submit", nonceHex: h32("nonce"), scope: "pass/cam/live", payloadJSON: payloadJSON).utf8)))
    }

    func testAStreamKeyComesFromTheSharedCamKeys() throws {
        let keys = ScopeKeys(appId: "shycam-test-\(UUID().uuidString.prefix(8))", core: "cam")
        let k = try keys.keyFor("live/\(h32("s"))")
        XCTAssertEqual(keys.existing("live/\(h32("s"))")?.publicKeyHex, k.publicKeyHex)
        XCTAssertFalse(keys.isStored("live/\(h32("s"))"), "write-only by default")
        keys.clearSession()
    }
}
