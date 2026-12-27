import CryptoKit
import Foundation

// Video integrity on the shycam core (core domain/state/shycam), byte-compatible
// with the web SDK's clients/shycam and sdk-android's Shycam. A stream or upload
// is a chain of records on the ledger, each one batch of segment hashes as a
// Merkle root; the video stays with whoever hosts it, and anyone holding it can
// check it against the ledger (verifyRecords, verifySegments).
//
// A channel's source is fixed when the tenant opens it:
//   creator  -- this device hashes its original segments. CamClient.register
//               makes a fresh ML-DSA-65 stream key, enrolled for this one stream
//               (an identity hash over a fresh stream nonce, so a creator's
//               streams aren't linkable) and queued for the admission gate; the
//               stream key then signs every record.
//   provider -- a named service (a streaming provider such as Mux) hashes what it
//               delivers and signs with the key named in the channel (server
//               side: @shyware/sdk adapters/server/tenantCam).
//
// Records go straight to the chain (protocol shycam, tx 3). Keep the stream
// key's seed while the stream runs; drop it when the stream ends.

public struct ShycamError: Error, LocalizedError, Sendable {
    public let status: Int
    public let message: String
    public var errorDescription: String? { message }
    init(_ message: String, status: Int = 0) { self.status = status; self.message = message }
}

public enum ShycamCrypto {
    public static let maxBatch = 4096
    public static let kinds: Set<String> = ["live", "upload"]
    public static let sources: Set<String> = ["creator", "provider"]

    static func matches(_ s: String, _ pattern: String) -> Bool { s.range(of: pattern, options: .regularExpression) != nil }
    static func isHex32(_ s: String) -> Bool { matches(s, "^[0-9a-f]{64}$") }
    static func isChannel(_ s: String) -> Bool { matches(s, "^[a-z0-9][a-z0-9._-]{0,63}$") }
    static func isTenant(_ s: String) -> Bool { matches(s, "^[a-z0-9][a-z0-9_-]{0,62}$") }

    static func hex<S: Sequence>(_ bytes: S) -> String where S.Element == UInt8 { bytes.map { String(format: "%02x", $0) }.joined() }
    static func sha256(_ parts: Data...) -> Data {
        var h = SHA256()
        for p in parts { h.update(data: p) }
        return Data(h.finalize())
    }
    static func bytes(hex: String) -> Data {
        var out = Data(capacity: hex.count / 2)
        var i = hex.startIndex
        while i < hex.endIndex, let j = hex.index(i, offsetBy: 2, limitedBy: hex.endIndex) {
            out.append(UInt8(hex[i..<j], radix: 16) ?? 0); i = j
        }
        return out
    }

    /// SHA-256 of one segment's bytes (hex).
    public static func segmentHash(_ bytes: Data) -> String { hex(sha256(bytes)) }

    /// The Merkle root of a batch (core SegmentRoot): domain-separated leaves and nodes, split at the largest power of two below n.
    public static func segmentRoot(_ hashesHex: [String]) throws -> String {
        guard !hashesHex.isEmpty else { throw ShycamError("a batch has at least one segment") }
        guard hashesHex.allSatisfy(isHex32) else { throw ShycamError("segment hashes are 32 bytes of lowercase hex") }
        let leaf = Data("shycam-leaf-v1\0".utf8), node = Data("shycam-node-v1\0".utf8)
        func root(_ list: ArraySlice<String>) -> Data {
            if list.count == 1 { return sha256(leaf, bytes(hex: list[list.startIndex])) }
            var k = 1
            while k * 2 < list.count { k *= 2 }
            let mid = list.startIndex + k
            return sha256(node, root(list[list.startIndex..<mid]), root(list[mid...]))
        }
        return hex(root(hashesHex[...]))
    }

    /// A ledger record (core Record).
    public struct Record: Sendable, Equatable {
        public var channelId: String, streamId: String, seq: Int64, prev: String, root: String
        public var first: Int64, count: Int64, startMs: Int64, endMs: Int64, final: Bool, hash: String
        public init(channelId: String, streamId: String, seq: Int64, prev: String = "", root: String, first: Int64, count: Int64,
                    startMs: Int64, endMs: Int64, final: Bool = false, hash: String = "") {
            self.channelId = channelId; self.streamId = streamId; self.seq = seq; self.prev = prev; self.root = root
            self.first = first; self.count = count; self.startMs = startMs; self.endMs = endMs; self.final = final; self.hash = hash
        }
        init?(_ o: [String: Any]) {
            func int(_ k: String) -> Int64 { (o[k] as? NSNumber)?.int64Value ?? 0 }
            guard let c = o["channel_id"] as? String, let s = o["stream_id"] as? String, let r = o["root"] as? String else { return nil }
            self.init(channelId: c, streamId: s, seq: int("seq"), prev: o["prev"] as? String ?? "", root: r, first: int("first"), count: int("count"),
                      startMs: int("start_ms"), endMs: int("end_ms"), final: o["final"] as? Bool ?? false, hash: o["hash"] as? String ?? "")
        }
    }

    /// A record's hash (the next record's prev), as core RecordHash: its JSON in the core's field order, recorded_at 0, hash "".
    public static func recordHash(_ r: Record) -> String {
        var json = #"{"channel_id":"\#(r.channelId)","stream_id":"\#(r.streamId)","seq":\#(r.seq),"#
        if !r.prev.isEmpty { json += #""prev":"\#(r.prev)","# }
        json += #""root":"\#(r.root)","first":\#(r.first),"count":\#(r.count),"start_ms":\#(r.startMs),"end_ms":\#(r.endMs),"#
        if r.final { json += #""final":true,"# }
        json += #""recorded_at":0,"hash":""}"#
        return hex(sha256(Data("shycam-record-v1\0".utf8), Data(json.utf8)))
    }

    /// What the stream key (or provider) signs: bound to the chain and the tenant. dataJSON must be compact (as RecordSigner makes it).
    public static func appendMessage(chainId: String, tenant: String, dataJSON: String) -> Data {
        Data("shycam-append-v1:\(chainId):\(tenant):\(hex(sha256(Data(dataJSON.utf8))))".utf8)
    }

    /// A stream's head on the ledger (/stream), to resume.
    public struct Head: Sendable, Equatable {
        public var records: Int64, head: String, segments: Int64, endMs: Int64, final: Bool, kind: String?
        public init(records: Int64 = 0, head: String = "", segments: Int64 = 0, endMs: Int64 = 0, final: Bool = false, kind: String? = nil) {
            self.records = records; self.head = head; self.segments = segments; self.endMs = endMs; self.final = final; self.kind = kind
        }
    }

    /// One signed record. dataJSON is the exact data signed; txJSON carries it verbatim (send that).
    public struct Signed: Sendable {
        public let signatureBase64: String
        public let dataJSON: String
        public let hash: String
        public var txJSON: String { #"{"type":3,"signature":"\#(signatureBase64)","data":\#(dataJSON)}"# }
    }

    /// Builds and signs one stream's records, keeping its chain (seq, prev, first segment).
    /// source "creator" puts the key in the first record, "provider" names the stream's kind there.
    public final class RecordSigner: @unchecked Sendable {
        let chainId: String, tenant: String, channelId: String, streamId: String, source: String, kind: String
        let sign: (Data) throws -> Data
        let publicKeyHex: String
        public private(set) var seq: Int64
        public private(set) var head: String
        private var first: Int64, lastEnd: Int64, ended: Bool
        private let lock = NSLock()

        public convenience init(chainId: String, tenant: String, channelId: String, streamId: String, key: VoterKey,
                                source: String = "creator", kind: String = "live", head: Head? = nil) throws {
            try self.init(chainId: chainId, tenant: tenant, channelId: channelId, streamId: streamId, publicKeyHex: key.publicKeyHex,
                          sign: { try key.signature(for: $0) }, source: source, kind: kind, head: head)
        }

        public init(chainId: String, tenant: String, channelId: String, streamId: String, publicKeyHex: String,
                    sign: @escaping (Data) throws -> Data, source: String = "creator", kind: String = "live", head: Head? = nil) throws {
            guard !chainId.isEmpty, isTenant(tenant), isChannel(channelId), isHex32(streamId)
            else { throw ShycamError("chainId, tenant, channelId and streamId are required") }
            guard sources.contains(source), kinds.contains(kind) else { throw ShycamError("a source and a kind are required") }
            self.chainId = chainId; self.tenant = tenant; self.channelId = channelId; self.streamId = streamId
            self.publicKeyHex = publicKeyHex; self.sign = sign; self.source = source; self.kind = kind
            seq = head?.records ?? 0; self.head = head?.head ?? ""; first = head?.segments ?? 0
            lastEnd = head?.endMs ?? 0; ended = head?.final ?? false
        }

        public func next(segmentHashes: [String], startMs: Int64, endMs: Int64, final: Bool = false) throws -> Signed {
            lock.lock(); defer { lock.unlock() }
            guard !ended else { throw ShycamError("the stream has ended") }
            guard (1...maxBatch).contains(segmentHashes.count) else { throw ShycamError("a record covers 1 to \(maxBatch) segments") }
            guard endMs >= startMs, seq == 0 || startMs >= lastEnd
            else { throw ShycamError("a record starts no earlier than the last ended, and ends no earlier than it starts") }
            guard kind != "upload" || final else { throw ShycamError("an upload is one final record") }
            let root = try segmentRoot(segmentHashes)
            var data = #"{"channel_id":"\#(channelId)","stream_id":"\#(streamId)","seq":\#(seq),"#
            if !head.isEmpty { data += #""prev":"\#(head)","# }
            data += #""root":"\#(root)","count":\#(segmentHashes.count),"start_ms":\#(startMs),"end_ms":\#(endMs)"#
            if final { data += #","final":true"# }
            if seq == 0 && source == "provider" { data += #","kind":"\#(kind)""# }
            if seq == 0 && source == "creator" { data += #","key":"\#(publicKeyHex)""# }
            data += "}"
            let signature = try sign(appendMessage(chainId: chainId, tenant: tenant, dataJSON: data)).base64EncodedString()
            let hash = recordHash(Record(channelId: channelId, streamId: streamId, seq: seq, prev: head, root: root, first: first,
                                         count: Int64(segmentHashes.count), startMs: startMs, endMs: endMs, final: final))
            seq += 1; head = hash; first += Int64(segmentHashes.count); lastEnd = endMs; ended = final
            return Signed(signatureBase64: signature, dataJSON: data, hash: hash)
        }
    }

    public struct Verified: Sendable, Equatable {
        public let ok: Bool, reason: String?, records: Int, segments: Int64, endMs: Int64?, final: Bool
        public let gaps: [[Int64]]
    }

    /// Checks a stream's records (from seq 0, or after a trusted record): hashes, links, seq and first. Gaps are quiet spells over gapMs.
    public static func verifyRecords(_ records: [Record], gapMs: Int64 = 30_000, after: Record? = nil) -> Verified {
        func fail(_ r: String) -> Verified { Verified(ok: false, reason: r, records: 0, segments: 0, endMs: nil, final: false, gaps: []) }
        guard let firstRecord = records.first else { return fail("no records") }
        var prev = after?.hash ?? ""
        var seq = after.map { $0.seq + 1 } ?? firstRecord.seq
        var first = after.map { $0.first + $0.count } ?? firstRecord.first
        var endMs: Int64? = after?.endMs
        if after == nil && seq != 0 { return fail("records must start at seq 0 or follow a trusted record") }
        var gaps: [[Int64]] = []
        for r in records {
            if r.seq != seq || r.prev != prev || r.first != first { return fail("the chain breaks at seq \(r.seq)") }
            if recordHash(r) != r.hash { return fail("record \(r.seq)'s hash is not its own") }
            if let e = endMs, r.startMs - e > gapMs { gaps.append([e, r.startMs]) }
            prev = r.hash; seq += 1; first += r.count; endMs = r.endMs
        }
        return Verified(ok: true, reason: nil, records: records.count, segments: first, endMs: endMs, final: records.last!.final, gaps: gaps)
    }

    public struct SegmentCheck: Sendable, Equatable { public let ok: Bool, checked: Int, mismatch: Int64? }

    /// Checks segment hashes starting at index `from` against every record they fully cover; mismatch is the first differing record's seq.
    public static func verifySegments(_ records: [Record], segmentHashes: [String], from: Int64 = 0) throws -> SegmentCheck {
        var checked = 0
        for r in records {
            let start = r.first - from, end = start + r.count
            if start < 0 || end > Int64(segmentHashes.count) { continue }
            if try segmentRoot(Array(segmentHashes[Int(start)..<Int(end)])) != r.root { return SegmentCheck(ok: false, checked: checked, mismatch: r.seq) }
            checked += 1
        }
        return SegmentCheck(ok: checked > 0, checked: checked, mismatch: nil)
    }

    /// The stream registration a creator's device queues for the gate (two-list op "submit", core cam).
    public static func registration(tenant: String, channelId: String, key: VoterKey, enrollment: ScopeAttestation, beacon: TenantBallot.Beacon,
                                    kind: String, nonceHex: String? = nil) throws -> MessengerCrypto.Envelope {
        let nonceHex = nonceHex ?? MessengerCrypto.randomHex()
        guard isChannel(channelId), kinds.contains(kind) else { throw ShycamError("a channel id and a kind are required") }
        let payloadJSON = #"{"stream_key":"\#(hex(sha256(bytes(hex: key.publicKeyHex))))","kind":"\#(kind)"}"#
        let beaconHash = beacon.hash.lowercased()
        let sig = try key.signature(for: Data(MessengerCrypto.deviceMessage(op: "submit", nonceHex: nonceHex, scope: "\(tenant)/cam/\(channelId)",
                                                                            payloadJSON: payloadJSON).utf8))
        let data: [String: Any] = [
            "scoping_id": channelId, "device_pub_key": key.publicKeyHex, "identity_hash": enrollment.identityHash,
            "idv_attestation_sig": enrollment.signatureHex, "submission_nonce": nonceHex, "beacon_block_hash": beaconHash,
            "beacon_block_height": beacon.height, "device_sig": sig.base64EncodedString(), "payload_json": payloadJSON,
        ]
        return MessengerCrypto.Envelope(envelope: ["op": "submit", "data": data],
                                        submissionId: TenantBallot.submissionId(beaconHashHex: beaconHash, nonceHex: nonceHex))
    }
}

/// A creator channel's device side, through the consumer's server (twoListRoutes core "cam" at apiBase,
/// e.g. https://pass.contact/api/cam). enroll(scope, devicePubHex, streamNonce) returns the enclave's
/// enrollment for one stream: TenantEnrollment.attestScope(..., streamNonce:) on Didit tenants.
public actor CamClient {
    /// A registered stream: keep streamNonce until its records are written (the key is re-derived from it).
    public struct Registered: Sendable, Equatable { public let streamId: String, streamNonce: String, kind: String }

    private let tenant: String, chainId: String, root: String
    private let enroll: @Sendable (_ scope: String, _ devicePubHex: String, _ streamNonce: String) async throws -> ScopeAttestation
    private let streamKey: @Sendable (_ channelId: String, _ streamNonce: String) async throws -> String
    private let session: URLSession

    /// `streamKey(channelId, streamNonce)` returns the stream key's seed (hex), re-derived by the enclave
    /// from the sign-in (``EnclaveStreamKeys``): no key is made or kept on the device.
    public init(tenant: String, chainId: String, apiBase: String,
                enroll: @escaping @Sendable (_ scope: String, _ devicePubHex: String, _ streamNonce: String) async throws -> ScopeAttestation,
                streamKey: @escaping @Sendable (_ channelId: String, _ streamNonce: String) async throws -> String,
                session: URLSession = .shared) {
        self.tenant = tenant; self.chainId = chainId
        self.root = apiBase.hasSuffix("/") ? String(apiBase.dropLast()) : apiBase
        self.enroll = enroll; self.streamKey = streamKey; self.session = session
    }

    private func enc(_ s: String) -> String { s.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed.subtracting(CharacterSet(charactersIn: "/"))) ?? s }

    private func call(_ path: String, body: Data? = nil) async throws -> Data {
        guard let u = URL(string: root + path) else { throw ShycamError("bad URL") }
        var req = URLRequest(url: u)
        if let body { req.httpMethod = "POST"; req.setValue("application/json", forHTTPHeaderField: "Content-Type"); req.httpBody = body }
        let (data, response) = try await session.data(for: req)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        guard (200..<300).contains(status), obj?["ok"] as? Bool != false
        else { throw ShycamError((obj?["error"] as? String) ?? "HTTP \(status)", status: status) }
        return data
    }

    private func object(_ path: String) async throws -> [String: Any] {
        guard let o = (try? JSONSerialization.jsonObject(with: try await call(path))) as? [String: Any] else { throw ShycamError("unexpected response") }
        return o
    }

    public func channel(_ channelId: String) async throws -> [String: Any] { try await object("/channel/\(enc(channelId))") }

    public func stream(_ channelId: String, _ streamId: String) async throws -> ShycamCrypto.Head {
        let o = try await object("/stream/\(enc(channelId))/\(streamId)")
        func int(_ k: String) -> Int64 { (o[k] as? NSNumber)?.int64Value ?? 0 }
        return ShycamCrypto.Head(records: int("records"), head: o["head"] as? String ?? "", segments: int("segments"), endMs: int("end_ms"),
                                 final: o["final"] as? Bool ?? false, kind: o["kind"] as? String)
    }

    /// At most 500 records from seq `from`.
    public func records(_ channelId: String, _ streamId: String, from: Int64 = 0) async throws -> [ShycamCrypto.Record] {
        let any = try JSONSerialization.jsonObject(with: try await call("/segments/\(enc(channelId))/\(streamId)/\(from)"))
        let list = (any as? [[String: Any]]) ?? ((any as? [String: Any])?["records"] as? [[String: Any]]) ?? []
        return list.compactMap(ShycamCrypto.Record.init)
    }

    /// Registers a new stream in a creator channel: its key re-derived by the enclave for this stream alone,
    /// enrolled, queued for the gate. Keep the returned streamNonce until the records are written.
    public func register(channelId: String, kind: String = "live") async throws -> Registered {
        guard ShycamCrypto.isChannel(channelId), ShycamCrypto.kinds.contains(kind) else { throw ShycamError("a channel id and a kind are required") }
        let streamNonce = MessengerCrypto.randomHex()
        let key = try VoterKey(rawRepresentation: ShycamCrypto.bytes(hex: try await streamKey(channelId, streamNonce)))
        let enrollment = try await enroll("\(tenant)/cam/\(channelId)", key.publicKeyHex, streamNonce)
        let b = try await object("/beacon")
        guard let hash = b["hash"] as? String else { throw ShycamError("no beacon") }
        let height = (b["height"] as? NSNumber)?.int64Value ?? Int64(b["height"] as? String ?? "") ?? 0
        let env = try ShycamCrypto.registration(tenant: tenant, channelId: channelId, key: key, enrollment: enrollment,
                                                beacon: TenantBallot.Beacon(hash: hash, height: height), kind: kind)
        _ = try await call("/submit", body: try JSONSerialization.data(withJSONObject: env.envelope))
        return Registered(streamId: env.submissionId, streamNonce: streamNonce, kind: kind)
    }

    /// A record signer for a registered stream, its key re-derived from the nonce, resuming from the ledger's head if it has one.
    public func writer(channelId: String, streamId: String, streamNonce: String, kind: String = "live") async throws -> ShycamCrypto.RecordSigner {
        let head = try? await stream(channelId, streamId)
        let key = try VoterKey(rawRepresentation: ShycamCrypto.bytes(hex: try await streamKey(channelId, streamNonce)))
        return try ShycamCrypto.RecordSigner(chainId: chainId, tenant: tenant, channelId: channelId, streamId: streamId, key: key,
                                             source: "creator", kind: head?.kind ?? kind, head: head)
    }

    /// Sends one signed record to the chain, its data byte for byte as signed.
    public func append(_ record: ShycamCrypto.Signed) async throws { _ = try await call("/append", body: Data(record.txJSON.utf8)) }
}

/// A creator stream's key seed, re-derived by the enclave from the sign-in (POST /cam/stream-key), sealed with
/// Oblivious HTTP so the edge sees neither the ID token nor the key. Pass ``key(channelId:streamNonce:)`` as
/// ``CamClient``'s `streamKey`.
public struct EnclaveStreamKeys: Sendable {
    public let tenant: String, ledger: String, gateBase: String
    private let config: Data
    private let idToken: @Sendable () async throws -> String
    private let session: URLSession

    /// `ohttpConfigsHex`: the enclave's pinned key configurations (shyconfig identity.attestation_service_ohttp_key_configs_hex).
    public init(tenant: String, ledger: String, gateBase: String, ohttpConfigsHex: [String],
                idToken: @escaping @Sendable () async throws -> String, session: URLSession = .shared) throws {
        guard let config = ObliviousHTTP.preferredConfig(ohttpConfigsHex.map { ShycamCrypto.bytes(hex: $0) }) else {
            throw ShycamError("the enclave's pinned key configurations are required")
        }
        self.tenant = tenant; self.ledger = ledger
        self.gateBase = gateBase.hasSuffix("/") ? String(gateBase.dropLast()) : gateBase
        self.config = config; self.idToken = idToken; self.session = session
    }

    public func key(channelId: String, streamNonce: String) async throws -> String {
        guard let url = URL(string: gateBase + "/cam/stream-key"), let gateway = URL(string: gateBase + "/ohttp") else { throw ShycamError("bad enclave URL") }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONSerialization.data(withJSONObject: ["ledger": ledger, "tenant": tenant, "channel_id": channelId,
                                                                   "stream_nonce": streamNonce, "id_token": try await idToken()])
        let (data, response) = try await ObliviousHTTP.send(req, config: config, gateway: gateway, session: session)
        let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        guard response.statusCode == 200, let seed = obj?["seed"] as? String, seed.count == 64 else {
            throw ShycamError((obj?["error"] as? String) ?? "HTTP \(response.statusCode)", status: response.statusCode)
        }
        return seed
    }
}
