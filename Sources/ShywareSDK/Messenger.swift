import CryptoKit
import Foundation

// The device side of a messenger on the shychat core, byte-compatible with the
// web SDK's clients/messenger and sdk-android's Messenger (the server side is
// @shyware/sdk adapters/server/tenantChat).
//
// A conversation is a mailbox on the ledger, opened by the tenant authority.
// Each message is its own List 1 record: a fresh ML-DSA-65 key and a fresh
// 32-byte message nonce, enrolled for the signed-in account by the enclave
// (/enroll/oidc) with an identity hash over the nonce, so the ledger can't tell
// which messages share a sender. The payload is sealed on the device
// (AES-256-GCM under the conversation key, AAD = the scope string); the
// sender's name and clock travel inside the ciphertext.
//
// Write-only by default: send drops the message key; keep: true returns the
// seed and enrollment for unsend.

public enum MessengerCrypto {
    public static let contract = "shychat-message-v1"

    public static func scope(tenant: String, conversationId: String) -> String { "\(tenant)/chat/\(conversationId)" }

    static func hex<S: Sequence>(_ bytes: S) -> String where S.Element == UInt8 { bytes.map { String(format: "%02x", $0) }.joined() }
    static func randomHex(_ n: Int = 32) -> String { hex((0..<n).map { _ in UInt8.random(in: 0...255) }) }

    /// Seals a JSON object ({text, from, at}, or {text} for a title) under a 32-byte key: {v, iv, ct}.
    public static func seal(key: Data, scope: String, message: [String: Any], iv: Data? = nil) throws -> [String: String] {
        guard key.count == 32 else { throw CryptoKitError.incorrectKeySize }
        let plain = try JSONSerialization.data(withJSONObject: message)
        let nonce = try AES.GCM.Nonce(data: iv ?? Data((0..<12).map { _ in UInt8.random(in: 0...255) }))
        let box = try AES.GCM.seal(plain, using: SymmetricKey(data: key), nonce: nonce, authenticating: Data(scope.utf8))
        return ["v": contract, "iv": Data(nonce).base64EncodedString(), "ct": (box.ciphertext + box.tag).base64EncodedString()]
    }

    /// Opens a sealed payload, or nil when it isn't this conversation's.
    public static func open(key: Data, scope: String, payload: [String: Any]?) -> [String: Any]? {
        guard let payload, payload["v"] as? String == contract,
              let iv = (payload["iv"] as? String).flatMap({ Data(base64Encoded: $0) }),
              let ct = (payload["ct"] as? String).flatMap({ Data(base64Encoded: $0) }), ct.count >= 16,
              let nonce = try? AES.GCM.Nonce(data: iv),
              let box = try? AES.GCM.SealedBox(nonce: nonce, ciphertext: ct.prefix(ct.count - 16), tag: ct.suffix(16)),
              let plain = try? AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: Data(scope.utf8)),
              let obj = (try? JSONSerialization.jsonObject(with: plain)) as? [String: Any], obj["text"] is String
        else { return nil }
        return obj
    }

    /// What the device signs for one write (web twoListClient deviceMessage).
    public static func deviceMessage(op: String, nonceHex: String, scope: String, payloadJSON: String?) -> String {
        "\(op):\(nonceHex):\(scope):\(payloadJSON.map { hex(SHA256.hash(data: Data($0.utf8))) } ?? "")"
    }

    public struct Envelope: @unchecked Sendable { public let envelope: [String: Any]; public let submissionId: String }

    /// One chat write: op "submit" (with payloadJSON) or "withdraw" (with oldSubmissionId).
    public static func envelope(op: String, tenant: String, conversationId: String, key: VoterKey, enrollment: ScopeAttestation,
                                beacon: TenantBallot.Beacon, payloadJSON: String? = nil, oldSubmissionId: String? = nil,
                                nonceHex: String? = nil) throws -> Envelope {
        guard op == "submit" || op == "withdraw" else { throw EnrollmentRefusal(status: 0, code: nil, message: "op must be submit or withdraw") }
        return try twoListEnvelope(op: op, scope: scope(tenant: tenant, conversationId: conversationId), scopingId: conversationId, key: key,
                                   enrollment: enrollment, beacon: beacon, payloadJSON: payloadJSON, oldSubmissionId: oldSubmissionId, nonceHex: nonceHex)
    }

    /// One write to any two-list core (web twoListClient buildEnvelope): op "submit" (payloadJSON),
    /// "replace" (payloadJSON + oldSubmissionId) or "withdraw" (oldSubmissionId). scope is "<tenant>/<core>/<scopingId>".
    public static func twoListEnvelope(op: String, scope: String, scopingId: String, key: VoterKey, enrollment: ScopeAttestation,
                                       beacon: TenantBallot.Beacon, payloadJSON: String? = nil, oldSubmissionId: String? = nil,
                                       nonceHex: String? = nil) throws -> Envelope {
        guard ["submit", "replace", "withdraw"].contains(op), (op == "withdraw") == (payloadJSON == nil),
              op == "submit" || oldSubmissionId?.range(of: "^[0-9a-f]{64}$", options: .regularExpression) != nil
        else { throw EnrollmentRefusal(status: 0, code: nil, message: "submit and replace carry a payload; replace and withdraw name oldSubmissionId") }
        let nonce = nonceHex ?? randomHex()
        let beaconHash = beacon.hash.lowercased()
        let sig = try key.signature(for: Data(deviceMessage(op: op, nonceHex: nonce, scope: scope, payloadJSON: payloadJSON).utf8))
        var data: [String: Any] = [
            "scoping_id": scopingId, "device_pub_key": key.publicKeyHex, "identity_hash": enrollment.identityHash,
            "idv_attestation_sig": enrollment.signatureHex, "submission_nonce": nonce, "beacon_block_hash": beaconHash,
            "beacon_block_height": beacon.height, "device_sig": sig.base64EncodedString(),
        ]
        if let payloadJSON { data["payload_json"] = payloadJSON }
        if op != "submit", let oldSubmissionId { data["old_submission_id"] = oldSubmissionId }
        return Envelope(envelope: ["op": op, "data": data], submissionId: TenantBallot.submissionId(beaconHashHex: beaconHash, nonceHex: nonce))
    }
}

/// A message this device sent and chose to keep (send(keep: true)), for unsend.
public struct KeptMessage: Sendable, Codable, Equatable {
    public let submissionId: String
    public let seedHex: String
    public let identityHash: String
    public let signatureHex: String
}

public struct Conversation: @unchecked Sendable {
    public let id: String
    public let titleSealed: [String: Any]?
    public let createdAt: String?
}

public struct ChatMessage: Sendable, Equatable {
    public let submissionId: String
    public let text: String
    public let from: String
    public let at: String
    public init(submissionId: String, text: String, from: String, at: String) {
        self.submissionId = submissionId; self.text = text; self.from = from; self.at = at
    }
}

public struct MessengerError: Error, LocalizedError, Sendable {
    public let status: Int
    public let code: String?
    public let message: String
    public var errorDescription: String? { message }
}

/// Messenger(tenant:ledger:gateBase:apiBase:idToken:headers:)
///   tenant    the tenant on the shared ledger (shyconfig app.id)
///   ledger    the ledger's name at the enclave ("community")
///   gateBase  the enclave's URL
///   apiBase   the consumer server's messenger prefix, e.g. https://scytale.fyi/api/messenger;
///             its ledger routes are at "\(apiBase)/ledger" and get no account headers
///   idToken   the signed-in account's OIDC ID token (auth.oidc)
///   headers   the consumer server's auth headers (conversations, keys)
public actor Messenger {
    private let tenant: String
    private let ledger: String
    private let gate: String
    private let root: String
    private let idToken: @Sendable () async throws -> String
    private let headers: @Sendable () async throws -> [String: String]
    private let session: URLSession
    private var keys: [String: Data] = [:]
    /// Messages go out through the one submitter: a dispatch of kind "chat" (the ledger routes take no account headers).
    public let submitter: TwoListSubmitter

    public init(tenant: String, ledger: String, gateBase: String, apiBase: String,
                idToken: @escaping @Sendable () async throws -> String,
                headers: @escaping @Sendable () async throws -> [String: String],
                session: URLSession = .shared,
                writeOnly: @escaping @Sendable () async -> Bool = { false },
                device: TenantDevice? = nil) {
        self.tenant = tenant
        self.ledger = ledger
        self.gate = gateBase.hasSuffix("/") ? String(gateBase.dropLast()) : gateBase
        self.root = apiBase.hasSuffix("/") ? String(apiBase.dropLast()) : apiBase
        self.idToken = idToken
        self.headers = headers
        self.session = session
        let root = self.root
        // "chat" is a valid core, so this cannot throw.
        self.submitter = try! TwoListSubmitter(ledgerBase: root + "/ledger", core: "chat", session: session, writeOnly: writeOnly, device: device)
    }

    private func submitEntry(_ envelope: [String: Any]) async throws {
        do { _ = try await submitter.submit(envelope) }
        catch let e as TwoListRefusal { throw MessengerError(status: e.status, code: e.code, message: e.message) }
    }

    private func checkId(_ id: String) throws -> String {
        guard id.range(of: "^[A-Za-z0-9._:-]{1,128}$", options: .regularExpression) != nil
        else { throw MessengerError(status: 0, code: nil, message: "Invalid conversation id") }
        return id
    }

    private func enc(_ s: String) -> String { s.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed.subtracting(CharacterSet(charactersIn: "/"))) ?? s }

    private func call(_ method: String, _ url: String, _ body: [String: Any]? = nil, auth: Bool = true) async throws -> [String: Any] {
        guard let u = URL(string: url) else { throw MessengerError(status: 0, code: nil, message: "bad URL") }
        var req = URLRequest(url: u)
        req.httpMethod = method
        if auth { for (k, v) in try await headers() { req.setValue(v, forHTTPHeaderField: k) } }
        if let body {
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = try JSONSerialization.data(withJSONObject: body)
        }
        let (data, response) = try await session.data(for: req)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        let out = ((try? JSONSerialization.jsonObject(with: data)) as? [String: Any]) ?? [:]
        guard (200..<300).contains(status) else {
            throw MessengerError(status: status, code: out["code"] as? String, message: (out["error"] as? String) ?? "HTTP \(status)")
        }
        return out
    }

    private func keyOf(_ id: String) async throws -> Data {
        if let k = keys[try checkId(id)] { return k }
        guard let k = ((try await call("GET", "\(root)/conversations/\(enc(id))/key"))["key"] as? String).flatMap({ Data(base64Encoded: $0) }),
              k.count == 32 else { throw MessengerError(status: 0, code: nil, message: "A conversation key is 32 bytes") }
        keys[id] = k
        return k
    }

    private func conversation(_ o: [String: Any]?) throws -> Conversation {
        guard let o, let id = o["id"] as? String else { throw MessengerError(status: 0, code: nil, message: "unexpected conversation") }
        return Conversation(id: id, titleSealed: o["title_sealed"] as? [String: Any], createdAt: o["created_at"] as? String)
    }

    /// The conversations this account is a member of.
    public func listConversations() async throws -> [Conversation] {
        try ((try await call("GET", "\(root)/conversations"))["conversations"] as? [[String: Any]] ?? []).map { try conversation($0) }
    }

    /// Opens a conversation with this account as its first member.
    public func createConversation(title: String? = nil) async throws -> Conversation {
        let c = try conversation((try await call("POST", "\(root)/conversations", [:]))["conversation"] as? [String: Any])
        if let title, !title.trimmingCharacters(in: .whitespaces).isEmpty { try await setTitle(c.id, title) }
        return c
    }

    /// A member's invite code (anyone holding it can join).
    public func invite(_ id: String) async throws -> String {
        guard let code = (try await call("POST", "\(root)/conversations/\(enc(try checkId(id)))/invite", [:]))["code"] as? String
        else { throw MessengerError(status: 0, code: nil, message: "no invite code") }
        return code
    }

    public func join(code: String) async throws -> Conversation {
        try conversation((try await call("POST", "\(root)/conversations/join", ["code": code]))["conversation"] as? [String: Any])
    }

    /// Leaves; the server forgets this account's membership. Its messages stay.
    public func leave(_ id: String) async throws {
        _ = try await call("POST", "\(root)/conversations/\(enc(try checkId(id)))/leave", [:])
        keys[id] = nil
    }

    /// The title, sealed under the conversation key.
    public func setTitle(_ id: String, _ title: String) async throws {
        let sealed = try MessengerCrypto.seal(key: try await keyOf(id), scope: MessengerCrypto.scope(tenant: tenant, conversationId: id) + "#title",
                                              message: ["text": String(title.prefix(200))])
        _ = try await call("PUT", "\(root)/conversations/\(enc(id))/title", ["title_sealed": sealed])
    }

    public func titleOf(_ c: Conversation) async throws -> String? {
        guard let sealed = c.titleSealed else { return nil }
        return MessengerCrypto.open(key: try await keyOf(c.id), scope: MessengerCrypto.scope(tenant: tenant, conversationId: c.id) + "#title",
                                    payload: sealed)?["text"] as? String
    }

    private func beacon() async throws -> TenantBallot.Beacon {
        let b = try await call("GET", "\(root)/ledger/beacon", auth: false)
        guard let hash = b["hash"] as? String else { throw MessengerError(status: 0, code: nil, message: "no beacon") }
        let height = (b["height"] as? NSNumber)?.int64Value ?? Int64(b["height"] as? String ?? "") ?? 0
        return TenantBallot.Beacon(hash: hash, height: height)
    }

    private func enroll(_ id: String, _ key: VoterKey, nonce: String) async throws -> ScopeAttestation {
        try await TenantEnrollmentClient(gateBase: gate, session: session).enrollWithAccount(
            idToken: try await idToken(), devicePubHex: key.publicKeyHex,
            scope: MessengerCrypto.scope(tenant: tenant, conversationId: id), ledger: ledger, messageNonce: nonce)
    }

    public struct Sent: Sendable { public let submissionId: String; public let at: String; public let kept: KeptMessage? }

    /// Sends one message: fresh key and nonce, enrolled, sealed, signed and queued for the gate.
    public func send(_ conversationId: String, text: String, from: String = "", keep: Bool = false) async throws -> Sent {
        _ = try checkId(conversationId)
        guard !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, text.utf8.count <= 16 * 1024
        else { throw MessengerError(status: 0, code: nil, message: "A message is 1 to 16 KiB of text") }
        let convKey = try await keyOf(conversationId)
        let device = VoterKey()
        // Enrolled for the message's own public id, so the same sign-in
        // recomputes its identity on any device (POST /entry/owner).
        let b = try await beacon()
        let nonce = MessengerCrypto.randomHex()
        let enrollment = try await enroll(conversationId, device, nonce: TenantBallot.submissionId(beaconHashHex: b.hash.lowercased(), nonceHex: nonce))
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        let at = formatter.string(from: Date())
        let scope = MessengerCrypto.scope(tenant: tenant, conversationId: conversationId)
        let payload = try MessengerCrypto.seal(key: convKey, scope: scope, message: ["text": text, "from": String(from.prefix(80)), "at": at])
        let payloadJSON = String(decoding: try JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys]), as: UTF8.self)
        let env = try MessengerCrypto.envelope(op: "submit", tenant: tenant, conversationId: conversationId, key: device, enrollment: enrollment,
                                               beacon: b, payloadJSON: payloadJSON, nonceHex: nonce)
        try await submitEntry(env.envelope)
        let kept = keep ? KeptMessage(submissionId: env.submissionId, seedHex: MessengerCrypto.hex(device.rawRepresentation),
                                      identityHash: enrollment.identityHash, signatureHex: enrollment.signatureHex) : nil
        return Sent(submissionId: env.submissionId, at: at, kept: kept)
    }

    /// Withdraws a message this device kept the key for.
    public func unsend(_ conversationId: String, kept: KeptMessage) async throws {
        guard let seed = Data(hexString: kept.seedHex) else { throw MessengerError(status: 0, code: nil, message: "bad seed") }
        let env = try MessengerCrypto.envelope(op: "withdraw", tenant: tenant, conversationId: try checkId(conversationId),
                                               key: try VoterKey(rawRepresentation: seed),
                                               enrollment: ScopeAttestation(identityHash: kept.identityHash, signatureHex: kept.signatureHex, signedScope: nil),
                                               beacon: try await beacon(), oldSubmissionId: kept.submissionId)
        try await submitEntry(env.envelope)
    }

    /// The conversation's published messages, opened, by the sender's clock.
    public func read(_ conversationId: String) async throws -> [ChatMessage] {
        let key = try await keyOf(conversationId)
        let scope = MessengerCrypto.scope(tenant: tenant, conversationId: conversationId)
        let out = try await call("GET", "\(root)/ledger/records/\(enc(conversationId))", auth: false)
        let records: [String: Any]?
        if let s = out["records"] as? String { records = (try? JSONSerialization.jsonObject(with: Data(s.utf8))) as? [String: Any] }
        else { records = out["records"] as? [String: Any] }
        let subs = records?["submissions"] as? [[String: Any]] ?? []
        return subs.compactMap { s -> ChatMessage? in
            let payload = (s["payload"] as? [String: Any])
                ?? (s["payload_json"] as? String).flatMap { (try? JSONSerialization.jsonObject(with: Data($0.utf8))) as? [String: Any] }
            guard let id = s["submission_id"] as? String, let m = MessengerCrypto.open(key: key, scope: scope, payload: payload),
                  let text = m["text"] as? String else { return nil }
            return ChatMessage(submissionId: id, text: text, from: m["from"] as? String ?? "", at: m["at"] as? String ?? "")
        }.sorted { ($0.at, $0.submissionId) < ($1.at, $1.submissionId) }
    }
}
