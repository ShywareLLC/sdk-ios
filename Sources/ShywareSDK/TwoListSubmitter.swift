import Foundation

/// A two-list ledger route's refusal: the HTTP (or dispatch frame) status and the route's {error, code, reason}.
public struct TwoListRefusal: Error, LocalizedError, @unchecked Sendable {
    public let status: Int
    public let body: [String: Any]
    public var code: String? { body["code"] as? String }
    public var reason: String? { body["reason"] as? String }
    public var message: String { body["error"] as? String ?? "HTTP \(status)" }
    public var errorDescription: String? { message }
}

/// The one submitter (web createTwoListClient): every core's write goes out
/// the same way, so a real write looks like cover traffic.
///
///   submit(envelope)  a fixed-size dispatch (128 KiB, octet-stream) of kind
///                     `core` to "\(ledgerBase)/dispatch"; the reply frame
///                     {status, body} is unwrapped. A server without the
///                     route (404, 405, 415, or a reply that is not a frame)
///                     gets "\(ledgerBase)/submit" from then on: an unprocessed
///                     dispatch wrote nothing, and a nonce is accepted once.
///                     With cover traffic running, the write takes the next slot.
///   presence()        the ledger API's frame for this request's network.
///   writeOnly         true sends X-Shyware-Posture: write_only. The RA still
///                     keeps the linkage, so the entry is recoverable from a
///                     safe country.
///
/// Cores: "voting", "store", "chat", "cam", "notes". Thumbprint's relay sends
/// two kinds through the same submitter ("cast" to /ballots, "update" to
/// /ballots/update: `paths`), each request carrying headers made over its exact
/// bytes (`bodyHeaders`: App Attest), and reads its presence challenge off
/// every reply (`onReply`).
public actor TwoListSubmitter {
    public nonisolated let core: String
    private let root: String
    private let session: URLSession
    private let headers: @Sendable () async throws -> [String: String]
    private let writeOnly: @Sendable () async -> Bool
    private let paths: [String: String]
    private let kinds: Set<String>
    private let bodyHeaders: (@Sendable (Data) async throws -> [String: String])?
    private let onReply: (@Sendable ([String: Any]) async -> Void)?
    private var dispatchRoute: Bool
    private var cover: CoverTrafficAdapter?
    private let device: TenantDevice?
    private var registered = false

    /// - Parameters:
    ///   - paths: every kind this submitter sends, with the path a plain submit takes. Default: `core` to /submit.
    ///   - bodyHeaders: headers made over the exact bytes of each request (App Attest's X-Attest-Token).
    ///     Default: this relay's App Attest key (DeviceMemory.bodyHeaders).
    ///   - onReply: sees every reply body, framed or plain.
    ///   - device: this phone as a registered device of the tenant (TenantDevice): its one App Attest
    ///     key signs every write, and the phone registers (bound first) before its first write.
    public init(ledgerBase: String, core: String, session: URLSession = .shared,
                headers: @escaping @Sendable () async throws -> [String: String] = { [:] },
                writeOnly: @escaping @Sendable () async -> Bool = { false },
                dispatch: Bool = true, paths: [String: String] = [:],
                bodyHeaders: (@Sendable (Data) async throws -> [String: String])? = nil,
                onReply: (@Sendable ([String: Any]) async -> Void)? = nil,
                device: TenantDevice? = nil) throws {
        let paths = paths.isEmpty ? [core: "/submit"] : paths
        guard paths.keys.allSatisfy(CoverTrafficAdapter.validKind), paths[core] != nil else { throw ShywareError.invalidInput("Invalid core") }
        self.core = core
        self.root = ledgerBase.hasSuffix("/") ? String(ledgerBase.dropLast()) : ledgerBase
        self.session = session; self.headers = headers; self.writeOnly = writeOnly
        self.dispatchRoute = dispatch
        self.paths = paths; self.kinds = Set(paths.keys)
        // Default: an App Attest assertion over each request's bytes, under the tenant relay's device
        // memory (DeviceMemory); none where App Attest is unavailable.
        self.bodyHeaders = bodyHeaders ?? device?.bodyHeaders
            ?? DeviceMemory.bodyHeaders(DeviceMemory.provider(ledgerBase: ledgerBase, session: session))
        self.onReply = onReply
        self.device = device
    }

    private func request(_ path: String, contentType: String? = nil, body: Data? = nil) async throws -> URLRequest {
        guard let url = URL(string: root + path) else { throw EnclaveAttestationError.invalidURL }
        var req = URLRequest(url: url)
        if let contentType { req.setValue(contentType, forHTTPHeaderField: "Content-Type") }
        for (k, v) in try await headers() { req.setValue(v, forHTTPHeaderField: k) }
        if await writeOnly() { req.setValue("write_only", forHTTPHeaderField: "X-Shyware-Posture") }
        if let body {
            req.httpMethod = "POST"; req.httpBody = body
            if let bodyHeaders { for (k, v) in try await bodyHeaders(body) { req.setValue(v, forHTTPHeaderField: k) } }
        }
        return req
    }

    private func call(_ path: String, body: [String: Any]? = nil) async throws -> [String: Any] {
        let bytes = try body.map { try JSONSerialization.data(withJSONObject: $0) }
        let req = try await request(path, contentType: body == nil ? nil : "application/json", body: bytes)
        let (data, response) = try await session.data(for: req)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        let out = ((try? JSONSerialization.jsonObject(with: data)) as? [String: Any]) ?? [:]
        await onReply?(out)
        guard (200..<300).contains(status) else { throw TwoListRefusal(status: status, body: out) }
        return out
    }

    /// One dispatch on the wire: the frame {status, body}, or nil when this server has no dispatch route.
    private func sendDispatch(_ bytes: Data) async throws -> [String: Any]? {
        let req = try await request("/dispatch", contentType: "application/octet-stream", body: bytes)
        let (data, response) = try await session.data(for: req)
        if [404, 405, 415].contains((response as? HTTPURLResponse)?.statusCode ?? 0) { return nil }
        guard let frame = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any], frame["status"] is NSNumber else { return nil }
        await onReply?(frame)
        return frame
    }

    private func unwrap(_ frame: [String: Any]?) async throws -> [String: Any] {
        guard let status = (frame?["status"] as? NSNumber)?.intValue else { throw TwoListRefusal(status: 502, body: ["error": "Not a dispatch reply"]) }
        let body = frame?["body"] as? [String: Any] ?? [:]
        await onReply?(body)
        guard status < 300 else { throw TwoListRefusal(status: status, body: body) }
        return body
    }

    public func submit(_ envelope: [String: Any], kind: String? = nil) async throws -> [String: Any] {
        let kind = kind ?? core
        guard let path = paths[kind] else { throw ShywareError.invalidInput("Invalid dispatch kind") }
        // A write counts only from a registered, bound device: register once, before the first.
        if let device, !registered { try await device.register(); registered = true }
        let body = try JSONSerialization.data(withJSONObject: envelope)
        if let cover {
            let reply = try await cover.submit(kind: kind, body: body)
            return try await unwrap((try? JSONSerialization.jsonObject(with: reply)) as? [String: Any])
        }
        if dispatchRoute {
            if let frame = try await sendDispatch(try CoverTrafficAdapter.encode(kind: kind, body: body, kinds: kinds)) { return try await unwrap(frame) }
            dispatchRoute = false // an older server: plain submits from now on
        }
        return try await call(path, body: envelope)
    }

    public func beacon() async throws -> [String: Any] { try await call("/beacon") }
    public func presence() async throws -> [String: Any] { try await call("/presence") }

    /// Starts cover traffic: one dispatch per slot (a real write, or a dummy).
    public func startCoverTraffic(ratePerMinute: Double = 6) async throws {
        guard cover == nil else { return }
        let adapter = try CoverTrafficAdapter(ratePerMinute: ratePerMinute, kinds: kinds) { [weak self] bytes in
            guard let self, let frame = try await self.sendDispatch(bytes) else {
                throw TwoListRefusal(status: 404, body: ["error": "This server has no dispatch route"])
            }
            return try JSONSerialization.data(withJSONObject: frame)
        }
        cover = adapter
        await adapter.start()
    }

    public func stopCoverTraffic() async { await cover?.stop(); cover = nil }

    // MARK: - Approving a browser (core api/guard/websession.go, every tenant)

    /// Browsers signed in to this account that wait for this app's approval
    /// (their codes are shown only in the browser). A tenant whose manifest
    /// names its app takes a browser's write only under such an approval.
    public func pendingWebSessions() async throws -> [PendingWebSession] {
        struct List: Decodable { let sessions: [PendingWebSession] }
        let out = try await call("/web-sessions/pending", body: [:])
        return try JSONDecoder().decode(List.self, from: JSONSerialization.data(withJSONObject: ["sessions": out["sessions"] ?? []])).sessions
    }

    /// Approves a waiting browser with the code it shows. The request carries
    /// this device's App Attest assertion over its exact bytes and its presence
    /// verdict against the ledger's challenge, whatever it says: the relay
    /// decides what the approval grants (outside the restricted regions the
    /// browser may read back what it writes; inside one, tunnelling or
    /// unplaced, it may only write). Throws `DevicePresenceRefusal.unassessedNetwork`
    /// (nothing sent) when the ledger issued no presence challenge.
    /// `commitment`: the pending session's leaf when the browser registers as
    /// a device (pass `PendingWebSession.commitment`); the ledger approves that
    /// leaf only.
    @discardableResult
    public func approveWebSession(id: String, code: String, commitment: String? = nil,
                                  assess: @Sendable ([String], Bool) async -> DevicePresenceVerdict = { await DevicePresence.assess(restrictedRegions: $0, allowPrompt: $1) }) async throws -> WebSessionApproval {
        let frame = try await presence()
        guard let challenge = frame["presence_challenge"] as? String, !challenge.isEmpty else { throw DevicePresenceRefusal.unassessedNetwork }
        let regions = frame["restricted_regions"] as? [String] ?? []
        let verdict = await assess(regions, true)
        var body: [String: Any] = ["session_id": id, "code": code, "device_presence": verdict.body(challenge: challenge)]
        if let commitment { body["commitment"] = commitment }
        let bytes = try JSONSerialization.data(withJSONObject: body, options: [.sortedKeys])
        // The exact bytes the assertion signs: octet-stream, forwarded untouched by the consumer's server.
        let req = try await request("/web-sessions/approve", contentType: "application/octet-stream", body: bytes)
        let (data, response) = try await session.data(for: req)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            throw TwoListRefusal(status: status, body: ((try? JSONSerialization.jsonObject(with: data)) as? [String: Any]) ?? [:])
        }
        return (try? JSONDecoder().decode(WebSessionApproval.self, from: data)) ?? WebSessionApproval(writeOnly: true, approvedUntil: nil, allowedActions: [])
    }

    /// Refuses a waiting browser.
    public func denyWebSession(id: String) async throws {
        _ = try await call("/web-sessions/deny", body: ["session_id": id])
    }
}
