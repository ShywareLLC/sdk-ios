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
/// Cores: "voting", "store", "chat", "cam", "notes".
public actor TwoListSubmitter {
    public nonisolated let core: String
    private let root: String
    private let session: URLSession
    private let headers: @Sendable () async throws -> [String: String]
    private let writeOnly: @Sendable () async -> Bool
    private var dispatchRoute: Bool
    private var cover: CoverTrafficAdapter?

    public init(ledgerBase: String, core: String, session: URLSession = .shared,
                headers: @escaping @Sendable () async throws -> [String: String] = { [:] },
                writeOnly: @escaping @Sendable () async -> Bool = { false },
                dispatch: Bool = true) throws {
        guard CoverTrafficAdapter.validKind(core) else { throw ShywareError.invalidInput("Invalid core") }
        self.core = core
        self.root = ledgerBase.hasSuffix("/") ? String(ledgerBase.dropLast()) : ledgerBase
        self.session = session; self.headers = headers; self.writeOnly = writeOnly
        self.dispatchRoute = dispatch
    }

    private func request(_ path: String, contentType: String? = nil) async throws -> URLRequest {
        guard let url = URL(string: root + path) else { throw EnclaveAttestationError.invalidURL }
        var req = URLRequest(url: url)
        if let contentType { req.setValue(contentType, forHTTPHeaderField: "Content-Type") }
        for (k, v) in try await headers() { req.setValue(v, forHTTPHeaderField: k) }
        if await writeOnly() { req.setValue("write_only", forHTTPHeaderField: "X-Shyware-Posture") }
        return req
    }

    private func call(_ path: String, body: [String: Any]? = nil) async throws -> [String: Any] {
        var req = try await request(path, contentType: body == nil ? nil : "application/json")
        if let body { req.httpMethod = "POST"; req.httpBody = try JSONSerialization.data(withJSONObject: body) }
        let (data, response) = try await session.data(for: req)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        let out = ((try? JSONSerialization.jsonObject(with: data)) as? [String: Any]) ?? [:]
        guard (200..<300).contains(status) else { throw TwoListRefusal(status: status, body: out) }
        return out
    }

    /// One dispatch on the wire: the frame {status, body}, or nil when this server has no dispatch route.
    private func sendDispatch(_ bytes: Data) async throws -> [String: Any]? {
        var req = try await request("/dispatch", contentType: "application/octet-stream")
        req.httpMethod = "POST"; req.httpBody = bytes
        let (data, response) = try await session.data(for: req)
        if [404, 405, 415].contains((response as? HTTPURLResponse)?.statusCode ?? 0) { return nil }
        guard let frame = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any], frame["status"] is NSNumber else { return nil }
        return frame
    }

    private static func unwrap(_ frame: [String: Any]?) throws -> [String: Any] {
        guard let status = (frame?["status"] as? NSNumber)?.intValue else { throw TwoListRefusal(status: 502, body: ["error": "Not a dispatch reply"]) }
        let body = frame?["body"] as? [String: Any] ?? [:]
        guard status < 300 else { throw TwoListRefusal(status: status, body: body) }
        return body
    }

    public func submit(_ envelope: [String: Any]) async throws -> [String: Any] {
        let body = try JSONSerialization.data(withJSONObject: envelope)
        if let cover {
            let reply = try await cover.submit(kind: core, body: body)
            return try Self.unwrap((try? JSONSerialization.jsonObject(with: reply)) as? [String: Any])
        }
        if dispatchRoute {
            if let frame = try await sendDispatch(try CoverTrafficAdapter.encode(kind: core, body: body, kinds: [core])) { return try Self.unwrap(frame) }
            dispatchRoute = false // an older server: plain submits from now on
        }
        return try await call("/submit", body: envelope)
    }

    public func beacon() async throws -> [String: Any] { try await call("/beacon") }
    public func presence() async throws -> [String: Any] { try await call("/presence") }

    /// Starts cover traffic: one dispatch per slot (a real write, or a dummy).
    public func startCoverTraffic(ratePerMinute: Double = 6) async throws {
        guard cover == nil else { return }
        let adapter = try CoverTrafficAdapter(ratePerMinute: ratePerMinute, kinds: [core]) { [weak self] bytes in
            guard let self, let frame = try await self.sendDispatch(bytes) else {
                throw TwoListRefusal(status: 404, body: ["error": "This server has no dispatch route"])
            }
            return try JSONSerialization.data(withJSONObject: frame)
        }
        cover = adapter
        await adapter.start()
    }

    public func stopCoverTraffic() async { await cover?.stop(); cover = nil }
}
