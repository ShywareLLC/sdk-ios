import Foundation
import CryptoKit

// The phone half of a sealed commitment program (the web SDK's
// adapters/server/sealedProgram): Vau's contracts, Yard's lots. Wiring only,
// over BallotWallet: a sealed ballot per person per item, then the terms
// behind it signed by the same key and posted to /api/<items>/:id/terms; the
// person's own read by the key, or (no key on this phone) through the
// reconciling authority. A config declares only its domain ("vau", "yard"),
// its route noun ("contracts", "lots") and its terms fields.
//
// sealed: false is the server's public mode (Book's order book): the ballot's
// choice is in the clear on the chain and the terms are checked against it, so
// no salt is sent.
//
// No sign-in header goes with terms or reads: the ballot key authorizes them.

public final class SealedProgram: @unchecked Sendable {
    /// One terms field: flat values only, as ballotRules.canonical writes them.
    public enum Term: Sendable, Equatable {
        case string(String), int(Int64), bool(Bool), null
        var json: Any {
            switch self {
            case .string(let s): return s
            case .int(let i): return i
            case .bool(let b): return b
            case .null: return NSNull()
            }
        }
    }

    public struct Refused: Error, LocalizedError {
        public let message: String
        public let status: Int
        public let code: String?
        public var errorDescription: String? { message }
    }

    public let domain: String
    public let items: String
    public let tenant: String
    public let apiBase: String
    public let wallet: BallotWallet
    public let sealed: Bool
    private let session: URLSession

    public init(domain: String, items: String, tenant: String, apiBase: String, wallet: BallotWallet, sealed: Bool = true, session: URLSession = .shared) {
        self.domain = domain
        self.items = items
        self.tenant = tenant
        self.apiBase = apiBase
        self.wallet = wallet
        self.sealed = sealed
        self.session = session
    }

    /// Commits (or changes the commitment) to `choice` with `terms` (the config's fields; `choice` is among
    /// them under the config's own key). Casts / changes / recovers the sealed ballot, waits for the ledger to
    /// publish it, then hands the operator the terms signed by the ballot's key. Returns the server's answer.
    @discardableResult
    public func commit(_ itemId: String, choice: String, terms: [String: Term]) async throws -> [String: Any] {
        guard wallet.didit.isVerified else { throw NotesWallet.Failure(message: "Verify with Didit on this phone first.") }
        let (ballot, _) = try await wallet.cast(itemId, choices: [choice], sealed: sealed)
        guard try await wallet.released(itemId, ballotId: ballot.submissionId) else {
            throw NotesWallet.Failure(message: "The ledger hasn't published it yet. Try again shortly.")
        }
        let salt = ballot.sealed?.salt
        if sealed && salt == nil { throw NotesWallet.Failure(message: "The ballot wasn't sealed.") }
        let key = try wallet.key(itemId)
        let sig = try key.signature(for: Self.termsMessage(domain: domain, tenant: tenant, pollId: itemId, ballotId: ballot.submissionId, terms: terms))
        var body: [String: Any] = ["voter_pub_key": key.publicKeyHex, "ballot_id": ballot.submissionId]
        if sealed, let salt { body["salt"] = salt }
        for (k, v) in terms { body[k] = v.json }
        body["signature"] = sig.base64EncodedString()
        return try await post("/api/\(items)/\(Self.enc(itemId))/terms", body)
    }

    /// The person's own entry: with this item's key when this phone holds it; otherwise (write-only,
    /// reinstalled, new phone) through the reconciling authority, which needs Didit on this phone and a safe
    /// country. Nil when there is none (or no way to ask).
    public func mine(_ itemId: String) async -> [String: Any]? {
        let path = "/api/\(items)/\(Self.enc(itemId))/mine"
        if let key = wallet.keys.existing(itemId) {
            let ts = Int64(Date().timeIntervalSince1970)
            guard let sig = try? key.signature(for: Data(Self.mineMessage(domain: domain, tenant: tenant, pollId: itemId, timestamp: ts).utf8)) else { return nil }
            return try? await post(path, ["voter_pub_key": key.publicKeyHex, "timestamp": ts, "signature": sig.base64EncodedString()])
        }
        guard wallet.didit.isVerified, let request = try? await wallet.recoveryRequest(itemId) else { return nil }
        return try? await post(path + "/recovered", request)
    }

    /// A request signed by this item's ballot key over `message(timestamp)` (Yard's disputes). Nil without the key.
    public func signedByKey(_ itemId: String, path: String, message: (Int64) -> String, fields: [String: Term]) async throws -> [String: Any]? {
        guard let key = wallet.keys.existing(itemId) else { return nil }
        let ts = Int64(Date().timeIntervalSince1970)
        let sig = try key.signature(for: Data(message(ts).utf8))
        var body: [String: Any] = ["voter_pub_key": key.publicKeyHex, "timestamp": ts, "signature": sig.base64EncodedString()]
        for (k, v) in fields { body[k] = v.json }
        return try await post(path, body)
    }

    private static func enc(_ s: String) -> String {
        s.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed.subtracting(CharacterSet(charactersIn: "/"))) ?? s
    }

    private func post(_ path: String, _ body: [String: Any]) async throws -> [String: Any] {
        guard let url = URL(string: apiBase + path) else { throw NotesWallet.Failure(message: "Invalid path") }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONSerialization.data(withJSONObject: body)
        let (data, response) = try await session.data(for: req)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        guard (200..<300).contains(status) else {
            let error = (json["error"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "HTTP \(status)"
            throw Refused(message: error, status: status, code: (json["code"] as? String).flatMap { $0.isEmpty ? nil : $0 })
        }
        return json
    }

    // MARK: - Messages (sealedProgram.cjs, byte for byte)

    /// JSON.stringify of a string, as JavaScript writes it.
    public static func jsString(_ s: String) -> String {
        var out = "\""
        for u in s.unicodeScalars {
            switch u {
            case "\"": out += "\\\""
            case "\\": out += "\\\\"
            case "\u{08}": out += "\\b"
            case "\u{0C}": out += "\\f"
            case "\n": out += "\\n"
            case "\r": out += "\\r"
            case "\t": out += "\\t"
            default:
                if u.value < 0x20 { out += String(format: "\\u%04x", u.value) } else { out.unicodeScalars.append(u) }
            }
        }
        return out + "\""
    }

    /// ballotRules.canonical of flat terms: keys sorted as JavaScript sorts them (UTF-16 code units).
    public static func canonical(_ terms: [String: Term]) -> String {
        let keys = terms.keys.sorted { Array($0.utf16).lexicographicallyPrecedes(Array($1.utf16)) }
        return "{" + keys.map { k -> String in
            let v: String
            switch terms[k]! {
            case .string(let s): v = jsString(s)
            case .int(let i): v = String(i)
            case .bool(let b): v = b ? "true" : "false"
            case .null: v = "null"
            }
            return jsString(k) + ":" + v
        }.joined(separator: ",") + "}"
    }

    /// ballotRules.canonical of any JSON value (as JSONSerialization reads it, or built from Swift
    /// dictionaries and arrays): object keys sorted as JavaScript sorts them (UTF-16 code units), arrays
    /// in order, strings as JSON.stringify writes them, whole numbers, booleans and null.
    public static func canonicalValue(_ value: Any?) throws -> String {
        switch value {
        case nil, is NSNull: return "null"
        case let s as String: return jsString(s)
        case let n as NSNumber:
            if CFGetTypeID(n) == CFBooleanGetTypeID() { return n.boolValue ? "true" : "false" }
            guard n.doubleValue == n.doubleValue.rounded(), abs(n.doubleValue) < 9_007_199_254_740_992 else {
                throw Refused(message: "canonical JSON holds whole numbers only", status: 0, code: nil)
            }
            return String(n.int64Value)
        case let t as Term:
            return try canonicalValue(t.json)
        case let o as [String: Any]:
            let keys = o.keys.sorted { Array($0.utf16).lexicographicallyPrecedes(Array($1.utf16)) }
            return "{" + (try keys.map { jsString($0) + ":" + (try canonicalValue(o[$0]!)) }).joined(separator: ",") + "}"
        case let a as [Any]:
            return "[" + (try a.map { try canonicalValue($0) }).joined(separator: ",") + "]"
        default:
            throw Refused(message: "canonical JSON holds objects, arrays, strings, whole numbers, booleans or null", status: 0, code: nil)
        }
    }

    /// sealedProgram.termsMessage: what the ballot key signs to hand over its terms.
    public static func termsMessage(domain: String, tenant: String, pollId: String, ballotId: String, terms: [String: Term]) -> Data {
        Data(SHA256.hash(data: Data("\(domain)-commitment-terms-v1\0\(tenant)\0\(pollId)\0\(ballotId)\0\(canonical(terms))".utf8)))
    }

    /// sealedProgram.mineMessage: what the ballot key signs to read its own entry back.
    public static func mineMessage(domain: String, tenant: String, pollId: String, timestamp: Int64) -> String {
        "\(domain)-mine-v1:\(tenant):\(pollId):\(timestamp)"
    }
}
