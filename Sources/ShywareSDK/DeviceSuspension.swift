// DeviceSuspension.swift -- a person suspends their own devices in a tenant's
// member registry (core protocol/registry Suspend, tx 17); the twin of the web
// SDK's membership.suspendDevices and Android's DeviceSuspension.
//
// `suspend`: the leaves to suspend; `keep`: suspend every leaf of the person
// except these (e.g. all but this device). `proof`: the tenant's identity
// source for "<tenant>/membership/registry" (an id_token on sign-in tenants,
// TenantEnrollment.deviceProof plus voter_pub_key on Didit tenants). Only the
// enclave can tell which leaves are the person's; it signs the tx, posted to
// `txURL` (a consumer server's twoListRoutes core membership
// POST <prefix>/suspend, which forwards it to the ledger).
//
// Nothing earlier changes: past payments, notes and releases stay; the devices
// can't prove under any later registry root. Registering a device again (a new
// leaf) resumes it.

import Foundation

public enum DeviceSuspension {
    public struct Result: Sendable, Equatable { public let suspended: [String]; public let height: String? }
    public struct NotOwner: Error, LocalizedError { public var errorDescription: String? { "none of these registrations are yours" } }
    public struct Refusal: Error, LocalizedError { public let message: String; public var errorDescription: String? { message } }

    /// The enclave request body (exactly one of suspend / keep).
    public static func request(ledger: String, tenant: String, suspend: [String]?, keep: [String]?, proof: [String: Any]) throws -> [String: Any] {
        guard (suspend == nil) != (keep == nil) else { throw Refusal(message: "name the devices to suspend, or the ones to keep") }
        let list = suspend ?? keep ?? []
        guard list.allSatisfy({ $0.count == 64 && $0.allSatisfy { "0123456789abcdef".contains($0) } }), suspend == nil || !list.isEmpty
        else { throw Refusal(message: "commitments are 32 bytes of hex") }
        var body = proof
        body["ledger"] = ledger; body["tenant"] = tenant
        body[suspend != nil ? "suspend" : "keep"] = list
        return body
    }

    /// enclave: how this app reaches the enclave (NotesClient.sealedEnclave, or any Enclave).
    public static func suspend(enclave: NotesClient.Enclave, txURL: URL, session: URLSession = .shared, ledger: String, tenant: String,
                               suspend: [String]? = nil, keep: [String]? = nil, proof: [String: Any]) async throws -> Result {
        let (status, tx) = try await enclave("/membership/suspend", try request(ledger: ledger, tenant: tenant, suspend: suspend, keep: keep, proof: proof))
        if status == 404 { throw NotOwner() }
        guard (200..<300).contains(status) else { throw Refusal(message: tx["error"] as? String ?? "the enclave refused the suspension") }
        guard (tx["type"] as? NSNumber)?.intValue == 17, let data = tx["data"] as? [String: Any], let leaves = data["commitments"] as? [String]
        else { throw Refusal(message: "the enclave returned an unexpected transaction") }
        var req = URLRequest(url: txURL)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = try JSONSerialization.data(withJSONObject: tx)
        let (body, response) = try await session.data(for: req)
        let o = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any] ?? [:]
        guard (200..<300).contains((response as? HTTPURLResponse)?.statusCode ?? 0), (o["ok"] as? Bool) != false
        else { throw Refusal(message: o["error"] as? String ?? "the ledger refused the suspension") }
        return Result(suspended: leaves, height: (o["height"] as? String) ?? (o["height"] as? NSNumber)?.stringValue)
    }
}
