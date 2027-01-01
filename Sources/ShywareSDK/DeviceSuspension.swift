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
// stay registered and can't prove under any later registry root until
// reinstated. The relay's device memory is the other trigger (a tripped App
// Attest key bound to its leaf, DeviceMemory.bindTenant). Reinstatement is
// always two-party (tx 19): the enclave signs after the identity check (on
// Didit tenants a fresh scan), the tenant RA co-signs once (`raURL`, the
// server's <prefix>/membership-reinstate), and the tx goes to `txURL`
// (twoListRoutes POST <prefix>/reinstate).

import Foundation

public enum DeviceSuspension {
    public struct Result: Sendable, Equatable { public let suspended: [String]; public let height: String? }
    public struct NotOwner: Error, LocalizedError { public var errorDescription: String? { "none of these registrations are yours" } }
    /// A Didit tenant's reinstatement needs a fresh scan first (the enclave's 428).
    public struct FreshScanRequired: Error, LocalizedError { public var errorDescription: String? { "verify with Didit on this phone again first" } }
    public struct Refusal: Error, LocalizedError { public let message: String; public var errorDescription: String? { message } }

    /// The enclave request body (exactly one of suspend / keep).
    public static func request(ledger: String, tenant: String, suspend: [String]?, keep: [String]?, proof: [String: Any], verb: String = "suspend") throws -> [String: Any] {
        guard (suspend == nil) != (keep == nil) else { throw Refusal(message: "name the devices to \(verb), or the ones to keep") }
        let list = suspend ?? keep ?? []
        guard list.allSatisfy({ $0.count == 64 && $0.allSatisfy { "0123456789abcdef".contains($0) } }), suspend == nil || !list.isEmpty
        else { throw Refusal(message: "commitments are 32 bytes of hex") }
        var body = proof
        body["ledger"] = ledger; body["tenant"] = tenant
        body[suspend != nil ? verb : "keep"] = list
        return body
    }

    /// enclave: how this app reaches the enclave (NotesClient.sealedEnclave, or any Enclave).
    /// headers: added to the ledger post (Thumbprint's relay: the signed-in account's bearer token).
    public static func suspend(enclave: NotesClient.Enclave, txURL: URL, session: URLSession = .shared, headers: [String: String] = [:], ledger: String, tenant: String,
                               suspend: [String]? = nil, keep: [String]? = nil, proof: [String: Any]) async throws -> Result {
        let (status, tx) = try await enclave("/membership/suspend", try request(ledger: ledger, tenant: tenant, suspend: suspend, keep: keep, proof: proof))
        if status == 404 { throw NotOwner() }
        guard (200..<300).contains(status) else { throw Refusal(message: tx["error"] as? String ?? "the enclave refused the suspension") }
        guard (tx["type"] as? NSNumber)?.intValue == 17, let data = tx["data"] as? [String: Any], let leaves = data["commitments"] as? [String]
        else { throw Refusal(message: "the enclave returned an unexpected transaction") }
        let o = try await post(tx, to: txURL, session: session, headers: headers, what: "suspension")
        return Result(suspended: leaves, height: (o["height"] as? String) ?? (o["height"] as? NSNumber)?.stringValue)
    }

    static func post(_ tx: [String: Any], to url: URL, session: URLSession, headers: [String: String] = [:], what: String) async throws -> [String: Any] {
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        for (k, v) in headers { req.setValue(v, forHTTPHeaderField: k) }
        req.httpBody = try JSONSerialization.data(withJSONObject: tx, options: [.sortedKeys, .withoutEscapingSlashes])  // the signed bytes: the enclave signs sorted keys
        let (body, response) = try await session.data(for: req)
        let o = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any] ?? [:]
        guard (200..<300).contains((response as? HTTPURLResponse)?.statusCode ?? 0), (o["ok"] as? Bool) != false
        else { throw Refusal(message: o["error"] as? String ?? "the ledger refused the \(what)") }
        return o
    }

    /// Reinstates the person's suspended devices (tx 19), whoever or whatever suspended them.
    public static func reinstate(enclave: NotesClient.Enclave, raURL: URL, txURL: URL, session: URLSession = .shared, ledger: String, tenant: String,
                                 reinstate: [String]? = nil, keep: [String]? = nil, proof: [String: Any]) async throws -> Result {
        let (status, gate) = try await enclave("/membership/reinstate", try request(ledger: ledger, tenant: tenant, suspend: reinstate, keep: keep, proof: proof, verb: "reinstate"))
        if status == 404 { throw NotOwner() }
        if status == 428 { throw FreshScanRequired() }
        guard (200..<300).contains(status) else { throw Refusal(message: gate["error"] as? String ?? "the enclave refused the reinstatement") }
        return try await finish(gate: gate, raURL: raURL, txURL: txURL, session: session)
    }

    /// Steps 2 and 3, the same for every config: the RA co-signs the gate's reinstatement once
    /// (raURL), then the device posts tx 19 (txURL). gate: {reinstatement, signature}. headers: added
    /// to both posts (Thumbprint's relay: the signed-in account's bearer token).
    public static func finish(gate: [String: Any], raURL: URL, txURL: URL, session: URLSession = .shared, headers: [String: String] = [:]) async throws -> Result {
        guard let r = gate["reinstatement"] as? [String: Any], let leaves = r["commitments"] as? [String], let signature = gate["signature"] as? String
        else { throw Refusal(message: gate["error"] as? String ?? "the enclave refused the reinstatement") }
        let ra = try await post(["reinstatement": r, "signature": signature], to: raURL, session: session, headers: headers, what: "reinstatement")
        guard let raSig = ra["reconciliation_signature"] as? String else { throw Refusal(message: ra["error"] as? String ?? "the reconciling authority refused") }
        let o = try await post(["type": 19, "data": ["reinstatement": r, "reconciliation_signature": raSig], "signature": signature], to: txURL, session: session, headers: headers, what: "reinstatement")
        return Result(suspended: leaves, height: (o["height"] as? String) ?? (o["height"] as? NSNumber)?.stringValue)
    }
}
