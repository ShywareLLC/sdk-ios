import CryptoKit
import XCTest
@testable import ShywareSDK

/// A software passkey provider with PRF (hmac-secret), as the web suite's softwarePasskeys.
final class SoftwarePasskeys: PasskeyPRF, @unchecked Sendable {
    private let lock = NSLock()
    private var creds: [String: Data] = [:]
    let prfAtCreate: Bool
    init(prfAtCreate: Bool = false) { self.prfAtCreate = prfAtCreate }
    private func prf(_ id: String, _ salt: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: salt, using: SymmetricKey(data: lock.withLock { creds[id]! })))
    }
    func assert(allow: [String], salt: Data) async throws -> (cred: String, prf: Data) {
        guard let id = lock.withLock({ allow.first { creds[$0] != nil } }) else { throw OwnerFactorError(code: "passkey_cancelled", message: "none") }
        return (id, prf(id, salt))
    }
    func register(salt: Data) async throws -> (cred: String, prf: Data?) {
        let id = OwnerFactor.b64url(Data((0..<16).map { _ in UInt8.random(in: 0...255) }))
        lock.withLock { creds[id] = Data((0..<32).map { _ in UInt8.random(in: 0...255) }) }
        return (id, prfAtCreate ? prf(id, salt) : nil)
    }
}

final class OwnerFactorTests: XCTestCase {
    // Vectors from web clients/utilities/ownerFactor.js (node).
    func testWebVectors() throws {
        XCTAssertEqual(Notes.hex(OwnerFactor.salt), "66829c32386140c6e579c564762edaf348d10f7514380ec01839d4906462d053")
        let f = Data(repeating: 0x22, count: 32)
        XCTAssertEqual(Notes.hex(try OwnerFactor.ownerKey(splitKey: Data(repeating: 0x33, count: 32), factor: f)),
                       "9d40abf70a8d1e889b80a0bcf02200194441f83937a704aba33a82ceaf8c1ed7")
        let ctx = OwnerFactor.Context(tenant: "keybox", person: String(repeating: "aa", count: 32), cred: "AQIDBAUGBwgJCgsMDQ4PEA")
        let webWrap = "REREREREREREREREPjESasB3cXOHbsLJz72S03tn8zo72vdwzuMamLHCTKW5tNrARB9kUEzAzGYqelZe"
        XCTAssertEqual(try OwnerFactor.unwrap(prf: Data(repeating: 0x11, count: 32), ctx, wrap: webWrap), f)
        let mine = try OwnerFactor.wrap(prf: Data(repeating: 0x11, count: 32), ctx, factor: f)
        XCTAssertEqual(try OwnerFactor.unwrap(prf: Data(repeating: 0x11, count: 32), ctx, wrap: mine), f)
        XCTAssertThrowsError(try OwnerFactor.unwrap(prf: Data(repeating: 0x12, count: 32), ctx, wrap: webWrap))
        XCTAssertThrowsError(try OwnerFactor.unwrap(prf: Data(repeating: 0x11, count: 32), .init(tenant: "keybox", person: ctx.person, cred: "other"), wrap: webWrap))
    }

    func testFirstDeviceMakesFSecondOpensItAndAddedPasskeyToo() async throws {
        let icloud = SoftwarePasskeys(), google = SoftwarePasskeys(prfAtCreate: true)
        let store = WrapStore()
        let person = String(repeating: "bb", count: 32)
        let a = PasskeyFactor(passkeys: icloud)
        let f = try await a.unlock(tenant: "keybox", person: person, wraps: [], add: { await store.add($0) })
        let wraps1 = await store.wraps
        XCTAssertEqual(wraps1.count, 1)
        // Another phone on the same synced passkeys: same F, no new wrap.
        let b = PasskeyFactor(passkeys: icloud)
        let f2 = try await b.unlock(tenant: "keybox", person: person, wraps: wraps1, add: { await store.add($0) })
        XCTAssertEqual(f, f2)
        // A passkey in another ecosystem, added from an unlocked device, opens the same F.
        let other = PasskeyFactor(passkeys: google)
        _ = try? await other.unlock(tenant: "keybox", person: person, wraps: wraps1, add: nil) // no Google wrap yet
        let both = PasskeyFactor(passkeys: Pair(icloud, google))
        _ = try await both.unlock(tenant: "keybox", person: person, wraps: wraps1, add: { await store.add($0) })
        _ = try await both.addPasskey()
        let wraps2 = await store.wraps
        XCTAssertEqual(wraps2.count, 2)
        let g = try await PasskeyFactor(passkeys: google).unlock(tenant: "keybox", person: person, wraps: wraps2, add: nil)
        XCTAssertEqual(g, f)
        // A wrap is bound to its person: the same passkey opens nothing for another pseudonym.
        do { _ = try await PasskeyFactor(passkeys: icloud).unlock(tenant: "keybox", person: String(repeating: "cc", count: 32), wraps: wraps1, add: nil); XCTFail("opened") }
        catch let e as OwnerFactorError { XCTAssertEqual(e.code, "factor_unopenable") }
    }
}

actor WrapStore {
    var wraps: [OwnerFactor.Wrap] = []
    func add(_ w: OwnerFactor.Wrap) { if !wraps.contains(where: { $0.cred == w.cred }) { wraps.append(w) } }
}

/// Two providers on one device: signs in with the first that holds an allowed credential, registers on the second.
struct Pair: PasskeyPRF {
    let a: SoftwarePasskeys, b: SoftwarePasskeys
    init(_ a: SoftwarePasskeys, _ b: SoftwarePasskeys) { self.a = a; self.b = b }
    func assert(allow: [String], salt: Data) async throws -> (cred: String, prf: Data) {
        if let r = try? await a.assert(allow: allow, salt: salt) { return r }
        return try await b.assert(allow: allow, salt: salt)
    }
    func register(salt: Data) async throws -> (cred: String, prf: Data?) { try await b.register(salt: salt) }
}
