import Foundation
import Security

/// Every core's device keys, one program: Thumbprint's voter keys,
/// generalized (the twin of Android's ScopeKeys). A core declares only its
/// name and what a scope is (a poll, a stream, a note address); keeping,
/// write-only and the wipe are the same for all.
///
/// - One ML-DSA-65 key per scope, the same every time it is asked for, so a
///   retry or a later change signs as the entry's own key.
/// - Write-only is the default: a key lives in memory for this process and is
///   never written to the Keychain, so a seized phone holds nothing that finds
///   an entry on the public ledger. The read cache (`readCache`,
///   `setReadCache`), one switch per account across every core, keeps keys.
/// - A key already kept (an earlier write) is still used, so a retry is the
///   same writer.
/// - A lost key is a lost credential, not lost data: recovery (a Didit scan,
///   the enclave and the reconciling authority) authorizes a new key to
///   replace the entry.
///
/// Storage: voting keeps Thumbprint's KeychainVoterKeyStore service (one item
/// per poll), so a phone that voted before finds the same keys; every other
/// core "com.comission.shyware.<app>.scopekeys.<core>[.<sha256(owner)>]".
public final class ScopeKeys: @unchecked Sendable {
    /// The cores other than voting, for the wipe.
    public static let cores = ["store", "chat", "cam", "notes", "mail"]

    public let core: String
    let store: KeychainVoterKeyStore
    private let flags: KeychainVoterKeyStore
    private let appId: String
    private let storageScope: String?
    private let persistByDefault: () -> Bool

    private static let lock = NSLock()
    nonisolated(unsafe) private static var sessions: [String: [String: VoterKey]] = [:]
    nonisolated(unsafe) private static var writeOnly: [String: Set<String>] = [:]

    public init(appId: String, storageScope: String? = nil, core: String = "voting", persistByDefault: @escaping () -> Bool = { false }) {
        self.core = core
        self.appId = appId
        self.storageScope = storageScope
        self.persistByDefault = persistByDefault
        flags = KeychainVoterKeyStore(appId: appId, storageScope: storageScope)
        store = core == "voting" ? flags : KeychainVoterKeyStore(service: Self.service(appId: appId, storageScope: storageScope, core: core))
    }

    static func service(appId: String, storageScope: String?, core: String) -> String {
        "com.comission.shyware.\(appId).scopekeys.\(core)" + (storageScope.map { "." + sha256hex($0) } ?? "")
    }

    private var services: [String] {
        [flags.service] + Self.cores.map { Self.service(appId: appId, storageScope: storageScope, core: $0) }
    }

    private func withLock<T>(_ body: () throws -> T) rethrows -> T {
        Self.lock.lock(); defer { Self.lock.unlock() }
        return try body()
    }

    /// Whether this device keeps its keys: the person's choice, else the manifest's default.
    public var readCache: Bool {
        switch flags.data(account: KeychainVoterKeyStore.readCacheAccount).map({ String(decoding: $0, as: UTF8.self) }) {
        case "on": return true
        case "off": return false
        default: return persistByDefault()
        }
    }

    /// On: this process's keys (except write-only scopes, and none when `keep`
    /// is false, as under a write-only posture) and every later key are kept,
    /// for every core of this account. Off is the wipe: every key this account
    /// holds, kept or in memory, in every core, is erased (the enclave
    /// enrollment and the vote-share grant key stay). Entries stay on the
    /// ledger; finding them again goes through the reconciled read.
    public func setReadCache(_ enabled: Bool, keep: Bool = true) throws {
        try flags.saveData(Data((enabled ? "on" : "off").utf8), account: KeychainVoterKeyStore.readCacheAccount)
        if enabled {
            guard keep else { return }
            let pending: [(String, String, VoterKey)] = withLock {
                services.flatMap { svc in (Self.sessions[svc] ?? [:]).filter { !(Self.writeOnly[svc]?.contains($0.key) ?? false) }.map { (svc, $0.key, $0.value) } }
            }
            for (svc, scope, key) in pending { try KeychainVoterKeyStore(service: svc).store(key, forPollId: scope) }
        } else {
            flags.ledgerPollIds().filter { $0 != KeychainVoterKeyStore.voteShareGrantAccount }.forEach { flags.deleteKey(forPollId: $0) }
            Self.cores.forEach { KeychainVoterKeyStore(service: Self.service(appId: appId, storageScope: storageScope, core: $0)).deleteAll() }
            withLock { services.forEach { Self.sessions[$0] = nil } }
        }
    }

    /// This scope's key, made on first use: kept when the read cache is on
    /// (and `keepAllowed`), else in memory.
    public func keyFor(_ scope: String, keepAllowed: Bool = true) throws -> VoterKey {
        if let kept = try store.existingKey(forPollId: scope) { return kept }
        let svc = store.service
        if readCache && keepAllowed && !isWriteOnly(scope) {
            let key = withLock { Self.sessions[svc]?.removeValue(forKey: scope) } ?? VoterKey()
            try store.store(key, forPollId: scope)
            return key
        }
        return withLock {
            if let key = Self.sessions[svc]?[scope] { return key }
            let key = VoterKey()
            Self.sessions[svc, default: [:]][scope] = key
            return key
        }
    }

    /// This scope's key, only if this device has one (kept, or in memory).
    public func existing(_ scope: String) -> VoterKey? {
        if let kept = try? store.existingKey(forPollId: scope) { return kept }
        return withLock { Self.sessions[store.service]?[scope] }
    }

    public func isStored(_ scope: String) -> Bool { (try? store.existingKey(forPollId: scope)) != nil }

    /// The scopes this device keeps keys for.
    public func scopes() -> [String] {
        store.ledgerPollIds().filter { $0 != KeychainVoterKeyStore.voteShareGrantAccount }
    }

    /// The relay took a write as write-only: the device must not keep a key
    /// that finds it. A key kept from an earlier write stays (`keepExisting`),
    /// so a retry is still the same writer.
    public func markWriteOnly(_ scope: String, keepExisting: Bool) {
        withLock { Self.writeOnly[store.service, default: []].insert(scope) }
        if !keepExisting { store.deleteKey(forPollId: scope) }
    }

    public func isWriteOnly(_ scope: String) -> Bool { withLock { Self.writeOnly[store.service]?.contains(scope) ?? false } }

    public func forget(_ scope: String) {
        store.deleteKey(forPollId: scope)
        withLock { _ = Self.sessions[store.service]?.removeValue(forKey: scope) }
    }

    /// Drops this core's in-memory keys (sign-out, a cleared session).
    public func clearSession() { withLock { Self.sessions[store.service] = nil } }
}
