import CryptoKit
import Foundation
import Security

public struct BallotReceipt: Codable, Sendable {
    public let pollId: String
    public let ballotId: String
    public let ballotNonce: String
    public let choice: String
    public let identityHash: String
    public let submittedAt: Date
    /// Original canonical beacon required to recompute the ballot identifier.
    public let beaconBlockHash: String

    public init(pollId: String, ballotId: String, ballotNonce: String,
                choice: String, identityHash: String, submittedAt: Date = Date(),
                beaconBlockHash: String) {
        self.pollId = pollId
        self.ballotId = ballotId
        self.ballotNonce = ballotNonce
        self.choice = choice
        self.identityHash = identityHash
        self.submittedAt = submittedAt
        self.beaconBlockHash = beaconBlockHash
    }
}

/// Stores ballot receipts in the iOS Keychain under kSecAttrAccessibleWhenUnlockedThisDeviceOnly.
/// Items survive app reinstall but are device-bound — consistent with the write-only / recovery model.
public class KeychainReceiptStore {
    let service: String

    public init(appId: String, storageScope: String? = nil) {
        let scope = storageScope.map { "." + sha256hex($0) } ?? ""
        self.service = "com.comission.shyware.\(appId).receipts\(scope)"
    }

    public func save(_ receipt: BallotReceipt) throws {
        let data = try JSONEncoder().encode(receipt)
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: receipt.pollId,
            kSecValueData: data,
            kSecAttrAccessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]
        SecItemDelete(query as CFDictionary)
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw ReceiptStoreError.keychainFailure(status)
        }
    }

    public func load(pollId: String) throws -> BallotReceipt? {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: pollId,
            kSecReturnData: true,
            kSecMatchLimit: kSecMatchLimitOne,
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else {
            return nil
        }
        return try JSONDecoder().decode(BallotReceipt.self, from: data)
    }

    public func delete(pollId: String) {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: pollId,
        ]
        SecItemDelete(query as CFDictionary)
    }

    /// Deletes all receipts for this deployment. Called during privacy wipe.
    public func deleteAll() {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
        ]
        SecItemDelete(query as CFDictionary)
    }

    public enum ReceiptStoreError: Error {
        case keychainFailure(OSStatus)
    }
}

/// Stores one Ed25519 per-poll voter keypair per poll_id in the iOS Keychain,
/// same accessibility/service-naming pattern as KeychainReceiptStore above
/// (device-bound, survives app reinstall).
///
/// This exists because VotingClient.buildBallot previously generated a fresh
/// Curve25519.Signing.PrivateKey() on every single call, with no persistence
/// at all. That meant any retry after a transient failure (a network blip,
/// an unrelated downstream error, even just the user tapping twice) looked
/// like a *different* voter to the IDV attestation enclave's one-time-use-
/// per-poll replay guard, permanently orphaning that poll for the
/// underlying Didit session on the very first failed attempt -- regardless
/// of whether the ballot itself ever actually reached canonical state.
/// Found live 2026-10-03 after fixing the exact same bug in the web SDK
/// (votingClient.js's buildVoteEnvelope) and failing to also apply it here,
/// where it was actually being exercised in testing all along.
public class KeychainVoterKeyStore {
    let service: String

    public init(appId: String, storageScope: String? = nil) {
        let scope = storageScope.map { "." + sha256hex($0) } ?? ""
        self.service = "com.comission.shyware.\(appId).voterkeys\(scope)"
    }

    /// Returns the existing per-poll keypair if one was already generated
    /// for this poll, or generates, persists, and returns a new one.
    /// Callers should always go through this rather than constructing their
    /// own Curve25519.Signing.PrivateKey() directly for a per-poll ballot.
    public func keypair(forPollId pollId: String) throws -> Curve25519.Signing.PrivateKey {
        if let existing = try existingKey(forPollId: pollId) {
            return existing
        }
        let fresh = Curve25519.Signing.PrivateKey()
        try save(fresh, pollId: pollId)
        return fresh
    }

    private func save(_ key: Curve25519.Signing.PrivateKey, pollId: String) throws {
        let data = key.rawRepresentation
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: pollId,
            kSecValueData: data,
            kSecAttrAccessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]
        SecItemDelete(query as CFDictionary)
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw VoterKeyStoreError.keychainFailure(status)
        }
    }

    public func existingKey(forPollId pollId: String) throws -> Curve25519.Signing.PrivateKey? {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: pollId,
            kSecReturnData: true,
            kSecMatchLimit: kSecMatchLimitOne,
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else {
            return nil
        }
        return try Curve25519.Signing.PrivateKey(rawRepresentation: data)
    }

    /// Raw bytes kept under this store's service (device-bound, this device only).
    func saveData(_ data: Data, account: String) throws {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: account,
            kSecValueData: data,
            kSecAttrAccessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]
        SecItemDelete(query as CFDictionary)
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else { throw VoterKeyStoreError.keychainFailure(status) }
    }

    func data(account: String) -> Data? {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: account,
            kSecReturnData: true,
            kSecMatchLimit: kSecMatchLimitOne,
        ]
        var result: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess else { return nil }
        return result as? Data
    }

    /// Deletes everything this store keeps for the deployment, the device's
    /// enclave enrollment included: a privacy wipe or sign-out, same as
    /// KeychainReceiptStore.deleteAll(). Not for a new ledger: see
    /// deleteLedgerKeys().
    public func deleteAll() {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
        ]
        SecItemDelete(query as CFDictionary)
    }

    /// The deployment started a new ledger (its chain was retired): deletes
    /// the per-poll keys, which belong to ballots that no longer count (an
    /// old one would make a new vote on the same poll look like a replay),
    /// and keeps the device's enclave enrollment. That belongs to the
    /// identity verification, not to a ledger, and the enclave enrolls a
    /// verification only once: deleting it means verifying again.
    public func deleteLedgerKeys() {
        for account in ledgerAccounts() {
            let query: [CFString: Any] = [
                kSecClass: kSecClassGenericPassword,
                kSecAttrService: service,
                kSecAttrAccount: account,
            ]
            SecItemDelete(query as CFDictionary)
        }
    }

    /// Poll IDs this device holds a voting key for (enrollment and the
    /// vote-share grant key aside).
    public func ledgerPollIds() -> [String] {
        ledgerAccounts().filter { $0 != Self.voteShareGrantAccount }.sorted()
    }

    static let voteShareGrantAccount = "vote-share-grants"

    /// The person's read-cache choice ("on"/"off"); not a poll key.
    static let readCacheAccount = "read-cache"

    /// Deletes one poll's key.
    public func deleteKey(forPollId pollId: String) {
        SecItemDelete([kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: pollId] as CFDictionary)
    }

    /// Keeps a key made in memory (the read cache turned on mid-session).
    public func store(_ key: Curve25519.Signing.PrivateKey, forPollId pollId: String) throws {
        try save(key, pollId: pollId)
    }

    /// Whether any per-poll keys are kept (enrollment aside).
    public var holdsLedgerKeys: Bool { !ledgerAccounts().isEmpty }

    static func isDeviceEnrollment(account: String) -> Bool { account.hasPrefix("device-secret:") }

    private func ledgerAccounts() -> [String] {
        let query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecMatchLimit: kSecMatchLimitAll,
            kSecReturnAttributes: true,
        ]
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let items = result as? [[String: Any]] else { return [] }
        return items.compactMap { $0[kSecAttrAccount as String] as? String }
            .filter { !Self.isDeviceEnrollment(account: $0) && $0 != Self.readCacheAccount }
    }

    public enum VoterKeyStoreError: Error {
        case keychainFailure(OSStatus)
    }
}
