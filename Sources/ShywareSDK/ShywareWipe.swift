import Foundation
import Security

/// Erases what ties this device to a person's participation, with no UI and
/// no opinions. The app decides when (a panic button, a duress code, a
/// sign-out) and calls `erase`. Same shape as the web SDK's `erase()` and
/// Android's `ShywareWipe.erase`.
///
/// Order: the app's `before` steps (e.g. revoke a credential while the
/// device keys still exist), then everything the SDK keeps on this device,
/// then the app's `after` steps (its auth sign-out, its own stores). Every
/// step is best-effort: a failure is reported and never stops the rest.
///
/// What the SDK erases: the Didit device credential (DiditDeviceStore), ballot receipts and voter keys (unscoped and for each
/// given storage scope, enclave enrollment included), the person secret, the
/// pending enrollment secret, the shared URL cache and every cookie.
public enum ShywareWipe {

    public struct Step {
        public let name: String
        public let run: () async throws -> Void
        public init(_ name: String, _ run: @escaping () async throws -> Void) {
            self.name = name
            self.run = run
        }
    }

    public struct Outcome: Sendable {
        public let step: String
        public let error: String?
        public var ok: Bool { error == nil }
    }

    public struct Report: Sendable {
        public let steps: [Outcome]
        public var ok: Bool { steps.allSatisfy(\.ok) }
        /// The outcome of a named step, e.g. the app's sign-out.
        public func outcome(_ name: String) -> Outcome? { steps.first { $0.step == name } }
    }

    /// - Parameters:
    ///   - appId: the deployment's app id, as given to the SDK's stores.
    ///   - storageScopes: account scopes the stores were created with (e.g. the signed-in uid).
    ///   - before: app steps run first.
    ///   - after: app steps run last.
    public static func erase(appId: String, storageScopes: [String] = [], before: [Step] = [], after: [Step] = []) async -> Report {
        var outcomes: [Outcome] = []
        func record(_ name: String, _ body: () async throws -> Void) async {
            do { try await body(); outcomes.append(Outcome(step: name, error: nil)) }
            catch { outcomes.append(Outcome(step: name, error: String(describing: error))) }
        }

        for step in before { await record(step.name, step.run) }

        let scopes: [String?] = [nil] + storageScopes.map { Optional($0) }
        await record("receipts") { scopes.forEach { KeychainReceiptStore(appId: appId, storageScope: $0).deleteAll() } }
        await record("voter keys") { scopes.forEach { KeychainVoterKeyStore(appId: appId, storageScope: $0).deleteAll() } }
        await record("scope keys") { scopes.forEach { scope in ScopeKeys.cores.forEach { KeychainVoterKeyStore(service: ScopeKeys.service(appId: appId, storageScope: scope, core: $0)).deleteAll() } } }
        await record("person secret") { KeychainPersonSecretStore(appId: appId).wipeAll() }
        await record("enrollment secret") {
            let status = SecItemDelete([kSecClass: kSecClassGenericPassword, kSecAttrService: EnrollmentSecretStore.service] as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else { throw EnrollmentSecretError.keychainFailure(status) }
        }
        await record("didit device") { DiditDeviceStore.delete(appId: appId) }
        await record("url cache") { URLCache.shared.removeAllCachedResponses() }
        await record("cookies") { HTTPCookieStorage.shared.cookies?.forEach { HTTPCookieStorage.shared.deleteCookie($0) } }

        for step in after { await record(step.name, step.run) }
        return Report(steps: outcomes)
    }
}
