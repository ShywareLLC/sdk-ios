// OwnerFactor.swift -- the passkey factor of an account's owner key (web clients/ownerFactor,
// Android OwnerFactor.kt).
//
// The split key (SplitKey) is the enclave's half and the RA's half, so an enclave and an RA that
// collude hold it. The owner factor adds a third part that no operator component has: a random 32
// bytes F made on the account's first device, kept by the RA only as wraps, one per passkey, each
// sealed under that passkey's PRF output (WebAuthn's prf extension). Synced passkeys (iCloud
// Keychain, Google Password Manager) return the same PRF output on every device and in the browser
// for the same relying party, so a vault sealed on the web opens on the phone and back.
//
//   prf       = PRF(passkey, salt = SHA-256("shyware-owner-factor-v1"))
//   wrap key  = HKDF-SHA256(prf, info "shyware-owner-factor-wrap-v1\0" tenant "\0" person "\0" cred)
//   wrap      = base64(iv(12) || AES-256-GCM(F))
//   owner key = sha256("shyware-owner-key-v1\0" || split key || F)
//
// The app needs the associated domain webcredentials:<rpId>, and <rpId> must serve
// /.well-known/apple-app-site-association naming the app, so its passkeys are the website's.

import AuthenticationServices
import CryptoKit
import Foundation
#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

public struct OwnerFactorError: Error, LocalizedError, Sendable {
    public let code: String
    public let message: String
    public var errorDescription: String? { message }
}

public enum OwnerFactor {
    static let ownerKeyLabel = "shyware-owner-key-v1\0"

    /// The PRF salt every owner-factor passkey is asked with.
    public static var salt: Data { Data(SHA256.hash(data: Data("shyware-owner-factor-v1".utf8))) }

    /// One wrap the RA keeps: the passkey's credential id (base64url) and F sealed under its PRF.
    public struct Wrap: Sendable, Equatable {
        public let cred: String
        public let wrap: String
        public init(cred: String, wrap: String) { self.cred = cred; self.wrap = wrap }
    }

    public struct Context: Sendable { public let tenant: String; public let person: String; public let cred: String }

    /// sha256("shyware-owner-key-v1\0" || split key || F).
    public static func ownerKey(splitKey: Data, factor: Data) throws -> Data {
        guard splitKey.count == 32, factor.count == 32 else { throw OwnerFactorError(code: "bad_key", message: "the split key and the factor are 32 bytes") }
        return Data(SHA256.hash(data: Data(ownerKeyLabel.utf8) + splitKey + factor))
    }

    private static func wrapKey(prf: Data, _ c: Context) throws -> SymmetricKey {
        guard prf.count >= 32 else { throw OwnerFactorError(code: "bad_key", message: "the passkey secret is 32 bytes") }
        return HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: prf), salt: Data(),
                                      info: Data("shyware-owner-factor-wrap-v1\0\(c.tenant)\0\(c.person)\0\(c.cred)".utf8), outputByteCount: 32)
    }
    private static func aad(_ c: Context) -> Data { Data("shyware-owner-factor-v1\0\(c.tenant)\0\(c.person)\0\(c.cred)".utf8) }

    /// F sealed under one passkey's PRF output.
    public static func wrap(prf: Data, _ c: Context, factor: Data) throws -> String {
        guard factor.count == 32 else { throw OwnerFactorError(code: "bad_key", message: "the factor is 32 bytes") }
        let box = try AES.GCM.seal(factor, using: try wrapKey(prf: prf, c), authenticating: aad(c))
        return (Data(box.nonce) + box.ciphertext + box.tag).base64EncodedString()
    }

    /// F from a wrap, or OwnerFactorError "factor_unopenable".
    public static func unwrap(prf: Data, _ c: Context, wrap: String) throws -> Data {
        do {
            guard let b = Data(base64Encoded: wrap), b.count == 12 + 32 + 16 else { throw CryptoKitError.incorrectParameterSize }
            let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: b.prefix(12)), ciphertext: b.dropFirst(12).dropLast(16), tag: b.suffix(16))
            return try AES.GCM.open(box, using: try wrapKey(prf: prf, c), authenticating: aad(c))
        } catch {
            throw OwnerFactorError(code: "factor_unopenable", message: "This passkey doesn't open this account's key")
        }
    }

    /// The wraps in an RA's /wire-half answer.
    static func wraps(in out: [String: Any]) -> [Wrap] {
        (out["factor_wraps"] as? [[String: Any]] ?? []).compactMap { w in
            guard let c = w["cred"] as? String, let x = w["wrap"] as? String else { return nil }
            return Wrap(cred: c, wrap: x)
        }
    }

    static func b64url(_ d: Data) -> String {
        d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
    static func fromB64url(_ s: String) -> Data? {
        var t = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while t.count % 4 != 0 { t += "=" }
        return Data(base64Encoded: t)
    }
}

/// What the owner factor needs from a passkey provider (the platform's, or a software one in tests).
public protocol PasskeyPRF: Sendable {
    /// Signs in with one of allow (base64url credential ids); the credential used and its PRF output for salt.
    func assert(allow: [String], salt: Data) async throws -> (cred: String, prf: Data)
    /// Makes a new passkey: its id and, where the platform answers at creation, its PRF output.
    func register(salt: Data) async throws -> (cred: String, prf: Data?)
}

/// The passkey factor source (web passkeyFactor). One passkey prompt per unlock; F stays in memory until forget().
public actor PasskeyFactor {
    public typealias Add = @Sendable (OwnerFactor.Wrap) async throws -> Void
    private let passkeys: PasskeyPRF
    private var unlocked: (factor: Data, tenant: String, person: String, add: Add?)?

    public init(passkeys: PasskeyPRF) { self.passkeys = passkeys }

    /// The platform's passkeys for rpId (iOS 18 / macOS 15 and later), nil where there is no PRF.
    public static func platform(rpId: String, userName: String = "Your key") -> PasskeyFactor? {
        if #available(iOS 18.0, macOS 15.0, *) { return PasskeyFactor(passkeys: PlatformPasskeys(rpId: rpId, userName: userName)) }
        return nil
    }

    /// F for (tenant, person): opens one of wraps with a passkey, or, when the person has none, makes F and
    /// stores its first wrap through add.
    public func unlock(tenant: String, person: String, wraps: [OwnerFactor.Wrap], add: Add?) async throws -> Data {
        if let u = unlocked, u.tenant == tenant, u.person == person {
            if let add { unlocked?.add = add } // a fresh ticket's, for addPasskey()
            return u.factor
        }
        let factor: Data
        if !wraps.isEmpty {
            let a = try await passkeys.assert(allow: wraps.map(\.cred), salt: OwnerFactor.salt)
            guard let w = wraps.first(where: { $0.cred == a.cred }) else {
                throw OwnerFactorError(code: "factor_unopenable", message: "This passkey doesn't open this account's key")
            }
            factor = try OwnerFactor.unwrap(prf: a.prf, .init(tenant: tenant, person: person, cred: a.cred), wrap: w.wrap)
        } else {
            guard let add else { throw OwnerFactorError(code: "no_add", message: "unlock: add is required to set up the first passkey") }
            let n = try await newPasskey()
            factor = Self.random32()
            try await add(.init(cred: n.cred, wrap: try OwnerFactor.wrap(prf: n.prf, .init(tenant: tenant, person: person, cred: n.cred), factor: factor)))
        }
        unlocked = (factor, tenant, person, add)
        return factor
    }

    /// Another passkey (another ecosystem's) for the unlocked F; its credential id.
    @discardableResult
    public func addPasskey() async throws -> String {
        guard let u = unlocked else { throw OwnerFactorError(code: "locked", message: "Unlock with a passkey you already use first") }
        guard let add = u.add else { throw OwnerFactorError(code: "no_add", message: "This key source can't add passkeys") }
        let n = try await newPasskey()
        try await add(.init(cred: n.cred, wrap: try OwnerFactor.wrap(prf: n.prf, .init(tenant: u.tenant, person: u.person, cred: n.cred), factor: u.factor)))
        return n.cred
    }

    public func forget() { unlocked = nil }

    private func newPasskey() async throws -> (cred: String, prf: Data) {
        let r = try await passkeys.register(salt: OwnerFactor.salt)
        if let prf = r.prf { return (r.cred, prf) }
        // Some platforms answer the PRF only on a sign-in with the new passkey.
        let a = try await passkeys.assert(allow: [r.cred], salt: OwnerFactor.salt)
        return (a.cred, a.prf)
    }

    private static func random32() -> Data {
        var d = Data(count: 32)
        let status = d.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
        precondition(status == errSecSuccess, "SecRandomCopyBytes failed")
        return d
    }
}

/// The platform's passkeys (ASAuthorizationPlatformPublicKeyCredentialProvider) with the PRF extension.
@available(iOS 18.0, macOS 15.0, *)
public struct PlatformPasskeys: PasskeyPRF {
    public let rpId: String
    public let userName: String
    public init(rpId: String, userName: String = "Your key") { self.rpId = rpId; self.userName = userName }

    public func assert(allow: [String], salt: Data) async throws -> (cred: String, prf: Data) {
        let (rpId, ids) = (rpId, allow.compactMap(OwnerFactor.fromB64url))
        let auth = try await Self.perform { () -> ASAuthorizationRequest in
            let r = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: rpId).createCredentialAssertionRequest(challenge: Self.challenge())
            r.allowedCredentials = ids.map { ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: $0) }
            r.userVerificationPreference = .required
            r.prf = .inputValues(.init(saltInput1: salt))
            return r
        }
        guard let a = auth.credential as? ASAuthorizationPlatformPublicKeyCredentialAssertion, let first = a.prf?.first else {
            throw OwnerFactorError(code: "prf_unsupported", message: "This passkey can't hold your key here (no PRF support)")
        }
        return (OwnerFactor.b64url(a.credentialID), first.withUnsafeBytes { Data($0) })
    }

    public func register(salt: Data) async throws -> (cred: String, prf: Data?) {
        let (rpId, userName) = (rpId, userName)
        let auth = try await Self.perform { () -> ASAuthorizationRequest in
            var uid = Data(count: 16)
            _ = uid.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 16, $0.baseAddress!) }
            let r = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: rpId)
                .createCredentialRegistrationRequest(challenge: Self.challenge(), name: userName, userID: uid)
            r.userVerificationPreference = .required
            r.prf = .inputValues(.init(saltInput1: salt))
            return r
        }
        guard let c = auth.credential as? ASAuthorizationPlatformPublicKeyCredentialRegistration else {
            throw OwnerFactorError(code: "prf_unsupported", message: "No passkey was made")
        }
        if c.prf?.isSupported == false { throw OwnerFactorError(code: "prf_unsupported", message: "This passkey can't hold your key here (no PRF support)") }
        return (OwnerFactor.b64url(c.credentialID), c.prf?.first.map { $0.withUnsafeBytes { Data($0) } })
    }

    private static func challenge() -> Data {
        var d = Data(count: 32)
        _ = d.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
        return d
    }

    @MainActor
    private static func perform(_ make: @MainActor () -> ASAuthorizationRequest) async throws -> ASAuthorization {
        let controller = ASAuthorizationController(authorizationRequests: [make()])
        let delegate = Delegate()
        controller.delegate = delegate
        controller.presentationContextProvider = delegate
        return try await withCheckedThrowingContinuation { cont in
            delegate.done = { cont.resume(with: $0) }
            delegate.retain = (controller, delegate)
            controller.performRequests()
        }
    }

    private final class Delegate: NSObject, ASAuthorizationControllerDelegate, ASAuthorizationControllerPresentationContextProviding {
        var done: ((Result<ASAuthorization, Error>) -> Void)?
        var retain: (ASAuthorizationController, Delegate)?
        func authorizationController(controller: ASAuthorizationController, didCompleteWithAuthorization authorization: ASAuthorization) {
            done?(.success(authorization)); done = nil; retain = nil
        }
        func authorizationController(controller: ASAuthorizationController, didCompleteWithError error: Error) {
            let e: Error = (error as? ASAuthorizationError)?.code == .canceled
                ? OwnerFactorError(code: "passkey_cancelled", message: "The passkey was not used") : error
            done?(.failure(e)); done = nil; retain = nil
        }
        func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
            #if canImport(UIKit)
            let windows = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.flatMap(\.windows)
            return windows.first(where: \.isKeyWindow) ?? windows.first ?? ASPresentationAnchor()
            #else
            return NSApplication.shared.keyWindow ?? ASPresentationAnchor()
            #endif
        }
    }
}
