// CognitoSignIn.swift -- a consumer's Cognito hosted UI on iOS: authorization
// code + PKCE; the app opens authorizeURL() in ASWebAuthenticationSession and
// passes the callback to finish(callback:). The consumer server's requireAuth
// takes the access token as a Bearer token. The iOS twin of sdk-android's
// CognitoSignIn.
//
// Tokens are kept in this device's Keychain (never synced); signOut() and the
// panic wipe delete them.

import CryptoKit
import Foundation
import Observation
import Security

/// One consumer's hosted UI: the pool's domain and public app client.
public struct CognitoConfig: Sendable {
    public let domain: String
    public let clientId: String
    public let redirectURI: String
    public let scopes: String
    /// The Keychain service the tokens are kept under.
    public let keychainService: String

    public init(domain: String, clientId: String, redirectURI: String, scopes: String = "openid email", keychainService: String) {
        self.domain = domain; self.clientId = clientId; self.redirectURI = redirectURI
        self.scopes = scopes; self.keychainService = keychainService
    }

    /// The URL scheme of redirectURI, for ASWebAuthenticationSession.
    public var callbackScheme: String { URL(string: redirectURI)?.scheme ?? "" }
}

public enum CognitoError: Error, LocalizedError {
    case notConfigured, stateMismatch, noCode, token(String), signedOut

    public var errorDescription: String? {
        switch self {
        case .notConfigured: "Sign-in isn't configured in this build."
        case .stateMismatch, .noCode: "Sign-in didn't finish. Try again."
        case .token(let detail): "Sign-in failed (\(detail))."
        case .signedOut: "Sign in first."
        }
    }
}

@Observable
public final class CognitoSignIn: @unchecked Sendable {
    public let config: CognitoConfig
    public private(set) var isSignedIn = false
    private var tokens: Tokens?
    private var pending: (verifier: String, state: String)?

    private struct Tokens: Codable {
        var accessToken: String
        var idToken: String?
        var refreshToken: String?
        var expiresAt: Date
    }

    public init(config: CognitoConfig) {
        self.config = config
        tokens = Self.loadTokens(config.keychainService)
        isSignedIn = tokens != nil
    }

    /// The hosted UI URL to open; pass the callback URL it returns to `finish(callback:)`.
    public func authorizeURL() throws -> URL {
        guard !config.clientId.isEmpty, !config.domain.isEmpty else { throw CognitoError.notConfigured }
        let verifier = Self.randomURLSafe(32)
        let challenge = Data(SHA256.hash(data: Data(verifier.utf8))).base64URLEncodedString()
        let state = Self.randomURLSafe(16)
        pending = (verifier, state)
        var c = URLComponents(string: "https://\(config.domain)/oauth2/authorize")!
        c.queryItems = [
            .init(name: "response_type", value: "code"),
            .init(name: "client_id", value: config.clientId),
            .init(name: "redirect_uri", value: config.redirectURI),
            .init(name: "scope", value: config.scopes),
            .init(name: "state", value: state),
            .init(name: "code_challenge", value: challenge),
            .init(name: "code_challenge_method", value: "S256"),
        ]
        return c.url!
    }

    public func finish(callback: URL) async throws {
        let items = URLComponents(url: callback, resolvingAgainstBaseURL: false)?.queryItems ?? []
        guard let pending, items.first(where: { $0.name == "state" })?.value == pending.state else { throw CognitoError.stateMismatch }
        guard let code = items.first(where: { $0.name == "code" })?.value else { throw CognitoError.noCode }
        self.pending = nil
        try await exchange([
            "grant_type": "authorization_code", "client_id": config.clientId, "code": code,
            "redirect_uri": config.redirectURI, "code_verifier": pending.verifier,
        ])
    }

    /// A current access token, refreshed if it is about to expire.
    public func accessToken() async throws -> String {
        guard let tokens else { throw CognitoError.signedOut }
        if tokens.expiresAt.timeIntervalSinceNow > 60 { return tokens.accessToken }
        guard let refresh = tokens.refreshToken else { signOut(); throw CognitoError.signedOut }
        do {
            try await exchange(["grant_type": "refresh_token", "client_id": config.clientId, "refresh_token": refresh])
        } catch {
            signOut()
            throw CognitoError.signedOut
        }
        return self.tokens!.accessToken
    }

    /// A current OIDC ID token (aud = this app client), refreshed with the access token. The
    /// enclave takes it, never the access token, as proof of the account at device enrollment.
    public func idToken() async throws -> String {
        _ = try await accessToken()
        guard let id = tokens?.idToken else { throw CognitoError.signedOut }
        return id
    }

    public func authHeaders() async throws -> [String: String] {
        ["Authorization": "Bearer \(try await accessToken())"]
    }

    public func signOut() {
        tokens = nil
        isSignedIn = false
        Self.deleteTokens(config.keychainService)
    }

    // MARK: Token endpoint

    private func exchange(_ form: [String: String]) async throws {
        var request = URLRequest(url: URL(string: "https://\(config.domain)/oauth2/token")!)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        var body = URLComponents()
        body.queryItems = form.map { URLQueryItem(name: $0.key, value: $0.value) }
        request.httpBody = Data((body.percentEncodedQuery ?? "").replacingOccurrences(of: "+", with: "%2B").utf8)
        let (data, response) = try await URLSession.shared.data(for: request)
        let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
        guard (response as? HTTPURLResponse)?.statusCode == 200, let access = json["access_token"] as? String else {
            throw CognitoError.token(json["error"] as? String ?? "HTTP \((response as? HTTPURLResponse)?.statusCode ?? 0)")
        }
        let expiresIn = json["expires_in"] as? Double ?? 3600
        let next = Tokens(accessToken: access, idToken: json["id_token"] as? String ?? tokens?.idToken, refreshToken: json["refresh_token"] as? String ?? tokens?.refreshToken,
                          expiresAt: Date().addingTimeInterval(expiresIn))
        tokens = next
        isSignedIn = true
        Self.saveTokens(next, config.keychainService)
    }

    // MARK: Keychain

    private static func saveTokens(_ tokens: Tokens, _ service: String) {
        guard let data = try? JSONEncoder().encode(tokens) else { return }
        deleteTokens(service)
        SecItemAdd([kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: "tokens",
                    kSecValueData: data, kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly] as CFDictionary, nil)
    }

    private static func loadTokens(_ service: String) -> Tokens? {
        var item: CFTypeRef?
        guard SecItemCopyMatching([kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: "tokens",
                                   kSecReturnData: true, kSecMatchLimit: kSecMatchLimitOne] as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data else { return nil }
        return try? JSONDecoder().decode(Tokens.self, from: data)
    }

    /// Deletes the tokens kept under `service` (the panic wipe calls this).
    public static func deleteTokens(_ service: String) {
        SecItemDelete([kSecClass: kSecClassGenericPassword, kSecAttrService: service] as CFDictionary)
    }

    private static func randomURLSafe(_ count: Int) -> String {
        var bytes = [UInt8](repeating: 0, count: count)
        _ = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        return Data(bytes).base64URLEncodedString()
    }
}
