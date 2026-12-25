import Foundation
import JavaScriptCore
import Security

/// ML-DSA-65 below iOS/macOS 26, where CryptoKit has no MLDSA65: the same
/// @noble/post-quantum code the web SDK signs with (Resources/mldsa,
/// built by scripts/mldsa-js/build.sh), run in JavaScriptCore, which every
/// iOS version ships. No web view and no network: one JSContext, one bundled
/// file. Randomness for hedged signing comes from SecRandomCopyBytes.
///
/// The seed is the private key here too (as with CryptoKit's seed
/// representation): it is handed to the engine per call and not kept there.
final class MLDSAJavaScript {
    static let shared = MLDSAJavaScript()

    enum Failure: Error { case unavailable, engine(String) }

    private let lock = NSLock()
    private let context: JSContext?
    private let api: JSValue?
    private let kemAPI: JSValue?

    private init() {
        guard let url = Bundle.module.url(forResource: "noble-mldsa65", withExtension: "js", subdirectory: "mldsa"),
              let source = try? String(contentsOf: url, encoding: .utf8),
              let context = JSContext() else {
            self.context = nil; self.api = nil; self.kemAPI = nil; return
        }
        // crypto.getRandomValues, which noble asks for, from the system CSPRNG.
        let randomHex: @convention(block) (Int) -> String = { count in
            guard count > 0, count <= 65536 else { return "" }
            var bytes = [UInt8](repeating: 0, count: count)
            guard SecRandomCopyBytes(kSecRandomDefault, count, &bytes) == errSecSuccess else { return "" }
            return bytes.map { String(format: "%02x", $0) }.joined()
        }
        context.setObject(randomHex, forKeyedSubscript: "__shywareRandomHex" as NSString)
        context.evaluateScript("""
            globalThis.crypto = { getRandomValues(a) {
              const h = __shywareRandomHex(a.length);
              if (h.length !== a.length * 2) throw new Error("no system randomness");
              for (let i = 0; i < a.length; i++) a[i] = parseInt(h.substr(i * 2, 2), 16);
              return a;
            } };
            """)
        context.evaluateScript(source, withSourceURL: url)
        let api = context.objectForKeyedSubscript("ShywareMLDSA65")
        let kemAPI = context.objectForKeyedSubscript("ShywareMLKEM768")
        self.context = context
        self.api = (api?.isObject ?? false) ? api : nil
        self.kemAPI = (kemAPI?.isObject ?? false) ? kemAPI : nil
    }

    func publicKey(seed: Data) throws -> Data { try Self.bytes(call("publicKey", [Self.hex(seed)])) }

    func signature(seed: Data, message: Data) throws -> Data {
        try Self.bytes(call("sign", [Self.hex(seed), Self.hex(message)]))
    }

    func isValidSignature(_ signature: Data, for message: Data, publicKey: Data) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard let api, let context else { return false }
        context.exception = nil
        let ok = api.invokeMethod("verify", withArguments: [Self.hex(publicKey), Self.hex(message), Self.hex(signature)])
        return context.exception == nil && (ok?.isBoolean ?? false) && ok!.toBool()
    }

    // ML-KEM-768 below 26 (NoteKeys): a key is its 64-byte seed.
    func kemPublicKey(seed: Data) throws -> Data { try Self.bytes(call("publicKey", [Self.hex(seed)], kem: true)) }

    func kemEncapsulate(publicKey: Data) throws -> (cipherText: Data, sharedSecret: Data) {
        let parts = try call("encapsulate", [Self.hex(publicKey)], kem: true).split(separator: ":").map(String.init)
        guard parts.count == 2 else { throw Failure.engine("bad encapsulation") }
        return (try Self.bytes(parts[0]), try Self.bytes(parts[1]))
    }

    func kemDecapsulate(seed: Data, cipherText: Data) throws -> Data {
        try Self.bytes(call("decapsulate", [Self.hex(seed), Self.hex(cipherText)], kem: true))
    }

    private func call(_ method: String, _ arguments: [String], kem: Bool = false) throws -> String {
        lock.lock(); defer { lock.unlock() }
        guard let api = kem ? kemAPI : api, let context else { throw Failure.unavailable }
        context.exception = nil
        let result = api.invokeMethod(method, withArguments: arguments)
        if let exception = context.exception { throw Failure.engine(exception.toString() ?? "error") }
        guard let result, result.isString, let text = result.toString() else { throw Failure.engine("no result") }
        return text
    }

    private static func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }

    private static func bytes(_ hex: String) throws -> Data {
        guard hex.count % 2 == 0 else { throw Failure.engine("odd hex") }
        var out = Data(capacity: hex.count / 2)
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index..<next], radix: 16) else { throw Failure.engine("bad hex") }
            out.append(byte)
            index = next
        }
        return out
    }
}
