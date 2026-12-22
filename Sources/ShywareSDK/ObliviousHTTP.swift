//
//  ObliviousHTTP.swift
//  ShywareSDK
//
//  Oblivious HTTP (RFC 9458) with Binary HTTP messages (RFC 9292).
//
//  A deployment's edge proxy (for Populist, Cloudflare) terminates TLS and
//  can read whatever a client sends through it. Sealing each request
//  (method, path, headers, body) to the service's pinned HPKE key and
//  posting the sealed bytes to the service's /ohttp means the proxy relays
//  ciphertext only; the response comes back sealed with a key only that
//  request can derive. `EnclaveAttestationClient` uses this when the
//  deployment's shyconfig pins the attestation service's key configuration
//  (`identity.attestation_service_ohttp_key_config_hex`).
//
//  Suites, by the KEM a key configuration names:
//    X-Wing (MLKEM768-X25519, 0x647a), HKDF-SHA256, AES-256-GCM: post-quantum,
//      so a recording of today's traffic stays sealed against a future
//      quantum computer. iOS 26 / macOS 26 and later.
//    DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM: classical, every OS.
//  `preferredConfig` picks the first configuration of a preference-ordered
//  list (shyconfig `identity.attestation_service_ohttp_key_configs_hex`) that
//  this device can use.
//

import Foundation
import CryptoKit

public enum ObliviousHTTP {
    public enum Failure: Error { case badKeyConfig, malformedResponse }

    private static let requestLabel = Data("message/bhttp request".utf8)
    private static let responseLabel = Data("message/bhttp response".utf8)
    private static let nn = 12
    static let kemX25519: UInt16 = 0x0020, kemXWing: UInt16 = 0x647a
    static let aeadAES128GCM: UInt16 = 0x0001, aeadAES256GCM: UInt16 = 0x0002

    /// A key configuration this code can read (RFC 9458 §3).
    struct KeyConfig {
        let keyId: UInt8
        let kem: UInt16
        let aead: UInt16
        let publicKey: Data
        /// The AEAD key length, which also sizes the exported response secret.
        var nk: Int { aead == ObliviousHTTP.aeadAES256GCM ? 32 : 16 }
        var header: Data { Data([keyId, UInt8(kem >> 8), UInt8(kem & 0xff), 0x00, 0x01, UInt8(aead >> 8), UInt8(aead & 0xff)]) }
    }

    /// Reads `config`; nil if this device cannot seal to it.
    static func keyConfig(_ config: Data) -> KeyConfig? {
        let bytes = [UInt8](config)
        guard bytes.count >= 3 else { return nil }
        let kem = UInt16(bytes[1]) << 8 | UInt16(bytes[2])
        let publicKeyLength: Int, aead: UInt16
        switch kem {
        case kemX25519: publicKeyLength = 32; aead = aeadAES128GCM
        case kemXWing:
            guard #available(iOS 26.0, macOS 26.0, *) else { return nil }
            publicKeyLength = 1216; aead = aeadAES256GCM
        default: return nil
        }
        let listAt = 3 + publicKeyLength
        guard bytes.count >= listAt + 2 else { return nil }
        let listLength = Int(bytes[listAt]) << 8 | Int(bytes[listAt + 1])
        guard listLength % 4 == 0, bytes.count == listAt + 2 + listLength else { return nil }
        let pairs = stride(from: listAt + 2, to: bytes.count, by: 4).map {
            (UInt16(bytes[$0]) << 8 | UInt16(bytes[$0 + 1]), UInt16(bytes[$0 + 2]) << 8 | UInt16(bytes[$0 + 3]))
        }
        guard pairs.contains(where: { $0 == (0x0001, aead) }) else { return nil }
        return KeyConfig(keyId: bytes[0], kem: kem, aead: aead, publicKey: Data(bytes[3..<listAt]))
    }

    /// The first of `configs` (most preferred first) this device can seal to.
    public static func preferredConfig(_ configs: [Data]) -> Data? {
        configs.first { keyConfig($0) != nil }
    }

    /// A sealed request, and how to open its response.
    public struct Sealed: Sendable {
        public let body: Data
        let enc: Data
        let secret: SymmetricKey
        let nk: Int

        public func open(_ response: Data) throws -> Data {
            try ObliviousHTTP.openResponse(response, enc: enc, secret: secret, nk: nk)
        }
    }

    /// Seals a Binary HTTP request to a key configuration (RFC 9458 §3):
    /// key ID, KEM, public key, then the KDF/AEAD list.
    public static func seal(_ request: Data, config: Data) throws -> Sealed {
        guard let key = keyConfig(config) else { throw Failure.badKeyConfig }
        let info = requestLabel + Data([0]) + key.header
        var sender: HPKE.Sender
        if key.kem == kemXWing, #available(iOS 26.0, macOS 26.0, *) {
            let publicKey = try XWingMLKEM768X25519.PublicKey(key.publicKey, kem: .XWingMLKEM768X25519)
            sender = try HPKE.Sender(recipientKey: publicKey, ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256, info: info)
        } else {
            let publicKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: key.publicKey)
            sender = try HPKE.Sender(recipientKey: publicKey, ciphersuite: .init(kem: .Curve25519_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .AES_GCM_128), info: info)
        }
        let ciphertext = try sender.seal(request)
        let secret = try sender.exportSecret(context: responseLabel, outputByteCount: key.nk)
        return Sealed(body: key.header + sender.encapsulatedKey + ciphertext, enc: sender.encapsulatedKey, secret: secret, nk: key.nk)
    }

    /// RFC 9458 §4.4: key and nonce from the exported secret, `enc`, and the response nonce.
    static func openResponse(_ response: Data, enc: Data, secret: SymmetricKey, nk: Int = 16) throws -> Data {
        let nonceLength = max(nn, nk)
        guard response.count >= nonceLength + 16 else { throw Failure.malformedResponse }
        let responseNonce = response.prefix(nonceLength)
        let prk = HKDF<SHA256>.extract(inputKeyMaterial: secret, salt: enc + responseNonce)
        let key = HKDF<SHA256>.expand(pseudoRandomKey: prk, info: Data("key".utf8), outputByteCount: nk)
        let nonce = HKDF<SHA256>.expand(pseudoRandomKey: prk, info: Data("nonce".utf8), outputByteCount: nn)
        let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce.withUnsafeBytes { Data($0) }),
                                        ciphertext: response.dropFirst(nonceLength).dropLast(16),
                                        tag: response.suffix(16))
        return try AES.GCM.open(box, using: key)
    }

    /// Sends `request` sealed to `config` through `gateway` on `session`, and
    /// returns the inner response as if the request had gone directly. A
    /// gateway that does not answer 200 is an error, never a plain retry.
    public static func send(_ request: URLRequest, config: Data, gateway: URL, session: URLSession) async throws -> (Data, HTTPURLResponse) {
        guard let url = request.url else { throw URLError(.badURL) }
        let path = url.path(percentEncoded: true).isEmpty ? "/" : url.path(percentEncoded: true)
        let target = path + (url.query(percentEncoded: true).map { "?\($0)" } ?? "")
        let message = BinaryHTTP.request(method: request.httpMethod ?? "GET", authority: url.host ?? "", path: target,
                                         headers: (request.allHTTPHeaderFields ?? [:]).map { ($0.key, $0.value) },
                                         body: try body(of: request))
        let sealed = try seal(message, config: config)
        var outer = URLRequest(url: gateway)
        outer.httpMethod = "POST"
        outer.timeoutInterval = request.timeoutInterval
        outer.setValue("message/ohttp-req", forHTTPHeaderField: "Content-Type")
        outer.httpBody = sealed.body
        let (data, response) = try await session.data(for: outer)
        guard let relayed = response as? HTTPURLResponse, relayed.statusCode == 200 else {
            throw URLError(.badServerResponse)
        }
        let inner = try BinaryHTTP.response(try sealed.open(data))
        let fields = Dictionary(inner.headers, uniquingKeysWith: { first, _ in first })
        guard let innerResponse = HTTPURLResponse(url: url, statusCode: inner.status, httpVersion: "HTTP/1.1", headerFields: fields) else {
            throw URLError(.badServerResponse)
        }
        return (inner.body, innerResponse)
    }

    /// URLSession hands protocols the body as a stream.
    private static func body(of request: URLRequest) throws -> Data {
        if let body = request.httpBody { return body }
        guard let stream = request.httpBodyStream else { return Data() }
        stream.open()
        defer { stream.close() }
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        while stream.hasBytesAvailable {
            let read = stream.read(&buffer, maxLength: buffer.count)
            if read < 0 { throw stream.streamError ?? URLError(.cannotDecodeContentData) }
            if read == 0 { break }
            data.append(buffer, count: read)
        }
        return data
    }
}

/// Binary HTTP (RFC 9292), known-length form.
public enum BinaryHTTP {
    public struct Response {
        public let status: Int
        public let headers: [(String, String)]
        public let body: Data
    }
    public enum Failure: Error { case truncated, notAResponse }

    public static func varint(_ value: Int) -> Data {
        switch value {
        case ..<0x40: return Data([UInt8(value)])
        case ..<0x4000: return Data([0x40 | UInt8(value >> 8), UInt8(value & 0xff)])
        case ..<0x4000_0000: return withUnsafeBytes(of: (UInt32(value) | 0x8000_0000).bigEndian) { Data($0) }
        default: return withUnsafeBytes(of: (UInt64(value) | 0xC000_0000_0000_0000).bigEndian) { Data($0) }
        }
    }

    private static func lengthPrefixed(_ data: Data) -> Data { varint(data.count) + data }

    private static func fields(_ headers: [(String, String)]) -> Data {
        lengthPrefixed(headers.reduce(into: Data()) { section, field in
            section += lengthPrefixed(Data(field.0.lowercased().utf8)) + lengthPrefixed(Data(field.1.utf8))
        })
    }

    public static func request(method: String, scheme: String = "https", authority: String, path: String,
                               headers: [(String, String)], body: Data) -> Data {
        varint(0) + lengthPrefixed(Data(method.utf8)) + lengthPrefixed(Data(scheme.utf8)) + lengthPrefixed(Data(authority.utf8))
            + lengthPrefixed(Data(path.utf8)) + fields(headers) + lengthPrefixed(body) + varint(0)
    }

    public static func response(_ data: Data) throws -> Response {
        var reader = Reader(data: data)
        guard try reader.varint() == 1 else { throw Failure.notAResponse }
        var status = try reader.varint()
        while (100..<200).contains(status) { _ = try reader.bytes(); status = try reader.varint() }
        // RFC 9292 §3.8: a message may end early; missing sections are empty.
        var headers: [(String, String)] = []
        if !reader.done {
            var section = Reader(data: try reader.bytes())
            while !section.done {
                headers.append((String(decoding: try section.bytes(), as: UTF8.self), String(decoding: try section.bytes(), as: UTF8.self)))
            }
        }
        let body = reader.done ? Data() : try reader.bytes()
        return Response(status: status, headers: headers, body: body)
    }

    private struct Reader {
        let data: Data
        var at: Int
        init(data: Data) { self.data = Data(data); at = 0 }
        var done: Bool { at >= data.count }
        mutating func varint() throws -> Int {
            guard at < data.count else { throw Failure.truncated }
            let length = 1 << (data[at] >> 6)
            guard at + length <= data.count else { throw Failure.truncated }
            var value = UInt64(data[at] & 0x3f)
            for i in 1..<length { value = (value << 8) | UInt64(data[at + i]) }
            at += length
            return Int(value)
        }
        mutating func bytes() throws -> Data {
            let count = try varint()
            guard at + count <= data.count else { throw Failure.truncated }
            defer { at += count }
            return data.subdata(in: at ..< at + count)
        }
    }
}
