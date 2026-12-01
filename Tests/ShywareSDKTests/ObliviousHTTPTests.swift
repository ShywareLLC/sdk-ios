import XCTest
import CryptoKit
@testable import ShywareSDK

/// A stand-in gateway (RFC 9458 §4.3–4.4): opens the sealed request with the
/// private key, records what the relay and the service each saw, and seals
/// a JSON answer naming the inner request.
final class StubGateway: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var privateKey = Curve25519.KeyAgreement.PrivateKey()
    nonisolated(unsafe) static var outerBodies: [Data] = []
    nonisolated(unsafe) static var outerURLs: [URL] = []

    static var config: Data {
        Data([0x01, 0x00, 0x20]) + privateKey.publicKey.rawRepresentation + Data([0x00, 0x04, 0x00, 0x01, 0x00, 0x01])
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}

    override func startLoading() {
        do {
            let body = try Self.read(request)
            Self.outerBodies.append(body)
            Self.outerURLs.append(request.url!)
            let header = body.prefix(7), enc = body.subdata(in: 7..<39), ciphertext = body.subdata(in: 39..<body.count)
            let suite = HPKE.Ciphersuite(kem: .Curve25519_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .AES_GCM_128)
            var recipient = try HPKE.Recipient(privateKey: Self.privateKey, ciphersuite: suite,
                                               info: Data("message/bhttp request".utf8) + Data([0]) + header, encapsulatedKey: enc)
            let inner = try recipient.open(ciphertext)
            let secret = try recipient.exportSecret(context: Data("message/bhttp response".utf8), outputByteCount: 16)
            // The inner request's path and body, echoed back as JSON.
            let fields = try Self.requestFields(inner)
            let answer = try JSONSerialization.data(withJSONObject: ["path": fields.path, "body": String(decoding: fields.body, as: UTF8.self)])
            let response = BinaryHTTP.varint(1) + BinaryHTTP.varint(200) + BinaryHTTP.varint(0) + BinaryHTTP.varint(answer.count) + answer
            let nonce = Data((0..<16).map { _ in UInt8.random(in: 0...255) })
            let prk = HKDF<SHA256>.extract(inputKeyMaterial: secret, salt: enc + nonce)
            let key = HKDF<SHA256>.expand(pseudoRandomKey: prk, info: Data("key".utf8), outputByteCount: 16)
            let iv = HKDF<SHA256>.expand(pseudoRandomKey: prk, info: Data("nonce".utf8), outputByteCount: 12)
            let box = try AES.GCM.seal(response, using: key, nonce: AES.GCM.Nonce(data: iv.withUnsafeBytes { Data($0) }))
            client?.urlProtocol(self, didReceive: HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!,
                                cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: nonce + box.ciphertext + box.tag)
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    static func read(_ request: URLRequest) throws -> Data {
        if let body = request.httpBody { return body }
        guard let stream = request.httpBodyStream else { return Data() }
        stream.open(); defer { stream.close() }
        var data = Data(), buffer = [UInt8](repeating: 0, count: 4096)
        while stream.hasBytesAvailable { let n = stream.read(&buffer, maxLength: buffer.count); if n <= 0 { break }; data.append(buffer, count: n) }
        return data
    }

    /// Path and body of a known-length Binary HTTP request.
    static func requestFields(_ message: Data) throws -> (path: String, body: Data) {
        var at = 0
        func varint() -> Int {
            let length = 1 << (message[at] >> 6); var value = Int(message[at] & 0x3f)
            for i in 1..<length { value = (value << 8) | Int(message[at + i]) }
            at += length; return value
        }
        func bytes() -> Data { let n = varint(); defer { at += n }; return message.subdata(in: at..<at + n) }
        _ = varint(); _ = bytes(); _ = bytes(); _ = bytes()
        let path = String(decoding: bytes(), as: UTF8.self)
        _ = bytes()
        return (path, bytes())
    }
}

final class ObliviousHTTPTests: XCTestCase {
    func testTheRelaySeesOnlyCiphertextAndTheAnswerComesBackOpened() async throws {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [StubGateway.self]
        let session = URLSession(configuration: configuration)
        var request = URLRequest(url: URL(string: "https://attest.example/attest")!)
        request.httpMethod = "POST"
        request.httpBody = Data(#"{"session_id":"secret-session"}"#.utf8)
        StubGateway.outerBodies = []; StubGateway.outerURLs = []

        let (data, response) = try await ObliviousHTTP.send(request, config: StubGateway.config,
                                                            gateway: URL(string: "https://attest.example/ohttp")!, session: session)
        XCTAssertEqual(response.statusCode, 200)
        XCTAssertEqual(response.url?.path, "/attest")
        let answer = try JSONSerialization.jsonObject(with: data) as? [String: String]
        XCTAssertEqual(answer?["path"], "/attest")
        XCTAssertEqual(answer?["body"], #"{"session_id":"secret-session"}"#)
        XCTAssertEqual(StubGateway.outerURLs.map(\.path), ["/ohttp"])
        let outer = String(decoding: StubGateway.outerBodies[0], as: UTF8.self)
        XCTAssertFalse(outer.contains("secret-session") || outer.contains("/attest"))
    }

    func testAMalformedPinFailsTheCallInsteadOfSendingItPlain() async {
        let client = EnclaveAttestationClient(baseURL: "https://attest.invalid", ohttpKeyConfigHex: "not hex")
        do {
            _ = try await client.participationStamp(userId: "u", deviceId: "d", secretHex: String(repeating: "00", count: 32),
                                                    identityKeyHex: String(repeating: "00", count: 32), pollId: "p")
            XCTFail("expected a key-config failure")
        } catch ObliviousHTTP.Failure.badKeyConfig {
        } catch {
            XCTFail("expected badKeyConfig, got \(error)")
        }
    }

    func testTheShyconfigFieldDecodes() throws {
        let json = #"{"provider":"didit","mode":"stable_person_id","kyc_required":true,"attestation_service_ohttp_key_config_hex":"0100"}"#
        let identity = try JSONDecoder().decode(IdentityConfig.self, from: Data(json.utf8))
        XCTAssertEqual(identity.attestationServiceOHTTPKeyConfigHex, "0100")
    }
}
