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

/// Vectors shared with the servers' Node gateways (Populist node/ohttp.cjs, idv-enclave ohttp.cjs).
final class ObliviousHTTPVectorTests: XCTestCase {
    private func hex(_ s: String) -> Data { Data(hexString: s)! }

    func testTheRFC9458ResponseOpens() throws {
        // RFC 9458 Appendix A: exported secret, enc, and the Encapsulated Response.
        let opened = try ObliviousHTTP.openResponse(hex("c789e7151fcba46158ca84b04464910d86f9013e404feea014e7be4a441f234f857fbd"),
                                                    enc: hex("4b28f881333e7c164ffc499ad9796f877f4e1051ee6d31bad19dec96c208b472"),
                                                    secret: SymmetricKey(data: hex("62d87a6ba569ee81014c2641f52bea36")))
        XCTAssertEqual(opened, hex("0140c8"))
        XCTAssertEqual(try BinaryHTTP.response(opened).status, 200, "a response may end after its status")
    }

    func testARequestSealedByTheNodeGatewayCodeOpensWithThisFraming() throws {
        // Sealed by node/ohttp.cjs with a throwaway key: both sides agree on the
        // header, the info string, and the Binary HTTP bytes.
        let key = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: hex("b8dede03757cb0045bd1c77131ca31630c96abaa1f9f7f19d6af80b7351a1e48"))
        let sealed = hex("09002000010001186b2a4708633762e4f48ac4c7be39a3f88f09c2c17c2e990afd831b7d9d2a48dc1dfc666720a247e69a80cb560a8eaaef32ce901bd4768dab38fdd2a0a38a598605dbb6bb8fba58a6aa71c4c6bfb686070142b4ce94231f836b7d90c40092a8c0e816702d1068bf9cde78f2f069db565149fa")
        var recipient = try HPKE.Recipient(privateKey: key, ciphersuite: .init(kem: .Curve25519_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .AES_GCM_128),
                                           info: Data("message/bhttp request".utf8) + Data([0]) + sealed.prefix(7),
                                           encapsulatedKey: sealed.subdata(in: 7..<39))
        XCTAssertEqual(try recipient.open(sealed.dropFirst(39)),
                       BinaryHTTP.request(method: "GET", authority: "vote.thumbprint.us", path: "/api/x?y=1",
                                          headers: [("Authorization", "Bearer t")], body: Data()))
    }

    func testASealOpensAndAForgedResponseFails() throws {
        let key = Curve25519.KeyAgreement.PrivateKey()
        let config = Data([0x02, 0x00, 0x20]) + key.publicKey.rawRepresentation + Data([0x00, 0x04, 0x00, 0x01, 0x00, 0x01])
        let sealed = try ObliviousHTTP.seal(Data("hello".utf8), config: config)
        XCTAssertEqual(sealed.body.prefix(7), Data([0x02, 0x00, 0x20, 0x00, 0x01, 0x00, 0x01]))
        var recipient = try HPKE.Recipient(privateKey: key, ciphersuite: .init(kem: .Curve25519_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .AES_GCM_128),
                                           info: Data("message/bhttp request".utf8) + Data([0]) + sealed.body.prefix(7),
                                           encapsulatedKey: sealed.body.subdata(in: 7..<39))
        XCTAssertEqual(try recipient.open(sealed.body.dropFirst(39)), Data("hello".utf8))
        XCTAssertThrowsError(try sealed.open(Data(repeating: 0, count: 40)))
    }

    func testResponsesWithFieldsDecode() throws {
        // node/ohttp.cjs encodeResponse({status: 201, headers: [["content-type","application/json"]], body: "{}"})
        let response = try BinaryHTTP.response(hex("0140c91e0c636f6e74656e742d74797065106170706c69636174696f6e2f6a736f6e027b7d00"))
        XCTAssertEqual(response.status, 201)
        XCTAssertEqual(response.headers.first?.1, "application/json")
        XCTAssertEqual(response.body, Data("{}".utf8))
    }
}
