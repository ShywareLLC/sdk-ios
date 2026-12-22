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
        let json = #"{"provider":"didit","mode":"stable_person_id","kyc_required":true,"attestation_service_ohttp_key_config_hex":"0100","attestation_service_ohttp_key_configs_hex":["02","01"]}"#
        let identity = try JSONDecoder().decode(IdentityConfig.self, from: Data(json.utf8))
        XCTAssertEqual(identity.attestationServiceOHTTPKeyConfigHex, "0100")
        XCTAssertEqual(identity.attestationServiceOHTTPKeyConfigsHex, ["02", "01"])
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

/// X-Wing (MLKEM768-X25519) with AES-256-GCM, against the enclave's gateway code (idv-enclave ohttp.cjs).
@available(iOS 26.0, macOS 26.0, *)
final class ObliviousHTTPXWingTests: XCTestCase {
    private func hex(_ s: String) -> Data { Data(hexString: s)! }
    private let label = Data("message/bhttp request".utf8)

    // Generated by idv-enclave ohttp.cjs: deriveGatewayKeys over a fixed Ed25519
    // seed, encapsulate(), and the gateway's seal() with a fixed response nonce.
    private lazy var sk = hex("2d1a58c255593603ddabe233d04ac063bd0c695ea9348cdb0c8127edbf626886")
    private lazy var config = hex("02647aa051baf5298645b473a516758f310d6838b18984146fc06bb64b1c748664b5050a07461b7973324a831a6463ac0eaa15d0952491e999a9f70f1c82929f972cafdc63bbf218de5c56c68bbc20b99d3e33cff1122268f4c28545967ab31ccbc74b5a073b4d473b02cb965b3264cbb3be20d532aa39484714cfed58110ecabf5937555831b921d166960b3883e4b250a00d78d5bc7b58c09c3c780e57884f5b311e5976dd1053149856e96a1995e01485826f901b49a352443e3972f9b4b510ba1f0a6ca57f678f59e5b1a7141816526f35b47c8e5b1af5ec6047d97cf14409c6d90cd507c1f378acfe491b21055b0d517ac6343962053da1b6b286306377764ea2953072d978103a5aae0a4d42367398b35b041500856cc46ba055a402169f2a83a2cac9b4b69ffc19bc6213b2de0b1f6bca9f31b011a808b32ca659f6722aac61713bd8118df43ee62b98ae43702d025dc0f69b9a318bcb85728889a4fe730238fcc7e87cc3964c78be731b46b68ca025838adc5533a2062c52b912d02e746b094685c5d395453354aae7604010f51f53d5a5ac241babfa07aedb32aa4670381acdb5b46b058a4eea81bc580c7eddb983cbe26800467d63b097139613d7049c790a842028606e304584805e1cb589cd1c2ee785cea4e1aeebf26cf948187db0b0d7b8c054930b70e8037c386f9ab9223c090aba387edbc43f47eac34587aa5c95a56240258ec2b6fd262305b98c6ab23e1335baed594ad759ab2d662a7e926d451b162a47259906b2a0a526a0e32b53146839f42042ec138692361646aeb9886269c8985c7222ef387f2a048918c3b64f2c6ec3d3695f436a576240908794ae05b8927b313fd79dac14b31300471d601bda76791ef74f988618c7a78eb133c9739921d3662921d94d24117ead754b802a8e5673857c060767441d1b25a5847c81fd5c0024915639395829073cf6172fbbc343c5e52fc0673851a3516855840e5cc50d80af1b18838ad4865bd4071cb00ffaba74dae8bf928b09ed3101b2c9ba88581eb9072b7efc93a7370238f01e32bb68a9f9112b052ef30b6e83a28ee31344ae8490e20a98a29b846c1b7b8d0865cbaa322120a67b7c291c764cb1ba6837dc0b4647b6b3221608f07a8dbb8e8e7b29e099bfc81373137a4d8d889a5dc7b518099cd767543f2828bc3c3be2983d70a22f53a5c240990a4861155f2945ae82b05de3348d039a5127cfa810cdfb560db5428942bc1ff7c9aba3052feab1197e568b0889a03b338102030b74c38b3a881e4936ad630612b7a84071297467e164183a2494233075d2b8a11c1601264a13338328bb844d5c4b7b13c619684c7ff19cc8a673e382adc71065fd9003afa39680dbbf39a0b9719a1ba686c62bc5a10f075f875101a3f306232c381d387cf08045c7a35453ec3b9a2a7bfc7a07182a4b69d33488d22120a2c0b8b37928776a8c7cc1912625d92838ccc556d5d368c6270e2b1085f511ca23c49a35596d3ca874911aab02bb191e7cb80f38b22d0c64c5a16ef9a301f77c8eecf44941839e34441435711fad069ca9164056eacbd5986c8f767b33c798cf4250efa0113231c5ae10214b0c05f593793bc5aee1d4b5a4e863b0daae87c3d8860531190512b309389abecb912adb35936f25e51dff4df7af991abceb1e2fb006097c73499f1b8ac5dc1e2029baeb168a7c9c4ee452bff6fd11000400010002")
    private lazy var sealed = hex("02647a00010002e5ad6db9e16760870eb4bc63b0b8a6514b37f7f1cc73465961d36dd8c9dd7759c662f6d39362670a19b6b4abf85eb765387cc4ed956ede8d508c3b402fffd74cb20028de613b85d68b39c13b17ff71f52b588dd194354ecb156a9e03924b5c78ccb0a9b21076af383931450f63ed336f6f7ecb332e6b40fe8d2853ccec66ab6ce7b813bdea2a73e49e87fd78abfcd1f75093cdcc42452a88a1fddab652d627ffdb360c9ae613c9e8d9b7ac8a071cdfc1cb730e93a4ffe969fe2ff82e89c3039c61e7b2e4e48b1d6b8b54d06e4ab998cf21679ae82bd8038de0edea9a6ec62d55673b03e779218f8ffe590d2595f5e8f24b262c457a33d495ecb7029147ab4d51d1a9a40eb2687c744fca45f5a2b594ec25d2a095d5eb0c9f3edac4cfb004b82932a40081471e1d2cb3926cf7d88d666bd376880f2e5120039de25201e21a65a799b7485d48b5da72663c156f0c665126d3d6e74f9a5b948eda6e48dfd5578e4748d6d96347522ab0833ec1b0f250cf4735e3022fdf3b073f3784c1f9ec9f7c19b67c37ae6b60ee4329ee50ba025bb7f45afb188169ba73adc4b52ae0f1dea62c5aaa9008a6a4e1dfba916b5a9a479ba559d1efe8a6865a2f636415ace79e53b10e9114559549a50ea164e87c4530716b9871024a4922fce1606fc2bb1208f0c670b28c724607e5072c6d7370b2ecdb2b35f0fdc9fc018e0a7e2bac2183576cd7eba2ab94c1277ba965a0a9c34beb620234957fa0c787624f6bea6457c8e606e8010bf2a8941319b55acaa463cb504f0443ab17957351bc066f68872be7ba386a92d825d30814c3238e21344e3a51767b098ab7d7d048c9da1cfce980150e71882c4b3917a2a4a28e2099c92080465d158d7660f642a9e252f2a773c3c6634fec539bffb887b5d5528cd50a0aca89d07cdf8a0673d1a8cbe87097299b4c0bdf4929cf4f8094917d50e9ce17067dc1995012d7029840fb8b444192cbe94863db4c63cc0115ce036445c5acb0647d561d570dd08098e89413643dde3ad60676384d10ca8b073d867fcf3887c0859913d17e173397bd3bcc24a695d4d62f35f51159f4f0a451970e55b5075aa5f3399161f307e85585b5368518328cde4639d7e82ab14a6a61738160e3855824db8d973f56c269bc0fc2e7b999448392676a62740b38a6f3a64ff61f9b3f84b3f2b4350aca014f127617a8edd4fa80f8718933450ae01db26031ee69b2e9113938165bf9b954675b44c524c54de2f534099fca3aa30dc86837a30794c1a4cd6fdcc52849f98d5040a340f16861dbf87bd8019e0769362d244a38a20a7c06de90368e37b2875e90e3a70dcf08f529fd8f0f0327a51c4b9bc2fa65eabb5372b2e97796bc5dd03290df5bca462b5c223b91f7290ecd19f2fa2a15e61334a98135925d1aafa8366075598717bcb8a2882152ea8c8a544107e5b844f0c82e57affde9729bff2e9b139970d1e666743fa765ceb2170b887250652523bfb6bd0369bb65267630a57f0adff4c7b3b3738daa350df4909acd3dec6d76cdbd9f7f991ab1c0a3da6af9f3283fc97a2a2dbf6a711ab26f7a58f7517f0e75a3da9b5df27b09fa94a936de2df376fdef2d97e282376fcf03080c315933688c259bc6bb7d078609e60c36661bbfdc9d684df89d8cf76a993ba53d0ec63046392ad2590bd2b94387d65b635e054da6cfc6263e404d218bcedc")
    private lazy var request = hex("0004504f5354056874747073146174746573742e7468756d627072696e742e7573072f6174746573741e0c636f6e74656e742d74797065106170706c69636174696f6e2f6a736f6e027b7d00")
    private lazy var response = hex("11111111111111111111111111111111111111111111111111111111111111116ff8bceac00a9039c8408bfc964577843eabe6238d38edecf1d428f5e70c47c1f0b721d68c4acd7943ef93e1710e9b18a52208fa14d1")

    func testARequestSealedByTheEnclaveCodeOpensHereAndItsResponseOpens() throws {
        let key = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: sk, publicKey: nil)
        XCTAssertEqual(try key.publicKey.hpkeRepresentation(kem: .XWingMLKEM768X25519), config.subdata(in: 3..<1219))
        XCTAssertEqual(sealed.prefix(7), Data([0x02, 0x64, 0x7a, 0x00, 0x01, 0x00, 0x02]))
        let enc = sealed.subdata(in: 7..<1127)
        var recipient = try HPKE.Recipient(privateKey: key, ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256,
                                           info: label + Data([0]) + sealed.prefix(7), encapsulatedKey: enc)
        XCTAssertEqual(try recipient.open(sealed.dropFirst(1127)), request)
        let secret = try recipient.exportSecret(context: Data("message/bhttp response".utf8), outputByteCount: 32)
        let inner = try BinaryHTTP.response(try ObliviousHTTP.openResponse(response, enc: enc, secret: secret, nk: 32))
        XCTAssertEqual(inner.status, 201)
        XCTAssertEqual(inner.body, Data("{}".utf8))
    }

    func testASealToTheXWingConfigOpensWithItsKey() throws {
        let key = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: sk, publicKey: nil)
        let sealed = try ObliviousHTTP.seal(Data("hello".utf8), config: config)
        XCTAssertEqual(sealed.body.count, 7 + 1120 + 5 + 16)
        var recipient = try HPKE.Recipient(privateKey: key, ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256,
                                           info: label + Data([0]) + sealed.body.prefix(7), encapsulatedKey: sealed.body.subdata(in: 7..<1127))
        XCTAssertEqual(try recipient.open(sealed.body.dropFirst(1127)), Data("hello".utf8))
        XCTAssertThrowsError(try sealed.open(Data(repeating: 0, count: 64)))
    }

    func testThePreferredConfigIsTheFirstThisDeviceSupports() {
        let x25519 = Data([0x01, 0x00, 0x20]) + Data(repeating: 9, count: 32) + Data([0x00, 0x04, 0x00, 0x01, 0x00, 0x01])
        let unknownKEM = Data([0x03, 0x00, 0x41]) + Data(repeating: 1, count: 1184) + Data([0x00, 0x04, 0x00, 0x01, 0x00, 0x02])
        let xwingWithTheWrongAEAD = config.prefix(config.count - 2) + Data([0x00, 0x01])
        XCTAssertEqual(ObliviousHTTP.preferredConfig([unknownKEM, config, x25519]), config)
        XCTAssertEqual(ObliviousHTTP.preferredConfig([xwingWithTheWrongAEAD, x25519]), x25519)
        XCTAssertNil(ObliviousHTTP.preferredConfig([unknownKEM]))
    }
}
