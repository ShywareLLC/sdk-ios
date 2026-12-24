import XCTest
import Network
import CryptoKit
@testable import ShywareSDK

final class ShywareSDKTests: XCTestCase {
    func testUnsignedDomainClientsRetainStructuralValidation() throws {
        let cases: [(String, [String], (ShyConfig) throws -> Void)] = [
            ("shywire-v1", ["wire_issue", "wire_transfer", "wire_redeem"], assertWireManifest),
            ("shycontracts-v1", ["contract_register", "contract_activate", "contract_execute"], assertContractsManifest),
            ("shycustody-v1", ["policy_read", "lot_record", "silo_transfer", "redemption_request", "redemption_settlement", "demurrage_apply"], assertCustodyManifest),
            ("shyshares-v1", ["organization_read", "membership_snapshot_read", "proposal_create", "weighted_ballot_submit", "tally_read", "action_queue_read", "action_dispatch"], assertSharesManifest),
            ("shybets-v1", ["event_create", "order_place", "order_book_read", "settlement_read", "settlement_finalize", "reconcile_request"], assertBetsManifest),
        ]
        for (contract, flows, validate) in cases {
            var json = try JSONSerialization.jsonObject(with: JSONEncoder().encode(makeManifest(signingRequired: false, signingBackend: "none"))) as! [String: Any]
            json["contract_version"] = contract
            json["anon_layer"] = ["black_box_required": true, "required_flows": flows]
            var config = try JSONDecoder().decode(ShyConfig.self, from: JSONSerialization.data(withJSONObject: json))
            XCTAssertNoThrow(try validate(config), contract)
            json["signing"] = ["required": false, "backend": "software"]
            config = try JSONDecoder().decode(ShyConfig.self, from: JSONSerialization.data(withJSONObject: json))
            XCTAssertNoThrow(try validate(config), contract)
            json["anon_layer"] = ["black_box_required": false, "required_flows": flows]
            config = try JSONDecoder().decode(ShyConfig.self, from: JSONSerialization.data(withJSONObject: json))
            XCTAssertThrowsError(try validate(config), contract)
        }
    }

    func testCreateIdentityCommitmentUsesProviderSpecificSource() throws {
        let manifest = makeManifest(provider: "didit")

        let commitmentA = try createIdentityCommitment(
            manifest: manifest,
            input: .didit(personId: "person-123"),
            scope: "poll-1"
        )
        let commitmentB = try createIdentityCommitment(
            manifest: manifest,
            input: .didit(personId: "person-123"),
            scope: "poll-1"
        )
        let commitmentC = try createIdentityCommitment(
            manifest: manifest,
            input: .didit(personId: "person-123"),
            scope: "poll-2"
        )

        XCTAssertEqual(commitmentA, commitmentB)
        XCTAssertNotEqual(commitmentA, commitmentC)
    }

    func testCreateIdentityCommitmentRejectsMismatchedProvider() {
        let manifest = makeManifest(provider: "didit")

        XCTAssertThrowsError(
            try createIdentityCommitment(manifest: manifest, input: .wallet(address: "0xabc"))
        )
    }

    func testResolveEffectivePostureFallsBackToWriteOnlyWhenDeviceUntrusted() {
        let manifest = makeManifest(
            defaultPosture: "recoverable",
            writeOnlyOnUntrustedDeviceAttestation: true
        )

        let result = resolveEffectivePosture(manifest: manifest, signals: .untrusted)

        XCTAssertEqual(result.configuredPosture, "recoverable")
        XCTAssertEqual(result.effectivePosture, "write_only")
        XCTAssertTrue(result.fallbackActive)
        XCTAssertTrue(result.writeOnly)
        XCTAssertEqual(result.fallbackReasons, ["untrusted_device_attestation"])
    }

    func testResolveEffectivePosturePreservesRecoverableWhenTrusted() {
        let manifest = makeManifest(
            defaultPosture: "recoverable",
            writeOnlyOnUntrustedDeviceAttestation: true
        )

        let result = resolveEffectivePosture(manifest: manifest, signals: .trusted)

        XCTAssertEqual(result.effectivePosture, "recoverable")
        XCTAssertFalse(result.fallbackActive)
        XCTAssertTrue(result.recoverable)
        XCTAssertEqual(result.fallbackReasons, [])
    }

    func testAssertVotingManifestAcceptsMinimalValidVotingConfig() throws {
        try assertVotingManifest(makeManifest())
    }

    /// Regression test for a real production bug: Populist's bundled
    /// shyconfig.json omitted write_only_on_hsm_unavailable from
    /// deployment.runtime_fallbacks (it's optional in
    /// shyconfig.schema.json -- no "required" array on that object, and
    /// the Go server defaults an absent flag to false). RuntimeFallbacks
    /// relied on Swift's auto-synthesized Decodable, which required every
    /// one of its four non-optional stored properties to be present
    /// regardless of the memberwise init's own default parameter values
    /// (those only apply to programmatic construction, never decoding).
    /// The result: ShyConfig's decode failed entirely, VotingClient.from
    /// never returned a client, and every single vote and bookmark in the
    /// app failed before any network request was made -- confirmed live
    /// via a real device's exported debug log:
    /// "DecodingError.keyNotFound: ... write_only_on_hsm_unavailable".
    /// This test decodes a manifest missing that key (and, for good
    /// measure, every other runtime_fallbacks key too) and asserts it
    /// succeeds with every flag defaulting to false, rather than throwing.
    func testRuntimeFallbacksDecodeSucceedsWhenKeysAreMissing() throws {
        let json = """
        {
          "contract_version": "shyvoting-v1",
          "app": { "id": "populist", "chain_id": "shyware-1" },
          "api": { "base_url": "https://vote.example.com", "requires_auth": true, "auth_scheme": "app_attest" },
          "identity": { "provider": "didit", "mode": "stable", "kyc_required": true },
          "signing": { "required": true, "backend": "managed_hsm" },
          "anon_layer": { "black_box_required": true, "required_flows": [] },
          "receipts": { "match_store": "keychain", "user_access": "device_bound", "double_vote_enforcement": "server_side", "high_risk_region_blocklist": [] },
          "deployment": {
            "default_posture": "recoverable",
            "runtime_fallbacks": {},
            "allow_user_posture_override": false
          }
        }
        """
        let config = try JSONDecoder().decode(ShyConfig.self, from: Data(json.utf8))
        XCTAssertFalse(config.deployment.runtimeFallbacks.writeOnlyOnHSMUnavailable)
        XCTAssertFalse(config.deployment.runtimeFallbacks.writeOnlyOnMissingPlayIntegrity)
        XCTAssertFalse(config.deployment.runtimeFallbacks.writeOnlyOnUntrustedDeviceAttestation)
        XCTAssertFalse(config.deployment.runtimeFallbacks.writeOnlyOnHostileNetwork)
    }

    /// Same bug, the exact real-world shape: every OTHER runtime_fallbacks
    /// key present and true, only write_only_on_hsm_unavailable missing --
    /// matching Populist's actual bundled shyconfig.json byte-for-byte.
    func testRuntimeFallbacksDecodeSucceedsWhenOnlyHSMKeyIsMissing() throws {
        let json = """
        {
          "contract_version": "shyvoting-v1",
          "app": { "id": "populist", "chain_id": "shyware-1" },
          "api": { "base_url": "https://vote.example.com", "requires_auth": true, "auth_scheme": "app_attest" },
          "identity": { "provider": "didit", "mode": "stable", "kyc_required": true },
          "signing": { "required": true, "backend": "managed_hsm" },
          "anon_layer": { "black_box_required": true, "required_flows": [] },
          "receipts": { "match_store": "keychain", "user_access": "device_bound", "double_vote_enforcement": "server_side", "high_risk_region_blocklist": [] },
          "deployment": {
            "default_posture": "recoverable",
            "runtime_fallbacks": {
              "write_only_on_missing_play_integrity": false,
              "write_only_on_hostile_network": true,
              "write_only_on_untrusted_device_attestation": true
            },
            "allow_user_posture_override": false
          }
        }
        """
        let config = try JSONDecoder().decode(ShyConfig.self, from: Data(json.utf8))
        XCTAssertFalse(config.deployment.runtimeFallbacks.writeOnlyOnHSMUnavailable)
        XCTAssertTrue(config.deployment.runtimeFallbacks.writeOnlyOnHostileNetwork)
        XCTAssertTrue(config.deployment.runtimeFallbacks.writeOnlyOnUntrustedDeviceAttestation)
    }

    func testUnsignedVotingManifestIsValid() throws {
        let config = makeManifest(signingRequired: false, signingBackend: "none")
        XCTAssertNoThrow(try assertVotingManifest(config))
    }

    func testReceiptVerificationMatchesCanonicalBeaconDerivedID() async throws {
        let client = try VotingClient.from(makeManifest(signingRequired: false, signingBackend: "none"))
        let beacon = String(repeating: "11", count: 32)
        let nonce = String(repeating: "22", count: 32)
        let expected = "5189c77d29fe5d546a045ec46986852785fea5c13ac7da9c115ff5fb6edf817c"
        XCTAssertEqual(deriveSubmissionIdHex(beaconBlockHash: beacon, nonceHex: nonce), expected)
        let votes = try JSONDecoder().decode([VoteRecord].self,
            from: Data("[{\"ballot_id\":\"\(expected)\",\"choices\":[\"yes\"]}]".utf8))
        let valid = await client.verifyReceipt(nonce: nonce, expectedChoice: "yes", votes: votes, beaconBlockHash: beacon)
        XCTAssertTrue(valid.verified)
        let wrongChoice = await client.verifyReceipt(nonce: nonce, expectedChoice: "no", votes: votes, beaconBlockHash: beacon)
        XCTAssertFalse(wrongChoice.verified)
        let missingBeacon = await client.verifyReceipt(nonce: nonce, expectedChoice: "yes", votes: votes, beaconBlockHash: "")
        XCTAssertFalse(missingBeacon.verified)
    }

    func testReceiptsRequireOriginalBeacon() throws {
        let receipt = BallotReceipt(pollId: "poll", ballotId: "id", ballotNonce: "nonce", choice: "yes", identityHash: "identity", beaconBlockHash: String(repeating: "11", count: 32))
        var json = try JSONSerialization.jsonObject(with: JSONEncoder().encode(receipt)) as! [String: Any]
        json.removeValue(forKey: "beaconBlockHash")
        XCTAssertThrowsError(try JSONDecoder().decode(BallotReceipt.self, from: JSONSerialization.data(withJSONObject: json)))
    }

    func testReceiptAndVoterKeysAreIsolatedByAccount() {
        XCTAssertNotEqual(KeychainReceiptStore(appId: "test", storageScope: "alice").service,
                          KeychainReceiptStore(appId: "test", storageScope: "bob").service)
        XCTAssertNotEqual(KeychainVoterKeyStore(appId: "test", storageScope: "alice").service,
                          KeychainVoterKeyStore(appId: "test", storageScope: "bob").service)
    }

    func testCanonicalVotesDictionaryDecodes() throws {
        let json = "{\"abc\":{\"ballot_id\":\"abc\",\"choices\":[\"yes\"]}}"
        let response = try JSONDecoder().decode(VotesResponse.self, from: Data(json.utf8))
        XCTAssertEqual(response.votes.count, 1)
        XCTAssertEqual(response.votes[0].ballotId, "abc")
        XCTAssertEqual(response.votes[0].choices, ["yes"])
        let empty = try JSONDecoder().decode(VotesResponse.self, from: Data("{}".utf8))
        XCTAssertTrue(empty.votes.isEmpty)
    }

    func testUnknownNetworkDefaultsToHostile() async {
        let signals = await AppAttestProvider(storageKey: UUID().uuidString).resolveSignals()
        XCTAssertTrue(signals.network.hostile)
    }

    func testServerLocationAssessmentPreventsReceiptPersistence() async throws {
        var json = try JSONSerialization.jsonObject(with: JSONEncoder().encode(makeManifest(signingRequired: false, signingBackend: "none"))) as! [String: Any]
        var deployment = json["deployment"] as! [String: Any]
        deployment["runtime_fallbacks"] = ["write_only_on_hostile_network": true]
        json["deployment"] = deployment
        let manifest = try JSONDecoder().decode(ShyConfig.self, from: JSONSerialization.data(withJSONObject: json))
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [VotingTestURLProtocol.self]
        let session = URLSession(configuration: configuration)
        let scope = UUID().uuidString
        let client = try VotingClient.from(manifest, storageScope: scope, session: session)
        await client.setRuntimeSignals(.trusted)
        defer { session.invalidateAndCancel(); VotingTestURLProtocol.handler = nil }
        VotingTestURLProtocol.handler = { request in
            if request.url?.path == "/health" {
                return Data("{\"result\":{\"sync_info\":{\"latest_block_hash\":\"\(String(repeating: "11", count: 32))\",\"latest_block_height\":\"1\"}}}".utf8)
            }
            return Data(#"{"queued":true,"location_assessed":true,"recovery_location_allowed":false}"#.utf8)
        }
        _ = try await client.castBallot(pollId: "poll", choice: "yes", input: .didit(personId: "alice"))
        let posture = await client.effectivePosture()
        XCTAssertTrue(posture.writeOnly)
        XCTAssertNil(try KeychainReceiptStore(appId: manifest.app.id, storageScope: scope).load(pollId: "poll"))
    }

    /// A manifest with a posture endpoint, so the client can fetch a presence challenge.
    private func makePresenceManifest(writeOnlyOnUntrustedDeviceAttestation: Bool = true) throws -> ShyConfig {
        var json = try JSONSerialization.jsonObject(with: JSONEncoder().encode(makeManifest(signingRequired: false, signingBackend: "none", writeOnlyOnUntrustedDeviceAttestation: writeOnlyOnUntrustedDeviceAttestation))) as! [String: Any]
        var deployment = json["deployment"] as! [String: Any]
        deployment["posture_endpoint"] = "/posture"
        json["deployment"] = deployment
        return try JSONDecoder().decode(ShyConfig.self, from: JSONSerialization.data(withJSONObject: json))
    }

    private static let postureWithChallenge = Data(#"{"posture":null,"source":"operator","location_assessed":true,"recovery_location_allowed":true,"presence_challenge":"p1.1.abc","restricted_regions":["CU","IR","KP"]}"#.utf8)

    private static func requestBody(_ request: URLRequest) -> Data {
        var data = request.httpBody ?? Data()
        if let stream = request.httpBodyStream {
            stream.open()
            defer { stream.close() }
            var buffer = [UInt8](repeating: 0, count: 1024)
            while true {
                let count = stream.read(&buffer, maxLength: buffer.count)
                if count <= 0 { break }
                data.append(contentsOf: buffer.prefix(count))
            }
        }
        return data
    }

    func testCastCarriesThePresenceVerdictEvenInsideARestrictedRegion() async throws {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [VotingTestURLProtocol.self]
        let session = URLSession(configuration: configuration)
        defer { session.invalidateAndCancel(); VotingTestURLProtocol.handler = nil }
        let client = try VotingClient.from(makePresenceManifest(), storageScope: UUID().uuidString, session: session)
        await client.setDevicePresenceProvider { _, _ in DevicePresenceVerdict(vpnActive: false, locationKnown: true, inRestrictedRegion: true) }
        var cast: [String: Any]?
        VotingTestURLProtocol.handler = { request in
            if request.url?.path == "/posture" { return Self.postureWithChallenge }
            XCTAssertEqual(request.url?.path, "/ballots")
            cast = try JSONSerialization.jsonObject(with: Self.requestBody(request)) as? [String: Any]
            return Data(#"{"queued":true,"write_only":true}"#.utf8)
        }
        try await client.submitBallot(txJson: "{}")
        XCTAssertEqual(cast?["tx"] as? String, "{}")
        let presence = try XCTUnwrap(cast?["device_presence"] as? [String: Any])
        XCTAssertEqual(presence["challenge"] as? String, "p1.1.abc")
        XCTAssertEqual(presence["in_restricted_region"] as? Bool, true)
    }

    func testRecoveryCreatesAndReusesOnlyTheNewDevicePollKey() async throws {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [VotingTestURLProtocol.self]
        let session = URLSession(configuration: configuration)
        defer { session.invalidateAndCancel(); VotingTestURLProtocol.handler = nil }
        let client = try VotingClient.from(makePresenceManifest(), storageScope: UUID().uuidString, session: session)
        await client.setDevicePresenceProvider { _, _ in DevicePresenceVerdict(vpnActive: false, locationKnown: true, inRestrictedRegion: false) }
        var publicKeys: [String] = []
        VotingTestURLProtocol.handler = { request in
            if request.url?.path == "/posture" { return Self.postureWithChallenge }
            XCTAssertEqual(request.url?.path, "/recovery/vote/start")
            var data = request.httpBody ?? Data()
            if let stream = request.httpBodyStream {
                stream.open()
                defer { stream.close() }
                var buffer = [UInt8](repeating: 0, count: 1024)
                while true {
                    let count = stream.read(&buffer, maxLength: buffer.count)
                    if count <= 0 { break }
                    data.append(contentsOf: buffer.prefix(count))
                }
            }
            let body = try JSONSerialization.jsonObject(with: data) as! [String: Any]
            XCTAssertEqual(body["enrollment_session_id"] as? String, "enrollment")
            let presence = try XCTUnwrap(body["device_presence"] as? [String: Any])
            XCTAssertEqual(presence["challenge"] as? String, "p1.1.abc")
            XCTAssertEqual(presence["vpn_active"] as? Bool, false)
            XCTAssertEqual(presence["in_restricted_region"] as? Bool, false)
            let publicKey = try XCTUnwrap(body["voter_pub_key"] as? String)
            XCTAssertEqual(publicKey.count, 64)
            XCTAssertNil(body["private_key"])
            publicKeys.append(publicKey)
            return Data(#"{"session_id":"fresh-biometric","url":"https://verify.didit.me/session"}"#.utf8)
        }
        let poll = UUID().uuidString
        let first = try await client.startVoteRecovery(pollId: poll, enrollmentSessionId: "enrollment")
        XCTAssertEqual(first.sessionId, "fresh-biometric")
        _ = try await client.startVoteRecovery(pollId: poll, enrollmentSessionId: "enrollment")
        XCTAssertEqual(publicKeys[0], publicKeys[1])
        await client.clearSession()
        _ = try await client.startVoteRecovery(pollId: poll, enrollmentSessionId: "enrollment")
        XCTAssertNotEqual(publicKeys[0], publicKeys[2])
    }

    // The wipe is the read-cache switch: on keeps keys, off erases them.
    func testReadCacheSwitchKeepsThenWipesPollKeys() async throws {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [VotingTestURLProtocol.self]
        let session = URLSession(configuration: configuration)
        defer { session.invalidateAndCancel(); VotingTestURLProtocol.handler = nil }
        let manifest = try makePresenceManifest(writeOnlyOnUntrustedDeviceAttestation: false)
        let scope = UUID().uuidString
        let store = KeychainVoterKeyStore(appId: manifest.app.id, storageScope: scope)
        defer { store.deleteAll() }
        let client = try VotingClient.from(manifest, storageScope: scope, session: session)
        await client.setDevicePresenceProvider { _, _ in DevicePresenceVerdict(vpnActive: false, locationKnown: true, inRestrictedRegion: false) }
        VotingTestURLProtocol.handler = { request in
            if request.url?.path == "/posture" { return Self.postureWithChallenge }
            return Data(#"{"session_id":"fresh-biometric","url":"https://verify.didit.me/session"}"#.utf8)
        }
        let poll = UUID().uuidString
        let cacheBefore = await client.readCache
        XCTAssertFalse(cacheBefore)
        _ = try await client.startVoteRecovery(pollId: poll, enrollmentSessionId: "enrollment")
        XCTAssertEqual(store.ledgerPollIds(), [])
        try await client.setReadCache(true)
        XCTAssertEqual(store.ledgerPollIds(), [poll])
        let reopened = try VotingClient.from(manifest, storageScope: scope, session: session)
        let cacheReopened = await reopened.readCache
        XCTAssertTrue(cacheReopened)
        try await client.setReadCache(false)
        XCTAssertEqual(store.ledgerPollIds(), [])
        let cacheAfter = await client.readCache
        XCTAssertFalse(cacheAfter)
    }

    // No key on the device: findMyBallot asks the RA with a freshly enrolled
    // key and reads the choices from the public ledger; the RA answers the
    // ballot id only. The relay serves /votes as a map keyed by ballot id.
    func testFindMyBallotFallsBackToTheReconciledRead() async throws {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [VotingTestURLProtocol.self]
        let session = URLSession(configuration: configuration)
        EnclaveAttestationClient.testProtocolClasses = [VotingTestURLProtocol.self]
        defer { session.invalidateAndCancel(); VotingTestURLProtocol.handler = nil; EnclaveAttestationClient.testProtocolClasses = nil }
        var json = try JSONSerialization.jsonObject(with: JSONEncoder().encode(makeManifest(signingRequired: false, signingBackend: "none"))) as! [String: Any]
        var identity = json["identity"] as! [String: Any]
        identity["attestation_service_base_url"] = "https://enclave.test"
        json["identity"] = identity
        let manifest = try JSONDecoder().decode(ShyConfig.self, from: JSONSerialization.data(withJSONObject: json))
        let scope = UUID().uuidString
        let store = KeychainVoterKeyStore(appId: manifest.app.id, storageScope: scope)
        defer { store.deleteAll() }
        try store.saveData(JSONSerialization.data(withJSONObject: ["device_id": UUID().uuidString, "secret_hex": String(repeating: "ab", count: 32), "identity_key_hex": String(repeating: "cd", count: 32)]), account: "device-secret:u1")
        let client = try VotingClient.from(manifest, storageScope: scope, session: session)
        await client.setAttestingUser("u1")
        let identityHash = String(repeating: "e", count: 64)
        var targetBody: [String: Any]?
        VotingTestURLProtocol.handler = { request in
            switch (request.url?.host, request.url?.path) {
            case ("enclave.test", "/attest"):
                let sent = try JSONSerialization.jsonObject(with: Self.requestBody(request)) as? [String: Any] ?? [:]
                return try JSONSerialization.data(withJSONObject: ["idv_attestation_sig": String(repeating: "11", count: 64), "identity_hash": identityHash, "voter_pub_key": sent["voter_pub_key"] ?? "", "poll_id": "p1", "session_id": ""])
            case (_, "/recovery/target"):
                targetBody = try JSONSerialization.jsonObject(with: Self.requestBody(request)) as? [String: Any]
                return Data(#"{"submission_id":"b2"}"#.utf8)
            case (_, "/polls/p1/votes"):
                return Data(#"{"b1":{"ballot_id":"b1","choices":["no"],"voter_pub_key_hash":"x","superseded":true},"b2":{"ballot_id":"b2","choices":["yes"],"voter_pub_key_hash":"y"}}"#.utf8)
            default:
                return Data("{}".utf8)
            }
        }
        let mine = try await client.findMyBallot(pollId: "p1")
        XCTAssertEqual(mine?.ballotId, "b2")
        XCTAssertEqual(mine?.choices, ["yes"])
        XCTAssertEqual(targetBody?["identity_hash"] as? String, identityHash)
        XCTAssertEqual(targetBody?["poll_id"] as? String, "p1")
        let pub = try XCTUnwrap(targetBody?["voter_pub_key"] as? String)
        let ts = try XCTUnwrap(targetBody?["timestamp"] as? Int)
        let sig = try XCTUnwrap(Data(base64Encoded: targetBody?["device_sig"] as? String ?? ""))
        let key = try Curve25519.Signing.PublicKey(rawRepresentation: XCTUnwrap(Data(hexString: pub)))
        XCTAssertTrue(key.isValidSignature(sig, for: Data(VotingClient.reconcileReadMessage(scope: "p1", identityHash: identityHash, timestamp: ts).utf8)))
        XCTAssertEqual(store.ledgerPollIds(), [], "the read key is not kept: the read cache is off")

        // No live ballot for this identity: the RA answers 404 and nothing is found.
        VotingTestURLProtocol.status = { $0.url?.path == "/recovery/target" ? 404 : 200 }
        defer { VotingTestURLProtocol.status = nil }
        let none = try await client.findMyBallot(pollId: "p1")
        XCTAssertNil(none)
    }

    // Hybrid voter keys: the same ML-DSA-65 key as web and Android from the
    // same Ed25519 seed, and a cast carries both signatures.
    func testHybridVoterKeyMatchesTheOtherPlatformsAndSignsTheCast() async throws {
        guard #available(iOS 26.0, macOS 26.0, *) else { throw XCTSkip("CryptoKit ML-DSA needs iOS 26 / macOS 26") }
        let vector = try XCTUnwrap(VoterPqKey(ed25519Seed: Data(repeating: 7, count: 32)))
        XCTAssertEqual(SHA256.hash(data: try XCTUnwrap(Data(hexString: vector.publicKeyHex))).map { String(format: "%02x", $0) }.joined(),
                       "78c93c66e7c7ffeaf2febc6d31ea808e477f2470e4ecaf79d97803a6c23ac76d", "the web and Android vector")

        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [VotingTestURLProtocol.self]
        let session = URLSession(configuration: configuration)
        EnclaveAttestationClient.testProtocolClasses = [VotingTestURLProtocol.self]
        defer { session.invalidateAndCancel(); VotingTestURLProtocol.handler = nil; EnclaveAttestationClient.testProtocolClasses = nil }
        var json = try JSONSerialization.jsonObject(with: JSONEncoder().encode(makeManifest(signingRequired: false, signingBackend: "none"))) as! [String: Any]
        var identity = json["identity"] as! [String: Any]
        identity["attestation_service_base_url"] = "https://enclave.test"
        json["identity"] = identity
        let manifest = try JSONDecoder().decode(ShyConfig.self, from: JSONSerialization.data(withJSONObject: json))
        let scope = UUID().uuidString
        let store = KeychainVoterKeyStore(appId: manifest.app.id, storageScope: scope)
        defer { store.deleteAll() }
        try store.saveData(JSONSerialization.data(withJSONObject: ["device_id": "d1", "secret_hex": String(repeating: "00", count: 32), "identity_key_hex": String(repeating: "11", count: 32)]), account: "device-secret:u1")
        let client = try VotingClient.from(manifest, storageScope: scope, session: session)
        await client.setAttestingUser("u1")
        var attest: [String: Any]?
        VotingTestURLProtocol.handler = { request in
            switch request.url?.path {
            case "/attest":
                attest = try JSONSerialization.jsonObject(with: Self.requestBody(request)) as? [String: Any]
                return try JSONSerialization.data(withJSONObject: ["idv_attestation_sig": String(repeating: "aa", count: 64), "identity_hash": String(repeating: "e", count: 64),
                                                                   "voter_pub_key": attest?["voter_pub_key"] ?? "", "poll_id": "p1", "session_id": "", "idv_attestation_sig_pq": "UFE="])
            case "/health":
                return Data("{\"result\":{\"sync_info\":{\"latest_block_hash\":\"\(String(repeating: "11", count: 32))\",\"latest_block_height\":\"1\"}}}".utf8)
            default:
                return Data("{}".utf8)
            }
        }
        let ballot = try await client.buildBallot(pollId: "p1", choice: "yes", input: .didit(personId: "alice"))
        let envelope = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(ballot.txJson.utf8)) as? [String: Any])
        let data = try XCTUnwrap(envelope["data"] as? [String: Any])
        let pqPub = try XCTUnwrap(data["voter_pub_key_pq"] as? String)
        XCTAssertEqual(pqPub.count, 3904)
        XCTAssertEqual(attest?["voter_pub_key_pq"] as? String, pqPub)
        XCTAssertEqual(data["idv_attestation_sig_pq"] as? String, "UFE=")
        let key = try MLDSA65.PublicKey(rawRepresentation: try XCTUnwrap(Data(hexString: pqPub)))
        let signed = BallotSigMessage.cast(nonce: try XCTUnwrap(data["submission_nonce"] as? String), pollId: "p1", choices: ["yes"])
        XCTAssertTrue(key.isValidSignature(try XCTUnwrap(Data(base64Encoded: try XCTUnwrap(data["voter_sig_pq"] as? String))), for: signed))
        let pqHash = SHA256.hash(data: try XCTUnwrap(Data(hexString: pqPub))).map { String(format: "%02x", $0) }.joined()
        let message = ["shyware-ballot-key-request-v1", "u1", "d1", try XCTUnwrap(data["voter_pub_key"] as? String), "p1",
                       try XCTUnwrap(attest?["timestamp"] as? String), "pq:" + pqHash].joined(separator: "\n")
        let mac = HMAC<SHA256>.authenticationCode(for: Data(message.utf8), using: SymmetricKey(data: Data(repeating: 0, count: 32))).map { String(format: "%02x", $0) }.joined()
        XCTAssertEqual(attest?["mac"] as? String, mac, "the MAC covers the ML-DSA-65 key")
    }

    func testReadCacheNeverKeepsKeysUnderAWriteOnlyPosture() async throws {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [VotingTestURLProtocol.self]
        let session = URLSession(configuration: configuration)
        defer { session.invalidateAndCancel(); VotingTestURLProtocol.handler = nil }
        let manifest = try makePresenceManifest()
        let scope = UUID().uuidString
        let store = KeychainVoterKeyStore(appId: manifest.app.id, storageScope: scope)
        defer { store.deleteAll() }
        let client = try VotingClient.from(manifest, storageScope: scope, session: session)
        await client.setDevicePresenceProvider { _, _ in DevicePresenceVerdict(vpnActive: false, locationKnown: true, inRestrictedRegion: false) }
        VotingTestURLProtocol.handler = { request in
            if request.url?.path == "/posture" { return Self.postureWithChallenge }
            return Data(#"{"session_id":"fresh-biometric","url":"https://verify.didit.me/session"}"#.utf8)
        }
        try await client.setReadCache(true)
        _ = try await client.startVoteRecovery(pollId: UUID().uuidString, enrollmentSessionId: "enrollment")
        XCTAssertEqual(store.ledgerPollIds(), [])
    }

    func testRecoverySendsNothingFromATunnelledOrRestrictedDevice() async throws {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [VotingTestURLProtocol.self]
        let session = URLSession(configuration: configuration)
        defer { session.invalidateAndCancel(); VotingTestURLProtocol.handler = nil }
        var sentRecovery = false
        var assessedRegions: [String] = []
        VotingTestURLProtocol.handler = { request in
            if request.url?.path == "/posture" { return Self.postureWithChallenge }
            sentRecovery = true
            return Data("{}".utf8)
        }
        for (verdict, refusal) in [
            (DevicePresenceVerdict(vpnActive: true, locationKnown: true, inRestrictedRegion: false), DevicePresenceRefusal.vpnActive),
            (DevicePresenceVerdict(vpnActive: false, locationKnown: false, inRestrictedRegion: false), .locationUnknown),
            (DevicePresenceVerdict(vpnActive: false, locationKnown: true, inRestrictedRegion: true), .restrictedRegion),
        ] {
            let client = try VotingClient.from(makePresenceManifest(), storageScope: UUID().uuidString, session: session)
            await client.setDevicePresenceProvider { regions, prompt in
                assessedRegions = regions
                XCTAssertTrue(prompt, "an explicit recovery may ask for location")
                return verdict
            }
            do {
                _ = try await client.startVoteRecovery(pollId: UUID().uuidString, enrollmentSessionId: "enrollment")
                XCTFail("recovery sent from a refused device")
            } catch let error as DevicePresenceRefusal {
                XCTAssertEqual(error, refusal)
            }
        }
        XCTAssertFalse(sentRecovery)
        XCTAssertEqual(assessedRegions, ["CU", "IR", "KP"])
    }

    func testRecoveryWithoutAChallengeSendsNothing() async throws {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [VotingTestURLProtocol.self]
        let session = URLSession(configuration: configuration)
        defer { session.invalidateAndCancel(); VotingTestURLProtocol.handler = nil }
        var sentRecovery = false
        VotingTestURLProtocol.handler = { request in
            if request.url?.path == "/posture" { return Data(#"{"posture":null,"location_assessed":false,"presence_challenge":""}"#.utf8) }
            sentRecovery = true
            return Data("{}".utf8)
        }
        let client = try VotingClient.from(makePresenceManifest(), storageScope: UUID().uuidString, session: session)
        await client.setDevicePresenceProvider { _, _ in DevicePresenceVerdict(vpnActive: false, locationKnown: true, inRestrictedRegion: false) }
        do {
            _ = try await client.startVoteRecovery(pollId: UUID().uuidString, enrollmentSessionId: "enrollment")
            XCTFail("recovery sent without a presence challenge")
        } catch let error as DevicePresenceRefusal {
            XCTAssertEqual(error, .unassessedNetwork)
        }
        XCTAssertFalse(sentRecovery)
    }

    func testTunnelClassificationIgnoresOrdinaryInterfaces() {
        XCTAssertTrue(DevicePresence.isTunnel(name: "utun4", type: .other))
        XCTAssertTrue(DevicePresence.isTunnel(name: "ipsec0", type: .other))
        XCTAssertTrue(DevicePresence.isTunnel(name: "ppp0", type: .other))
        XCTAssertFalse(DevicePresence.isTunnel(name: "en0", type: .wifi))
        XCTAssertFalse(DevicePresence.isTunnel(name: "pdp_ip0", type: .cellular))
        XCTAssertFalse(DevicePresence.isTunnel(name: "en1", type: .wiredEthernet))
    }

    func testAppAttestRegistrationUsesFreshAuthentication() async throws {
        let sessionConfig = URLSessionConfiguration.ephemeral
        sessionConfig.protocolClasses = [VotingTestURLProtocol.self]
        let session = URLSession(configuration: sessionConfig)
        defer { session.invalidateAndCancel(); VotingTestURLProtocol.handler = nil }
        let url = URL(string: "https://example.test/attest/register")!
        var requests = 0
        VotingTestURLProtocol.handler = { request in
            requests += 1
            XCTAssertEqual(request.httpMethod, "POST")
            XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), "Bearer fresh-token")
            return Data("{}".utf8)
        }
        let provider = AppAttestProvider(registrationURL: url, registrationTokenProvider: { "fresh-token" }, session: session)
        try await provider.registerWithBackend(keyId: "key", attestation: Data([1]), challenge: Data([2]), url: url)
        XCTAssertEqual(requests, 1)
        let signedOut = AppAttestProvider(registrationURL: url, registrationTokenProvider: { nil }, session: session)
        do {
            try await signedOut.registerWithBackend(keyId: "key", attestation: Data([1]), challenge: Data([2]), url: url)
            XCTFail("Registration proceeded without configured authentication")
        } catch { }
        XCTAssertEqual(requests, 1)
    }

    func testWriteOnlyCastAndUpdateKeepReceiptOnlyInMemory() async throws {
        let sessionConfig = URLSessionConfiguration.ephemeral
        sessionConfig.protocolClasses = [VotingTestURLProtocol.self]
        let session = URLSession(configuration: sessionConfig)
        let scope = UUID().uuidString
        let config = makeManifest(signingRequired: false, signingBackend: "none", writeOnlyOnUntrustedDeviceAttestation: true)
        let client = try VotingClient.from(config, storageScope: scope, session: session)
        VotingTestURLProtocol.handler = { request in
            XCTAssertEqual(request.value(forHTTPHeaderField: "X-Shyware-Posture"), "write_only")
            if request.url?.path == "/health" {
                return Data("{\"result\":{\"sync_info\":{\"latest_block_hash\":\"\(String(repeating: "11", count: 32))\",\"latest_block_height\":\"1\"}}}".utf8)
            }
            return Data("{\"queued\":true}".utf8)
        }
        defer { session.invalidateAndCancel(); VotingTestURLProtocol.handler = nil }
        let result = try await client.castBallot(pollId: "poll-1", choice: "yes", input: .didit(personId: "alice"))
        let receipt = try await client.loadReceipt(pollId: "poll-1")
        XCTAssertEqual(receipt?.ballotId, result.ballotId)
        XCTAssertNil(try KeychainReceiptStore(appId: config.app.id, storageScope: scope).load(pollId: "poll-1"))
        XCTAssertNil(try KeychainVoterKeyStore(appId: config.app.id, storageScope: scope).existingKey(forPollId: "poll-1"))
        _ = try await client.updateBallot(pollId: "poll-1", newChoices: ["no"])
        let updated = try await client.loadReceipt(pollId: "poll-1")
        XCTAssertEqual(updated?.choice, "no")
        XCTAssertNil(try KeychainReceiptStore(appId: config.app.id, storageScope: scope).load(pollId: "poll-1"))
        await client.clearSession()
        let cleared = try await client.loadReceipt(pollId: "poll-1")
        XCTAssertNil(cleared)
    }

    func testOperatorCannotMakeHostileNetworkRecoverable() async throws {
        var json = try JSONSerialization.jsonObject(with: JSONEncoder().encode(makeManifest(signingRequired: false, signingBackend: "none"))) as! [String: Any]
        var deployment = json["deployment"] as! [String: Any]
        deployment["posture_endpoint"] = "/posture"
        var fallbacks = deployment["runtime_fallbacks"] as! [String: Any]
        fallbacks["write_only_on_hostile_network"] = true
        deployment["runtime_fallbacks"] = fallbacks
        json["deployment"] = deployment
        let config = try JSONDecoder().decode(ShyConfig.self, from: JSONSerialization.data(withJSONObject: json))
        let sessionConfig = URLSessionConfiguration.ephemeral
        sessionConfig.protocolClasses = [VotingTestURLProtocol.self]
        let session = URLSession(configuration: sessionConfig)
        VotingTestURLProtocol.handler = { _ in Data("{\"posture\":\"recoverable\",\"source\":\"operator\"}".utf8) }
        defer { session.invalidateAndCancel(); VotingTestURLProtocol.handler = nil }
        let client = try VotingClient.from(config, session: session)
        await client.setRuntimeSignals(RuntimeSignals(network: .init(hostile: true)))
        await client.fetchOperatorPosture()
        let posture = await client.effectivePosture()
        XCTAssertTrue(posture.writeOnly)
        XCTAssertTrue(posture.fallbackReasons.contains("hostile_network"))
    }

    func testRejectedCastDoesNotCreateReceipt() async throws {
        let config = makeManifest(signingRequired: false, signingBackend: "none", defaultPosture: "write_only")
        let sessionConfig = URLSessionConfiguration.ephemeral
        sessionConfig.protocolClasses = [VotingTestURLProtocol.self]
        let session = URLSession(configuration: sessionConfig)
        VotingTestURLProtocol.handler = { request in
            if request.url?.path == "/health" {
                return Data("{\"result\":{\"sync_info\":{\"latest_block_hash\":\"\(String(repeating: "11", count: 32))\",\"latest_block_height\":\"1\"}}}".utf8)
            }
            return Data("{\"result\":{\"check_tx\":{\"code\":0},\"tx_result\":{\"code\":1}}}".utf8)
        }
        defer { session.invalidateAndCancel(); VotingTestURLProtocol.handler = nil }
        let client = try VotingClient.from(config, session: session)
        do {
            _ = try await client.castBallot(pollId: "rejected", choice: "yes", input: .didit(personId: "alice"))
            XCTFail("Rejected ballot appeared submitted")
        } catch ShywareError.apiError {}
        let receipt = try await client.loadReceipt(pollId: "rejected")
        XCTAssertNil(receipt)
    }

    private func makeManifest(
        provider: String = "didit",
        signingRequired: Bool = true,
        signingBackend: String = "managed_hsm",
        defaultPosture: String = "recoverable",
        writeOnlyOnUntrustedDeviceAttestation: Bool = false
    ) -> ShyConfig {
        let json = """
        {
          "contract_version": "shyvoting-v1",
          "app": {
            "id": "populist",
            "chain_id": "shyware-1"
          },
          "api": {
            "base_url": "https://vote.example.com",
            "requires_auth": true,
            "auth_scheme": "app_attest"
          },
          "identity": {
            "provider": "\(provider)",
            "mode": "stable",
            "kyc_required": true
          },
          "signing": {
            "required": \(signingRequired),
            "backend": "\(signingBackend)"
          },
          "anon_layer": {
            "black_box_required": true,
            "required_flows": ["poll_read", "ballot_build", "ballot_submit", "receipt_verify"]
          },
          "receipts": {
            "match_store": "keychain",
            "user_access": "device_bound",
            "double_vote_enforcement": "server_side",
            "high_risk_region_blocklist": []
          },
          "deployment": {
            "default_posture": "\(defaultPosture)",
            "runtime_fallbacks": {
              "write_only_on_missing_play_integrity": false,
              "write_only_on_untrusted_device_attestation": \(writeOnlyOnUntrustedDeviceAttestation),
              "write_only_on_hostile_network": false,
              "write_only_on_hsm_unavailable": false
            },
            "allow_user_posture_override": false
          }
        }
        """

        return try! JSONDecoder().decode(
            ShyConfig.self,
            from: Data(json.utf8)
        )
    }
}

private final class VotingTestURLProtocol: URLProtocol {
    static var handler: ((URLRequest) throws -> Data)?
    static var status: ((URLRequest) -> Int)?
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        do {
            let data = try Self.handler!(request)
            let response = HTTPURLResponse(url: request.url!, statusCode: Self.status?(request) ?? 200, httpVersion: nil, headerFields: ["Content-Type": "application/json"])!
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        } catch { client?.urlProtocol(self, didFailWithError: error) }
    }
    override func stopLoading() {}
}
