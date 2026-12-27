# Changelog

## 0.3.52

- Sign-in tenants (identity.provider none, auth.oidc; store-family configs): `TenantEnrollmentClient.enrollWithAccount(idToken:devicePubHex:scope:ledger:messageNonce:)` (POST /enroll/oidc) and `entryOwner(idToken:scope:ledger:submissionIds:)`, so signing in again on any device finds one's own streams or messages. `Messenger` enrolls through it (one program, no second copy of the call).

## 0.3.51

- `TenantEnrollmentClient.entryOwner(device:devicePubHex:scope:ledger:submissionIds:)`: the enclave's statement, per entry, that a cam stream or chat message is this Didit holder's (POST /entry/owner, up to 256 ids), so a new phone finds its own with a fresh scan and nothing stored. `EntryOwnership.json` is what a tenant server's route takes.
- `CamClient.streamIds(_:)`: a channel's registered stream ids (the public List 1), to ask the enclave about.

## 0.3.50

- Per-entry enrollments name the entry: `Messenger.send` and `CamClient.register` pick the submission nonce first and enroll the message or stream for its own public id, so a fresh sign-in or Didit scan proves ownership later (the enclave's POST /entry/owner). `MessengerCrypto.envelope` and `ShycamCrypto.registration` take `nonceHex`.
- `CamClient` takes the shared cam keys (`ScopeKeys` core "cam", scope "<channel>/<streamId>"); `Registered` is `{streamId, kind}` and `writer(channelId:streamId:kind:)` needs no nonce. `EnclaveStreamKeys` is removed.

## 0.3.49

- `ScopeKeys`: every core's device keys in one program (Thumbprint's voter keys, generalized; the twin of sdk-android 0.4.23's `ScopeKeys`). One key per scope, write-only by default, kept with the read cache, one read-cache switch per account across every core, and the wipe covers every core. `VotingClient` uses it with core "voting" and Thumbprint's Keychain items unchanged. `ShywareWipe` erases the other cores' keys too.

## 0.3.48

- `CamClient` takes `streamKey` and never makes or keeps a stream key: `EnclaveStreamKeys` re-derives each creator stream's seed from the sign-in (POST /cam/stream-key, sealed with Oblivious HTTP). `register` returns the stream's nonce instead of a seed; `writer(channelId:streamId:streamNonce:kind:)` re-derives the key from it.

## 0.3.47

- `ShycamCrypto` and `CamClient`: stream integrity on the shycam core, byte-compatible with the web SDK's `clients/shycam` and sdk-android 0.4.21 (segment roots, record hashes, the record signer, `verifyRecords`/`verifySegments`, creator stream registration with one enrollment per stream).
- `TenantEnrollment.attestScope` takes `streamNonce` for cam scopes.

## 0.3.46

- Removed `CognitoSignIn` and `CognitoConfig`: a consumer app's sign-in is its own login, not Shyware's. Consumer apps use their own sign-in page (`Consumers/shared/mobile/ios` `AppSignIn` in the monorepo).

## 0.3.45

- `ChatMessage` has a public initializer (apps show their own queued message before the gate publishes it).

## 0.3.44

- `Messenger` (actor) and `MessengerCrypto`: a messenger on the shychat core, byte-compatible with the web SDK's `clients/messenger` and sdk-android 0.4.19. Each message gets a fresh ML-DSA-65 key and message nonce enrolled at `/enroll/oidc`, and is sealed with AES-256-GCM under the conversation key (AAD = scope). Write-only by default; `send(keep: true)` returns a `KeptMessage` for `unsend`. Live test `MessengerLiveTests` (opt-in, `SCYTALE_LIVE_DIR`).

## 0.3.43

- `CognitoSignIn.idToken()`: the OIDC ID token, kept with the access token and refreshed with it. Pass it to `enrollDeviceSecret(..., idToken:)`.

## 0.3.42

- `TenantEnrollmentClient.enrollDeviceSecret(..., idToken:)`: the account's sign-in ID token, which the enclave requires for tenants whose manifest names `auth.oidc`.

## 0.3.21

- `ShyConfig` decodes manifests that leave out fields the shyconfig schema makes optional: `api.requires_auth` (false), `identity.mode` (""), `identity.kyc_required` (false) and the whole `receipts` block (`ReceiptsConfig()`). bigglom's manifest failed to load before.

## 0.3.20

- `TenantEnrollmentClient`: a tenant app's Didit device credential against the shared enclave: `enrollDeviceSecret`, `attestScope` (the enclave's Ed25519 statement over device key, scope and identity_hash) and the Identus+ path (`requestPresentation`, `checkPresentation`, `awaitPresentation`). `TenantEnrollment.deviceProof` is the same HMAC the web SDK sends.
- `CredentialRecoveryClient`: ask a tenant's server to issue or revoke its membership credential (`requestCredential`, `revokeCredential`), signed by a per-request device key over the enclave's attestation.
- `DiditDeviceStore`: the device credential in the Keychain (this device only). `ShywareWipe.erase` deletes it.
- The in-app Identus holder is a separate package, `ShywareLLC/sdk-ios-identus`, so apps that never use Identus never resolve its dependencies.

## 0.3.12

- Approving a browser: `pendingWebSessions()`, `approveWebSession(id:code:)` and `denyWebSession(id:)` (relay `/web-sessions/*`). A browser signed in to the same account opens a session and shows a two-digit code; the app approves it under the same trust as recovery (App Attest over the body plus the device's presence verdict), and the browser may then change, withdraw or recover votes for about ten minutes. `PendingWebSession` is public.

## 0.3.11

- Recovery requests carry the device's own presence verdict (`device_presence`) in their App Attest–signed body: whether this app's default route runs through a tunnel, and whether its reduced-accuracy location is inside one of the relay's restricted regions. Only booleans leave the device. It answers a presence challenge the relay issues in responses the client already receives (cover traffic, posture, ballots), bound to the proxy-assessed country, so a request that hops or is replayed is refused.
- A device that is tunnelling, can't place itself, or is in a restricted region sends nothing: `startVoteRecovery` and `updateBallotReconciled` throw `DevicePresenceRefusal`. `castOrRecoverBallot`'s silent lookup never prompts for location and falls back to casting, so voting is never refused.
- `DevicePresence.assess(restrictedRegions:allowPrompt:)` and `VotingClient.setDevicePresenceProvider` are public. The app needs `NSLocationWhenInUseUsageDescription`.

## 0.3.10

- `EnclaveAttestationClient` seals every call with Oblivious HTTP (RFC 9458) when the shyconfig sets `identity.attestation_service_ohttp_key_config_hex`, posting to the service's `/ohttp` on the same pinned session. No plain fallback; a malformed pin fails the call.
- `ObliviousHTTP` and `BinaryHTTP` are public, for apps that seal their own requests.

## 0.3.9

- `KeychainVoterKeyStore.deleteLedgerKeys()` and `holdsLedgerKeys`: clear per-poll keys when a deployment starts a new ledger while keeping the device's enclave enrollment (`device-secret:<uid>`). `deleteAll()` also deletes the enrollment; the enclave enrolls a verification only once, so using it on a ledger change forces every participant to verify again.

## 0.3.0 (prepared; not published)

- Require the original beacon in every receipt and verification call; unsupported receipt formats are rejected.
- Authenticate App Attest registration with an injected fresh token provider; reject missing configured authentication.
- Default unassessed App Attest network signals to hostile.
- Extend optional signing support to wire, custody, contracts, shares, and betting clients. Structural validation remains enforced.

## 0.2.0

- Voting manifest validation accepts deployments without signing keys or KMS. Optional period-close attestations remain independent of the protocol's structural guarantees.
- Receipt verification derives the canonical ballot ID from decoded beacon and nonce bytes. Receipts without a beacon cannot verify.
- Write-only ballots retain receipts and newly generated voter keys in memory and request suppression of relay recovery records. Account-scoped Keychain stores prevent cross-account reuse.
- Runtime device/network safety fallbacks cannot be relaxed by a recoverable operator override.
- Decode canonical poll vote dictionaries and expose voter counts for count-match checks.
- Add authenticated off-chain recovery-data deletion. This requires a relay implementing `POST /recovery/delete`.

Existing unscoped Keychain receipts and keys are not automatically imported into an account's namespace. A deployment may require renewed device/identity verification when updating from earlier clients. Write-only session state is deliberately lost when the process exits.
