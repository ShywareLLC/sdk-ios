# ShywareSDK — iOS

Swift Package for the iOS Shyware client SDK.  
Platforms: macOS 14+, iOS 17+ · Swift 5.9+

Also ships `DPIAHelpers`, the Swift proof/evidence helper target used by Stack 5 DPIA suites.

---

## Installation

### Swift Package Manager

Add to `Package.swift`:

```swift
.package(url: "https://github.com/ShywareLLC/sdk-ios.git", from: "0.3.3")
```

Or in Xcode: **File → Add Packages**, enter `https://github.com/ShywareLLC/sdk-ios.git`.

Then add the target dependency:

```swift
.product(name: "ShywareSDK", package: "ShywareSDK")
```

For DPIA proof/evidence suites, add:

```swift
.product(name: "DPIAHelpers", package: "ShywareSDK")
```

### Local (monorepo)

```swift
.package(path: "../shyware/sdk/ios")
```

---

## Clients

Each client is constructed from a `ShyConfig` manifest decoded from `shyconfig.json`.

| Client | Contract version | Domain |
|---|---|---|
| `VotingClient` | `shyvoting-v1` | Elections / referenda |
| `TenantBallot` | community tenants | Ballots on tenant polls (one vote step) |
| `TwoListSubmitter` | every core | The one submitter (dispatch, cover traffic, presence) |
| `Messenger` | `shychat-v1` | Conversations on the community ledger |
| `NotesClient` / `NotesWallet` | `shywire-v1` | Hidden-amount notes |
| `CamClient` | `shycam` | Creator and provider streams |
| `SealedProgram` | contracts, lots, bets | Sealed (or public) program records |
| `SealedVault` | `shystore-v1` | A signed-in account's sealed vault |

The legacy per-embodiment clients (`WireClient`, `SharesClient`, `CustodyClient`, `ContractsClient`, `StoreClient`, `StreamClient`, `ChatClient`, `BrowserClient`, `BetsClient`, `LotsClient`, `RestClient`) were removed in 0.3.77: every core now writes through the community ledger with the clients above.

---

## Foreground cover transport (0.3.1)

When `deployment.submission_dispatch` is `cover_traffic`, call
`startCoverTraffic()` on authenticated foreground session entry, independently
of voting, and `stopCoverTraffic()` on background or sign-out. Casts and updates
then occupy fixed transport slots at `cover_traffic_rate` requests per minute.
The relay must expose the matching `/dispatch` receiving filter. iOS background
execution is not a promise of continuous traffic; test the shipped app on a device.

## Quick start — shyvoting

```swift
import ShywareSDK

let config = ShyConfig(
    contractVersion: "shyvoting-v1",
    app: AppConfig(id: "your-app-id"),
    api: APIConfig(baseURL: "https://vote.yourdomain.com"),
    identity: IdentityConfig(provider: "didit", mode: "stable_person_id"),
    signing: SigningConfig(required: false, backend: "none"),
    anonLayer: AnonLayerConfig(blackBoxRequired: true,
        requiredFlows: ["poll_read", "ballot_build", "ballot_submit", "receipt_verify"]),
    receipts: ReceiptsConfig(),
    deployment: DeploymentConfig()
)

let client = try VotingClient.from(
    config,
    // Required when the relay is deployed with --firebase-creds, which gates
    // EVERY POST route (including /ballots) behind a Firebase JWT check,
    // independent of api.auth_scheme -- see the doc comment on
    // VotingClient.from in VotingClient.swift for the full rationale (this
    // is a separate, stackable gate from app_attest device attestation, not
    // an alternative to it).
    firebaseIDTokenProvider: { try await Auth.auth().currentUser?.getIDToken() }
)

// Cast a ballot (L1 + L2 two-list atomic write)
let ballot = try await client.castBallot(
    pollId: "poll-2026-general",
    choice: "yes",
    input: .didit(personId: "user-didit-person-id"),
    diditSessionId: "the-persons-current-didit-session-id"
)
// ballot.ballotId    — server-assigned direction-free identifier (List 1)
// ballot.ballotNonce — local nonce for inclusion-proof recovery

// Change your mind, or rescind entirely -- both reuse the SAME per-poll
// device key as the original cast (persisted in the Keychain automatically,
// see "Per-poll key persistence" below), so the chain recognizes it as an
// update to the existing vote rather than a second, duplicate one.
try await client.updateBallot(pollId: "poll-2026-general", newChoices: ["no"])
try await client.rescindBallot(pollId: "poll-2026-general")
```

### Per-poll key persistence

`buildBallot`/`castBallot` persist each poll's per-poll Ed25519 signing key in
the Keychain (`KeychainVoterKeyStore`, device-bound, same accessibility as
`KeychainReceiptStore`) and reuse it on every later call for that `pollId`,
rather than generating a fresh one every time. This matters beyond avoiding
redundant work: the IDV attestation enclave's one-time-use-per-poll replay
guard permanently rejects a *second* key for a poll it's already signed for —
so if a client ever generated a fresh key on every retry, the very first
failed attempt (even one unrelated to the key itself) would permanently
orphan that poll for the user's Didit session. Don't bypass this store by
constructing your own `Curve25519.Signing.PrivateKey()` for ballot signing.

---

## Key types

### `ShyConfig`

The top-level manifest. Decodes from `shyconfig.json` via `JSONDecoder` or
`ShyConfig.dpia(contractVersion:app:api:...)` for test fixtures.

Optional domain blocks (`wire`, `custody`, `store`, etc.) are decoded only when
present; absent blocks produce `nil`.

### `IdentityInput`

```swift
public enum IdentityInput {
    case didit(personId: String)
    case diditJourney(journeyId: String)
    case wallet(address: String)
    case identus(subjectId: String)
    case raw(value: String)
}
```

### `BallotResult` (VotingClient)

```swift
public struct BallotResult {
    public let ballotId: String      // server-assigned List-1 direction-free identifier
    public let ballotNonce: String   // local nonce; used for ballot-inclusion proof
    public let identityHash: String  // H(commitment || pollId) — never sent to IDV
    public let txJson: String        // full transaction payload (audit trail)
}
```

---

## Write-only posture

```swift
import ShywareSDK

var signals = RuntimeSignals()
signals.playIntegrity    = RuntimeSignals.PlayIntegritySignal(available: true, passed: true)
signals.deviceAttestation = RuntimeSignals.DeviceAttestationSignal(trusted: true)
signals.network          = RuntimeSignals.NetworkSignal(hostile: false)

let posture = resolveEffectivePosture(manifest: config, signals: signals)
if posture.writeOnly {
    // suppress all readback — only the direction-free ballot/transfer ID is retained
}
```

Fallback triggers are declared in `deployment.runtime_fallbacks`:

| Trigger | Field |
|---|---|
| Play Integrity unavailable or failed | `write_only_on_missing_play_integrity` |
| Device attestation untrusted | `write_only_on_untrusted_device_attestation` |
| Hostile network detected | `write_only_on_hostile_network` |
| HSM unavailable | `write_only_on_hsm_unavailable` |

---

## Testing — DevBypassURLProtocol

For DPIA / integration tests that need to inject per-user auth headers without
modifying the SDK call sites:

```swift
// In setUp()
DevBypassURLProtocol.aliceToken   = cognitoToken
DevBypassURLProtocol.aliceDevUid  = "alice-domain:alice:\(run)"
DevBypassURLProtocol.activeUser   = "alice"
URLProtocol.registerClass(DevBypassURLProtocol.self)

// In tearDown()
URLProtocol.unregisterClass(DevBypassURLProtocol.self)
```

> **Note:** `async URLSession.data(for:)` does not reliably invoke registered
> `URLProtocol` subclasses on macOS 15. All SDK HTTP methods use
> `dataTask(with:completionHandler:)` wrapped in `withCheckedThrowingContinuation`
> to ensure the protocol intercepts correctly.

---

## App Attest registration

For a Firebase-authenticated relay, pass `registrationTokenProvider` to
`AppAttestProvider` to return a fresh ID token. Missing configured authentication
rejects registration. Unknown networks default hostile in `resolveSignals`;
App Attest does not establish network safety. Release 0.3.3 adds biometric new-device recovery as a patch. It is the current release tag;
superseded tags, including 0.4.0, have been removed.

## Manifest validation

Each `Client.from()` call validates the manifest and throws `ShywareError.invalidManifest`
if the contract version, required flows, signing configuration, or domain block are absent or incorrect.

---

## DPIA / GDPR note

This SDK implements structural anonymity by write architecture: the L1 submission
record and L2 identity record share no join key at the protocol layer.  
See `patent/mainhub/dpia/` for the full GDPR Data Protection Impact Assessment,
per-domain evidence artifacts, and the EDPB DPIA template output.

## New-device voting recovery (0.3.3)

Call `startVoteRecovery(pollId:enrollmentSessionId:)` to create a fresh biometric session using a public key generated locally on this device. After the provider redirects back, call `setVoteRecoverySession(pollId:sessionId:)` and retry the reconciled operation. The authority verifies the real biometric result; a redirect is not authorization. The original device key is neither needed nor replaced. Recovery session references remain in memory and clear with the session. The server gates lookup on current assessed location, request-bound App Attest and dual authority approval.

The fixed-size cover responses carry the relay’s current location-policy assessment. The SDK applies it before retaining a new receipt; unknown or restricted network exits force write-only behavior. This is an IP-country assessment, not proof of physical location.

## Organizations and proposals (0.3.22)

`TenantBallot` and `OrgClient` are the device side of a tenant's polls on a shared ledger (the web
SDK's `orgRoles`, `tenantGovernance` and `twoListRoutes` core `voting`): fetch a grant, enroll the
poll's key with `awaitPresentation(…, grant:)` (the weight comes back in `ScopeAttestation.weight`),
then `TenantBallot.cast` / `change` and `OrgClient.submitBallot`. Keep the poll's key in
`KeychainVoterKeyStore`. After an erase, `TenantBallot.recoverAndChange` changes the earlier ballot:
the enclave gives its identity approval (`authorizeRecovery`) and the tenant's RA its reconciliation co-signature.


## Post-quantum Oblivious HTTP (0.3.23)

`identity.attestation_service_ohttp_key_configs_hex` lists the attestation
service's key configurations, most preferred first, as its `GET /ohttp-keys`
serves them. `EnclaveAttestationClient` (and `VotingClient`, which builds one)
seals to the first this device supports: X-Wing (MLKEM768-X25519, KEM
`0x647a`) with AES-256-GCM on iOS 26 / macOS 26 and later, else DHKEM(X25519)
with AES-128-GCM. A recording of X-Wing traffic stays sealed against a future
quantum computer as long as either ML-KEM-768 or X25519 holds. When the list is
absent, the singular `attestation_service_ohttp_key_config_hex` is used as
before. `ObliviousHTTP.preferredConfig(_:)` makes the same choice for other
gateways.

## Post-quantum browser approval (0.3.24)

A browser can now show a v2 approval code, `shyware-approve:v2:<session>.<code>.<commitment>`.
The commitment is the SHA-256 of the browser's X-Wing key; the key itself comes
through the relay (`PendingWebSession.browserKeyXWing`) and is used only if it
matches what the phone scanned. `BrowserDelegation.parseQR` reads both versions,
and `VotingClient.approveWebSession(browserKey:)` takes either: given a
commitment it fetches the key, checks it, and seals the credential with HPKE
X-Wing / AES-256-GCM (`BrowserDelegation.sealV2`, iOS 26 and later). On older
iOS the approval still goes through, and the browser verifies on its own.

## ML-DSA-65 below iOS 26 (0.3.33)

Ballot and device keys (`VoterKey`) are ML-DSA-65 only. On iOS 26 / macOS 26
and later they use CryptoKit's `MLDSA65`; on iOS 17–25 and macOS 14–25 they use
the same `@noble/post-quantum` code as the web SDK, bundled
(`Resources/mldsa/noble-mldsa65.js`, rebuilt with `scripts/mldsa-js/build.sh`)
and run in JavaScriptCore, which every iOS ships: no web view, no network.
Randomness comes from `SecRandomCopyBytes`. Both engines give the same key from
the same 32-byte seed (the cross-platform vector) and verify each other's
signatures. The key is kept as its seed either way (`KeychainVoterKeyStore`),
in software, as with CryptoKit's seed representation.

Below 26, Oblivious HTTP still falls back to DHKEM(X25519): signatures are
post-quantum on every supported iOS, transport sealing only from 26.

## Device integrity tripwire (0.3.34)

`DeviceIntegrity.assess()` gathers signs of careless tampering (injected tweak
libraries, jailbreak files, `DYLD_INSERT_LIBRARIES`, a writable path outside the
sandbox) and the SHA-256 of the main executable's `__TEXT` as mapped in memory.
`AppAttestProvider.reportIntegrity(relay:idToken:)` sends it to the relay's
`POST /attest/integrity` under an assertion covering its bytes. The relay suspends
the key on any signal, or on a code hash a supermajority of other keys on the
same build don't share. A suspended key's votes count write-only and its claims
are ignored. A hooked app can lie in this report: it catches tweaks that don't
hide. The relay's memory of each key (assertion counter, accounts per key) and a
Didit scan cover the rest. Simulator and debug builds send no signals or hash.
A suspension is the member registry's, whoever triggered it, on Thumbprint's chain
and on every community tenant. Registering binds first: the phone binds its App Attest
key to its leaf at the enclave (`DeviceMemory.bind`: the relay's signed key token from
`POST /attest/key-token`, the leaf and the identity proof, over Oblivious HTTP, so the
relay never sees the leaf next to the key), then sends the registration. On Thumbprint
set `VotingClient.setDeviceBinding(provider:idToken:)` first (a phone that supports App
Attest won't register without it, `DeviceBindingRequired`); tenants bind in
`NotesWallet.connect` (`DeviceMemory.bindTenant`). The binding counts once the
registration is published, and the relay refuses a key without one, as it refuses a
suspended key: write-only never admits either. A tripped bound key suspends the leaf on
chain (tx 17, signed by the enclave, broadcast by the relay). `DeviceSuspension.suspend` (Thumbprint: `VotingClient.suspendDevices`) is
the person's own suspension, and reinstatement the one way back for both (tx 19): the
enclave signs after the identity check, the config's RA co-signs once, and the tx is
posted (`DeviceSuspension.finish`). On Thumbprint the identity check is a fresh Didit scan
matched to the account's enrollment portrait: `startDeviceReinstate(enrollmentSessionId:relay:idToken:)`,
open the returned URL, then `completeDeviceReinstate(sessionId:enrollmentSessionId:reinstate:...)`
naming this phone's leaf (`VotingClient.membershipCommitment`); Thumbprint's relay is its RA.
On tenants, `DeviceSuspension.reinstate` (a fresh Didit scan on Didit tenants);
`NotesWallet.resumeThisDevice` reinstates. Normal phones never scan to read.

## Approving a browser on every tenant (0.3.97)

A browser has no device attestation, so a tenant whose manifest names its app takes a
browser's write only under a web session the app approved (core `api/guard/websession.go`,
the module Thumbprint's relay uses too). The browser shows a two-digit code; the app lists
the account's waiting browsers (`TwoListSubmitter.pendingWebSessions`) and approves one with
its code (`approveWebSession(id:code:)`): the request carries this phone's App Attest
assertion over its exact bytes and its presence verdict against the ledger's challenge.
From outside the restricted regions the browser may read back what it writes; from inside
one, tunnelling or unplaced, it may only write. `denyWebSession(id:)` refuses it. A write
with neither an attestation nor an approved session is refused, never admitted write-only.

Since 0.3.98 a browser registers as a device of the tenant's member registry (web
`clients/browserDevice`): its session names its registry leaf (`PendingWebSession.commitment`;
show `commitmentLabel` beside the code, as the browser does), and the approval must name the
same leaf: `approveWebSession(id:code:commitment:)`. The browser's writes then carry a one-time
membership proof, never the session or the account.

## This phone as a registered device of the tenant (0.3.99)

`TenantDevice` is the phone's side for every store, chat and cam tenant (Keybox, Theoretical,
Informant, Scytale, Pass); the notes wallets and Thumbprint's VotingClient keep their own
person-bound leaves. Make one at sign-in and pass it to the clients (`SealedVault`, `Messenger`,
`CamClient`, or any `TwoListSubmitter` via `device:`): its one App Attest key, under the members
mount (`<apiBase>/api/members`), signs every write, and the phone registers before its first
write. A registration binds the key to the leaf at the enclave first, then submits the attested
registration; so a registered phone is never left unbound, and a leaf that left the registry is
suspended (reinstate it from Devices), never silently registered again. Without App Attest (a
simulator) the phone writes nothing. The identity check is the config's: the sign-in's ID token by
default, or `proof` and `enroll` for a Didit tenant.

`BrowserApprovalView(device:appName:)` is the one approve-a-browser screen: it lists the
account's waiting browsers with the leaf each shows, takes the two-digit code, and approves with
the phone's assertion naming that leaf (`approveBrowser(_:code:)`), or denies.
