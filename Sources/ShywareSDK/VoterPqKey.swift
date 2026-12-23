import CryptoKit
import Foundation

/// The ML-DSA-65 (FIPS 204) half of a hybrid voter key. Its seed is
/// HKDF-SHA256(Ed25519 seed, info "shyware-voter-mldsa65-v1"), the same on
/// web and Android. A quantum adversary holding the Ed25519 public key
/// recovers its secret scalar (SHA-512 of the seed), never the seed, so this
/// half stays out of reach. Nothing extra is stored. CryptoKit's ML-DSA
/// needs iOS 26 / macOS 26: earlier systems sign with Ed25519 alone.
struct VoterPqKey {
    static let seedInfo = "shyware-voter-mldsa65-v1"

    let publicKeyHex: String
    private let sign: (Data) throws -> Data

    init?(ed25519Seed: Data) {
        guard ed25519Seed.count == 32, #available(iOS 26.0, macOS 26.0, *) else { return nil }
        let seed = HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: ed25519Seed), salt: Data(),
                                          info: Data(Self.seedInfo.utf8), outputByteCount: 32)
        guard let key = try? MLDSA65.PrivateKey(seedRepresentation: seed.withUnsafeBytes { Data($0) }, publicKey: nil) else { return nil }
        publicKeyHex = key.publicKey.rawRepresentation.map { String(format: "%02x", $0) }.joined()
        sign = { try key.signature(for: $0) }
    }

    /// Pure ML-DSA-65, empty context, over the same bytes the Ed25519 half signs.
    func signature(for message: Data) throws -> Data { try sign(message) }
}
