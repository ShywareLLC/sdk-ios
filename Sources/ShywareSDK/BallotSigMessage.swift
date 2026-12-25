import CryptoKit
import Foundation

/// The messages a voter's device signs, matching `ballotrules` in
/// ShywareLLC/core. The choices are inside the signature, so nothing between
/// this device and the chain (relay, gateway, middlebox) can change which way
/// a ballot points without the signature failing.
public enum BallotSigMessage {
    /// The count, then each choice as its UTF-8 byte length and the choice,
    /// joined by "|" ("2|3:yes|2:no"; a withdrawal is "0").
    public static func encodeChoices(_ choices: [String]) -> String {
        ([String(choices.count)] + choices.map { "\($0.utf8.count):\($0)" }).joined(separator: "|")
    }

    public static func cast(nonce: String, pollId: String, choices: [String]) -> Data {
        Data((nonce + ":" + pollId + ":" + encodeChoices(choices)).utf8)
    }

    public static func update(nonce: String, pollId: String, choices: [String]) -> Data {
        Data(("update:" + nonce + ":" + pollId + ":" + encodeChoices(choices)).utf8)
    }

    /// A sealed poll's ballot commitment (core `ballotrules.SealedCommitment`):
    /// sha256("shyvoting-sealed-v1\0" + poll + "\0" + encoded choices + "\0" + salt), hex.
    public static func sealedCommitment(pollId: String, choices: [String], saltHex: String) -> String {
        SHA256.hash(data: Data(("shyvoting-sealed-v1\u{0}" + pollId + "\u{0}" + encodeChoices(choices) + "\u{0}" + saltHex).utf8))
            .map { String(format: "%02x", $0) }.joined()
    }

    /// A sealed cast or change: the commitment stands for the choices.
    public static func sealed(update: Bool, nonce: String, pollId: String, commitment: String) -> Data {
        Data(((update ? "update:" : "") + nonce + ":" + pollId + ":sealed:" + commitment).utf8)
    }

    /// Reveals a sealed ballot while its poll is paused.
    public static func reveal(ballotId: String, pollId: String, choices: [String], saltHex: String) -> Data {
        Data(("reveal:" + ballotId + ":" + pollId + ":" + encodeChoices(choices) + ":" + saltHex).utf8)
    }
}
