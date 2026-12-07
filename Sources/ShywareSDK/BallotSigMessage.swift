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
}
