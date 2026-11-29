import CommonCrypto
import CryptoKit
import Foundation

public enum PairingCryptoError: Error, LocalizedError, Equatable {
    case pbkdf2Failed(Int32)
    case emptyPairingCode
    case invalidEphemeralKey

    public var errorDescription: String? {
        switch self {
        case .pbkdf2Failed(let code):
            return "PBKDF2 key derivation failed with status \(code)"
        case .emptyPairingCode:
            return "Pairing code must not be empty"
        case .invalidEphemeralKey:
            return "Invalid ephemeral P-256 public key"
        }
    }
}

public enum PairingCrypto {
    public static func stretchPairingCode(
        _ code: String,
        pairSessionId: Data,
        iterations: Int = ProtocolConstants.pbkdf2Iterations
    ) throws -> Data {
        guard !code.isEmpty else {
            throw PairingCryptoError.emptyPairingCode
        }
        let passwordBytes = Array(code.utf8)
        var salt = Array(ProtocolConstants.pbkdf2SaltPrefix.utf8)
        salt.append(contentsOf: pairSessionId)

        var derived = [UInt8](repeating: 0, count: 32)
        let status: Int32 = passwordBytes.withUnsafeBytes { passRaw in
            salt.withUnsafeBytes { saltRaw in
                let passPtr = passRaw.bindMemory(to: Int8.self).baseAddress
                let saltPtr = saltRaw.bindMemory(to: UInt8.self).baseAddress
                return CCKeyDerivationPBKDF(
                    CCPBKDFAlgorithm(kCCPBKDF2),
                    passPtr,
                    passwordBytes.count,
                    saltPtr,
                    salt.count,
                    CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                    UInt32(iterations),
                    &derived,
                    derived.count
                )
            }
        }
        guard status == kCCSuccess else {
            throw PairingCryptoError.pbkdf2Failed(status)
        }
        return Data(derived)
    }

    public static func derivePairingKey(
        sharedSecret: SharedSecret,
        code: String,
        pairSessionId: Data,
        clientEphemeralX963: Data,
        macEphemeralX963: Data
    ) throws -> SymmetricKey {
        let stretchedCode = try stretchPairingCode(code, pairSessionId: pairSessionId)
        var ikmData = sharedSecret.withUnsafeBytes { Data($0) }
        ikmData.append(stretchedCode)

        var saltData = Data()
        saltData.append(clientEphemeralX963)
        saltData.append(macEphemeralX963)

        let infoData = Data(ProtocolConstants.pairingInfoString.utf8)
        let key = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: ikmData),
            salt: saltData,
            info: infoData,
            outputByteCount: 32
        )
        ikmData.resetBytes(in: 0..<ikmData.count)
        return key
    }

    public static func clientConfirmTranscript(
        macId: String,
        pairSessionIdB64: String,
        deviceId: String,
        clientEphemeralX963B64: String,
        macEphemeralX963B64: String,
        publicKeyX963B64: String
    ) -> Data {
        let text = "CLIENT-CONFIRM|\(macId)|\(pairSessionIdB64)|\(deviceId)|\(clientEphemeralX963B64)|\(macEphemeralX963B64)|\(publicKeyX963B64)"
        return Data(text.utf8)
    }

    public static func macConfirmTranscript(
        macId: String,
        pairSessionIdB64: String,
        deviceId: String,
        clientEphemeralX963B64: String,
        macEphemeralX963B64: String,
        publicKeyX963B64: String
    ) -> Data {
        let text = "MAC-CONFIRM|\(macId)|\(pairSessionIdB64)|\(deviceId)|\(clientEphemeralX963B64)|\(macEphemeralX963B64)|\(publicKeyX963B64)"
        return Data(text.utf8)
    }

    public static func computeProof(key: SymmetricKey, transcript: Data) -> Data {
        Data(HMAC<SHA256>.authenticationCode(for: transcript, using: key))
    }

    public static func verifyProof(key: SymmetricKey, transcript: Data, proof: Data) -> Bool {
        HMAC<SHA256>.isValidAuthenticationCode(proof, authenticating: transcript, using: key)
    }

    public static func computeSASCode(key: SymmetricKey) -> String {
        let tag = Data(HMAC<SHA256>.authenticationCode(for: Data("SAS-V2".utf8), using: key))
        let val = (UInt32(tag[0]) << 24) | (UInt32(tag[1]) << 16) | (UInt32(tag[2]) << 8) | UInt32(tag[3])
        return String(format: "%06u", val % 1_000_000)
    }

    public static func publicKeyFingerprint(_ x963Data: Data) -> String {
        let digest = SHA256.hash(data: x963Data)
        return digest.prefix(8).map { String(format: "%02x", $0) }.joined()
    }
}


/// Per-pairing encrypted channel (AES-256-GCM). Key = HKDF(kPair, "fingo-channel-v1"), known only to the paired phone and this Mac.
/// Envelope: {"v":3,"type":"ENC","kid":…,"n":b64 12-byte IV,"c":b64 ciphertext‖tag}. Binary variant (`ENC_BIN`) is the same
/// header with "size" followed by raw ciphertext‖tag bytes, used for the picture so frames stay small.
public enum ChannelCrypto {
    public enum Direction: String { case phoneToMac = "p2m", macToPhone = "m2p" }

    public struct Envelope { public let kid: String; public let iv: Data; public let sealed: Data }

    public static func deriveKey(from kPair: SymmetricKey) -> Data {
        let k = HKDF<SHA256>.deriveKey(inputKeyMaterial: kPair, salt: Data(), info: Data("fingo-channel-v1".utf8), outputByteCount: 32)
        return k.withUnsafeBytes { Data($0) }
    }

    public static func keyId(_ key: Data) -> String {
        Data(SHA256.hash(data: key)).prefix(8).map { String(format: "%02x", $0) }.joined()
    }

    static func aad(kid: String, _ dir: Direction) -> Data { Data("fingo-v3|\(kid)|\(dir.rawValue)".utf8) }

    /// Returns the wire bytes. `binary` selects the ENC_BIN layout.
    public static func seal(_ plaintext: Data, key: Data, direction: Direction, binary: Bool = false, iv: Data? = nil) -> Data? {
        let kid = keyId(key)
        guard let nonce = try? iv.map({ try AES.GCM.Nonce(data: $0) }) ?? AES.GCM.Nonce(),
              let box = try? AES.GCM.seal(plaintext, using: SymmetricKey(data: key), nonce: nonce, authenticating: aad(kid: kid, direction)) else { return nil }
        let ivData = Data(nonce)
        let sealed = box.ciphertext + box.tag
        var obj: [String: Any] = ["v": 3, "type": binary ? "ENC_BIN" : "ENC", "kid": kid, "n": ivData.base64EncodedString()]
        if binary { obj["size"] = sealed.count } else { obj["c"] = sealed.base64EncodedString() }
        guard let head = try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys]) else { return nil }
        return binary ? head + sealed : head
    }

    /// Parses a JSON `ENC` envelope; nil if `data` is anything else.
    public static func parse(_ data: Data) -> Envelope? {
        guard data.count < 8192,
              let o = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              (o["type"] as? String) == "ENC", (o["v"] as? Int) == 3,
              let kid = o["kid"] as? String, let n = (o["n"] as? String).flatMap({ Data(base64Encoded: $0) }),
              let c = (o["c"] as? String).flatMap({ Data(base64Encoded: $0) }), n.count == 12, c.count >= 16 else { return nil }
        return Envelope(kid: kid, iv: n, sealed: c)
    }

    public static func open(_ env: Envelope, key: Data, direction: Direction) -> Data? {
        guard keyId(key) == env.kid, env.sealed.count >= 16,
              let nonce = try? AES.GCM.Nonce(data: env.iv),
              let box = try? AES.GCM.SealedBox(nonce: nonce, ciphertext: env.sealed.dropLast(16), tag: env.sealed.suffix(16)) else { return nil }
        return try? AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: aad(kid: env.kid, direction))
    }
}
