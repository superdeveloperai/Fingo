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
