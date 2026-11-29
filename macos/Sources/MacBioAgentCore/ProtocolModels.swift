import Foundation

public enum ProtocolConstants {
    public static let protocolVersion = 2

    public static let serviceUUID = "6E400001-B5A3-F393-E0A9-E50E24DCCA9E"
    public static let challengeCharacteristicUUID = "6E400002-B5A3-F393-E0A9-E50E24DCCA9E"
    public static let responseCharacteristicUUID = "6E400003-B5A3-F393-E0A9-E50E24DCCA9E"

    public static let payloadPrefix = "MACBIOUNLOCK-V2"
    public static let pairingInfoString = "MACBIOUNLOCK-PAIR-V2"
    public static let pbkdf2SaltPrefix = "MACBIO-PAIR-PBKDF2|"
    public static let pbkdf2Iterations = 20_000
    public static let pairSessionIdByteLength = 16

    public static let nonceByteLength = 32
    public static let nonceTTLSeconds: TimeInterval = 20.0
    public static let maxClockSkewSeconds: TimeInterval = 20.0
    public static let defaultPairingTTLSeconds: TimeInterval = 180.0
    public static let maxPairingTTLSeconds: TimeInterval = 300.0
    public static let maxPairingFailedAttempts = 5

    public static let defaultRSSIThreshold = -70
    public static let minConfigurableRSSI = -100
    public static let maxConfigurableRSSI = -30
    public static let x963PublicKeyByteLength = 65

    public static let maxIncomingMessageBytes = 4096
    public static let maxJSONNestingDepth = 16
    public static let maxDeviceIdLength = 64
    public static let maxDeviceNameLength = 64
    public static let maxSignatureDerBytes = 128

    public static let maxAuditLogBytes = 1_048_576
    public static let maxRotatedAuditFiles = 3
    public static let maxAgentLogBytes = 1_048_576
    public static let maxRotatedAgentLogFiles = 3
}

public enum ProtocolErrorCode: String, Codable, Equatable, Sendable {
    case ok = "E_OK"
    case pairingInactive = "E_PAIRING_INACTIVE"
    case pairingExpired = "E_PAIRING_EXPIRED"
    case pairingLocked = "E_PAIRING_LOCKED"
    case pairingProofInvalid = "E_PAIRING_PROOF_INVALID"
    case legacyPairingDisabled = "E_LEGACY_PAIRING_DISABLED"
    case rateLimited = "E_RATE_LIMITED"
    case authLocked = "E_AUTH_LOCKED"
    case rssiRequired = "E_RSSI_REQUIRED"
    case rssiTooLow = "E_RSSI_TOO_LOW"
    case nonceInvalidOrUsed = "E_NONCE_INVALID_OR_USED"
    case challengeExpired = "E_CHALLENGE_EXPIRED"
    case clockSkew = "E_CLOCK_SKEW"
    case deviceUnpaired = "E_DEVICE_UNPAIRED"
    case deviceRevoked = "E_DEVICE_REVOKED"
    case keyIntegrityFailed = "E_KEY_INTEGRITY_FAILED"
    case signatureInvalid = "E_SIGNATURE_INVALID"
    case unsupportedVersion = "E_UNSUPPORTED_VERSION"
    case payloadTooLarge = "E_PAYLOAD_TOO_LARGE"
    case malformedMessage = "E_MALFORMED_MESSAGE"
    case internalError = "E_INTERNAL_ERROR"
    case unlockActionFailed = "E_UNLOCK_ACTION_FAILED"
    case encryptionRequired = "E_ENCRYPTION_REQUIRED"
}

// MARK: - Pairing v2 Messages (Zero Plaintext Code Transmission)

public struct PairInitRequest: Codable, Equatable, Sendable {
    public let v: Int
    public let type: String
    public let deviceId: String
    public let deviceName: String?
    public let clientEphemeralX963B64: String

    private enum CodingKeys: String, CodingKey {
        case v, type, deviceId, deviceName, clientEphemeralX963B64
    }

    public init(
        v: Int = ProtocolConstants.protocolVersion,
        type: String = "PAIR_INIT",
        deviceId: String,
        deviceName: String? = nil,
        clientEphemeralX963B64: String
    ) {
        self.v = v
        self.type = type
        self.deviceId = deviceId
        self.deviceName = deviceName
        self.clientEphemeralX963B64 = clientEphemeralX963B64
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.v = try c.decodeIfPresent(Int.self, forKey: .v) ?? ProtocolConstants.protocolVersion
        self.type = try c.decode(String.self, forKey: .type)
        self.deviceId = try c.decode(String.self, forKey: .deviceId)
        self.deviceName = try c.decodeIfPresent(String.self, forKey: .deviceName)
        self.clientEphemeralX963B64 = try c.decode(String.self, forKey: .clientEphemeralX963B64)
    }
}

public struct PairChallengeResponse: Codable, Equatable, Sendable {
    public let v: Int
    public let type: String
    public let macId: String
    public let pairSessionIdB64: String
    public let macEphemeralX963B64: String

    private enum CodingKeys: String, CodingKey {
        case v, type, macId, pairSessionIdB64, macEphemeralX963B64
    }

    public init(
        v: Int = ProtocolConstants.protocolVersion,
        type: String = "PAIR_CHALLENGE",
        macId: String,
        pairSessionIdB64: String,
        macEphemeralX963B64: String
    ) {
        self.v = v
        self.type = type
        self.macId = macId
        self.pairSessionIdB64 = pairSessionIdB64
        self.macEphemeralX963B64 = macEphemeralX963B64
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.v = try c.decodeIfPresent(Int.self, forKey: .v) ?? ProtocolConstants.protocolVersion
        self.type = try c.decode(String.self, forKey: .type)
        self.macId = try c.decode(String.self, forKey: .macId)
        self.pairSessionIdB64 = try c.decode(String.self, forKey: .pairSessionIdB64)
        self.macEphemeralX963B64 = try c.decode(String.self, forKey: .macEphemeralX963B64)
    }
}

public struct PairConfirmRequest: Codable, Equatable, Sendable {
    public let v: Int
    public let type: String
    public let pairSessionIdB64: String
    public let deviceId: String
    public let deviceName: String?
    public let publicKeyX963B64: String
    public let clientProofB64: String
    public let keyAttestationSummary: String?

    private enum CodingKeys: String, CodingKey {
        case v, type, pairSessionIdB64, deviceId, deviceName, publicKeyX963B64, clientProofB64, keyAttestationSummary
    }

    public init(
        v: Int = ProtocolConstants.protocolVersion,
        type: String = "PAIR_CONFIRM",
        pairSessionIdB64: String,
        deviceId: String,
        deviceName: String? = nil,
        publicKeyX963B64: String,
        clientProofB64: String,
        keyAttestationSummary: String? = nil
    ) {
        self.v = v
        self.type = type
        self.pairSessionIdB64 = pairSessionIdB64
        self.deviceId = deviceId
        self.deviceName = deviceName
        self.publicKeyX963B64 = publicKeyX963B64
        self.clientProofB64 = clientProofB64
        self.keyAttestationSummary = keyAttestationSummary
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.v = try c.decodeIfPresent(Int.self, forKey: .v) ?? ProtocolConstants.protocolVersion
        self.type = try c.decode(String.self, forKey: .type)
        self.pairSessionIdB64 = try c.decode(String.self, forKey: .pairSessionIdB64)
        self.deviceId = try c.decode(String.self, forKey: .deviceId)
        self.deviceName = try c.decodeIfPresent(String.self, forKey: .deviceName)
        self.publicKeyX963B64 = try c.decode(String.self, forKey: .publicKeyX963B64)
        self.clientProofB64 = try c.decode(String.self, forKey: .clientProofB64)
        self.keyAttestationSummary = try c.decodeIfPresent(String.self, forKey: .keyAttestationSummary)
    }
}

/// Legacy plaintext pairing packet retained only to decode & hard-reject with `legacy_plaintext_pairing_disabled`.
public struct LegacyPairRequest: Codable, Equatable, Sendable {
    public let type: String
    public let deviceId: String?
    public let publicKeyX963B64: String?
    public let code: String?
}

public struct PairAck: Codable, Equatable, Sendable {
    public let v: Int
    public let type: String
    public let status: String
    public let macId: String
    public let macProofB64: String?
    public let reason: String?
    public let errorCode: String?

    private enum CodingKeys: String, CodingKey {
        case v, type, status, macId, macProofB64, reason, errorCode
    }

    public init(
        v: Int = ProtocolConstants.protocolVersion,
        type: String = "PAIR_ACK",
        status: String,
        macId: String,
        macProofB64: String? = nil,
        reason: String? = nil,
        errorCode: String? = nil
    ) {
        self.v = v
        self.type = type
        self.status = status
        self.macId = macId
        self.macProofB64 = macProofB64
        self.reason = reason
        self.errorCode = errorCode
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.v = try c.decodeIfPresent(Int.self, forKey: .v) ?? ProtocolConstants.protocolVersion
        self.type = try c.decode(String.self, forKey: .type)
        self.status = try c.decode(String.self, forKey: .status)
        self.macId = try c.decode(String.self, forKey: .macId)
        self.macProofB64 = try c.decodeIfPresent(String.self, forKey: .macProofB64)
        self.reason = try c.decodeIfPresent(String.self, forKey: .reason)
        self.errorCode = try c.decodeIfPresent(String.self, forKey: .errorCode)
    }
}

// MARK: - Unlock Challenge-Response Messages

public struct ChallengeRequest: Codable, Equatable, Sendable {
    public let v: Int
    public let type: String

    private enum CodingKeys: String, CodingKey {
        case v, type
    }

    public init(v: Int = ProtocolConstants.protocolVersion, type: String = "CHALLENGE_REQ") {
        self.v = v
        self.type = type
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.v = try c.decodeIfPresent(Int.self, forKey: .v) ?? ProtocolConstants.protocolVersion
        self.type = try c.decode(String.self, forKey: .type)
    }
}

public struct ChallengeMessage: Codable, Equatable, Sendable {
    public let v: Int
    public let type: String
    public let nonceB64: String
    public let macId: String
    public let timestamp: Int64

    private enum CodingKeys: String, CodingKey {
        case v, type, nonceB64, macId, timestamp
    }

    public init(
        v: Int = ProtocolConstants.protocolVersion,
        type: String = "CHALLENGE",
        nonceB64: String,
        macId: String,
        timestamp: Int64
    ) {
        self.v = v
        self.type = type
        self.nonceB64 = nonceB64
        self.macId = macId
        self.timestamp = timestamp
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.v = try c.decodeIfPresent(Int.self, forKey: .v) ?? ProtocolConstants.protocolVersion
        self.type = try c.decode(String.self, forKey: .type)
        self.nonceB64 = try c.decode(String.self, forKey: .nonceB64)
        self.macId = try c.decode(String.self, forKey: .macId)
        self.timestamp = try c.decode(Int64.self, forKey: .timestamp)
    }
}

public struct AuthResponse: Codable, Equatable, Sendable {
    public let v: Int
    public let type: String
    public let deviceId: String
    public let nonceB64: String
    public let timestamp: Int64
    public let signatureDerB64: String
    public let rssi: Int?

    private enum CodingKeys: String, CodingKey {
        case v, type, deviceId, nonceB64, timestamp, signatureDerB64, rssi
    }

    public init(
        v: Int = ProtocolConstants.protocolVersion,
        type: String = "AUTH_RESP",
        deviceId: String,
        nonceB64: String,
        timestamp: Int64,
        signatureDerB64: String,
        rssi: Int? = nil
    ) {
        self.v = v
        self.type = type
        self.deviceId = deviceId
        self.nonceB64 = nonceB64
        self.timestamp = timestamp
        self.signatureDerB64 = signatureDerB64
        self.rssi = rssi
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.v = try c.decodeIfPresent(Int.self, forKey: .v) ?? ProtocolConstants.protocolVersion
        self.type = try c.decode(String.self, forKey: .type)
        self.deviceId = try c.decode(String.self, forKey: .deviceId)
        self.nonceB64 = try c.decode(String.self, forKey: .nonceB64)
        self.timestamp = try c.decode(Int64.self, forKey: .timestamp)
        self.signatureDerB64 = try c.decode(String.self, forKey: .signatureDerB64)
        self.rssi = try c.decodeIfPresent(Int.self, forKey: .rssi)
    }
}

public struct AuthStatus: Codable, Equatable, Sendable {
    public let v: Int
    public let type: String
    public let status: String
    public let reason: String
    public let errorCode: String?

    private enum CodingKeys: String, CodingKey {
        case v, type, status, reason, errorCode
    }

    public init(
        v: Int = ProtocolConstants.protocolVersion,
        type: String = "AUTH_STATUS",
        status: String,
        reason: String,
        errorCode: String? = nil
    ) {
        self.v = v
        self.type = type
        self.status = status
        self.reason = reason
        self.errorCode = errorCode
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.v = try c.decodeIfPresent(Int.self, forKey: .v) ?? ProtocolConstants.protocolVersion
        self.type = try c.decode(String.self, forKey: .type)
        self.status = try c.decode(String.self, forKey: .status)
        self.reason = try c.decode(String.self, forKey: .reason)
        self.errorCode = try c.decodeIfPresent(String.self, forKey: .errorCode)
    }
}

// MARK: - Envelope & Validation

private struct MessageTypeEnvelope: Decodable {
    let v: Int?
    let type: String
}

public enum IncomingBLEMessage: Equatable, Sendable {
    case pairInit(PairInitRequest)
    case pairConfirm(PairConfirmRequest)
    case legacyPairRequest(LegacyPairRequest)
    case challengeRequest(ChallengeRequest)
    case authResponse(AuthResponse)

    public static func validateJSONBoundaries(_ data: Data) throws {
        guard !data.isEmpty else {
            throw ProtocolCodecError.emptyPayload
        }
        guard data.count <= ProtocolConstants.maxIncomingMessageBytes else {
            throw ProtocolCodecError.payloadTooLarge(data.count)
        }
        guard String(data: data, encoding: .utf8) != nil else {
            throw ProtocolCodecError.invalidUTF8
        }

        // Fast bounded scan rejecting non-object roots and deeply nested DoS JSON payloads.
        var sawOpeningBrace = false
        var depth = 0
        var inString = false
        var escaped = false

        for byte in data {
            if inString {
                if escaped {
                    escaped = false
                } else if byte == 0x5C { // '\'
                    escaped = true
                } else if byte == 0x22 { // '"'
                    inString = false
                }
                continue
            }

            switch byte {
            case 0x20, 0x09, 0x0A, 0x0D:
                continue
            case 0x22: // '"'
                if !sawOpeningBrace { throw ProtocolCodecError.malformedStructure }
                inString = true
            case 0x7B, 0x5B: // '{' or '['
                if !sawOpeningBrace {
                    guard byte == 0x7B else { throw ProtocolCodecError.malformedStructure }
                    sawOpeningBrace = true
                }
                depth += 1
                if depth > ProtocolConstants.maxJSONNestingDepth {
                    throw ProtocolCodecError.nestingTooDeep(depth)
                }
            case 0x7D, 0x5D: // '}' or ']'
                depth -= 1
                if depth < 0 {
                    throw ProtocolCodecError.malformedStructure
                }
            default:
                if !sawOpeningBrace {
                    throw ProtocolCodecError.malformedStructure
                }
            }
        }

        guard sawOpeningBrace, depth == 0, !inString else {
            throw ProtocolCodecError.malformedStructure
        }
    }

    public static func decode(from data: Data) throws -> IncomingBLEMessage {
        try validateJSONBoundaries(data)
        let decoder = JSONDecoder()
        let envelope = try decoder.decode(MessageTypeEnvelope.self, from: data)
        if let version = envelope.v, version != ProtocolConstants.protocolVersion {
            throw ProtocolCodecError.unsupportedProtocolVersion(version)
        }
        switch envelope.type {
        case "PAIR_INIT":
            return .pairInit(try decoder.decode(PairInitRequest.self, from: data))
        case "PAIR_CONFIRM":
            return .pairConfirm(try decoder.decode(PairConfirmRequest.self, from: data))
        case "PAIR_REQ":
            return .legacyPairRequest(try decoder.decode(LegacyPairRequest.self, from: data))
        case "CHALLENGE_REQ":
            return .challengeRequest(try decoder.decode(ChallengeRequest.self, from: data))
        case "AUTH_RESP":
            return .authResponse(try decoder.decode(AuthResponse.self, from: data))
        default:
            throw ProtocolCodecError.unknownMessageType(envelope.type)
        }
    }
}

public enum ProtocolCodecError: Error, LocalizedError, Equatable {
    case emptyPayload
    case payloadTooLarge(Int)
    case invalidUTF8
    case malformedStructure
    case nestingTooDeep(Int)
    case unsupportedProtocolVersion(Int)
    case unknownMessageType(String)

    public var errorDescription: String? {
        switch self {
        case .emptyPayload:
            return "Empty BLE payload"
        case .payloadTooLarge(let count):
            return "BLE payload exceeded limit (\(count) bytes)"
        case .invalidUTF8:
            return "BLE payload is not valid UTF-8"
        case .malformedStructure:
            return "Malformed JSON structure"
        case .nestingTooDeep(let depth):
            return "JSON nesting depth exceeded limit (\(depth))"
        case .unsupportedProtocolVersion(let version):
            return "Unsupported protocol version: \(version)"
        case .unknownMessageType(let type):
            return "Unknown protocol message type: \(type)"
        }
    }
}
