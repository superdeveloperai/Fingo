import CryptoKit
import Foundation
import Security

public struct PairingStatusSnapshot: Equatable, Sendable {
    public let isActive: Bool
    public let code: String?
    public let remainingSeconds: Int
    public let failedAttempts: Int
    public let maxAttempts: Int
    public let lockedUntil: Date?

    public init(
        isActive: Bool,
        code: String?,
        remainingSeconds: Int,
        failedAttempts: Int,
        maxAttempts: Int,
        lockedUntil: Date?
    ) {
        self.isActive = isActive
        self.code = code
        self.remainingSeconds = remainingSeconds
        self.failedAttempts = failedAttempts
        self.maxAttempts = maxAttempts
        self.lockedUntil = lockedUntil
    }
}

public enum PasskeyVerifierError: Error, LocalizedError, Equatable {
    case invalidPairingTTL
    case invalidPairingCode
    case pairingLocked(until: Date)
    case challengeRateLimited

    public var errorDescription: String? {
        switch self {
        case .invalidPairingTTL:
            return "Pairing TTL must be between 1 and \(Int(ProtocolConstants.maxPairingTTLSeconds)) seconds"
        case .invalidPairingCode:
            return "Pairing code must be a non-empty 6-digit string"
        case .pairingLocked(let until):
            return "Pairing is temporarily locked out until \(until)"
        case .challengeRateLimited:
            return "Too many challenge requests; rate limit exceeded"
        }
    }
}

public final class PasskeyVerifier: @unchecked Sendable {
    private struct ActiveChallenge {
        let issuedAt: Date
        let issuedUptime: TimeInterval
        let timestamp: Int64
    }

    private struct PendingPairHandshake {
        let pairSessionId: Data
        let pairSessionIdB64: String
        let deviceId: String
        let deviceName: String?
        let clientEphemeralX963: Data
        let clientEphemeralX963B64: String
        let macEphemeralPrivateKey: P256.KeyAgreement.PrivateKey
        let macEphemeralX963: Data
        let macEphemeralX963B64: String
        let createdAt: Date
    }

    private struct PairingSession {
        let code: String
        let createdAt: Date
        let expiresAt: Date
        var failedAttempts: Int
        var nextAttemptAllowedAt: Date?
    }

    private struct AuthFailureState {
        var consecutiveFailures: Int = 0
        var nextAllowedAt: Date?
        var lockedUntil: Date?
        var lockoutLevel: Int = 0
    }

    private static let maxActiveChallenges = 64
    private static let maxPendingHandshakes = 8
    private static let handshakeTTLSeconds: TimeInterval = 30.0
    private static let challengeWindowSeconds: TimeInterval = 60.0
    private static let maxChallengesPerWindow = 20
    private static let maxPairInitsPerWindow = 20
    private static let pairingLockoutSeconds: TimeInterval = 60.0
    private static let authMaxFailedAttempts = 5
    private static let unpairedBucketMaxFailedAttempts = 10
    private static let unpairedBucketKey = "__unpaired__"
    private static let authBaseLockoutSeconds: TimeInterval = 30.0
    private static let authMaxLockoutSeconds: TimeInterval = 300.0

    private let storage: KeyStorage
    private let auditLogger: SecurityAuditLogger
    private let nowProvider: @Sendable () -> Date
    private let uptimeProvider: (@Sendable () -> TimeInterval)?
    private let lock = NSLock()

    private var _rssiThreshold: Int
    private var _requireRSSI: Bool
    private var activeChallenges: [String: ActiveChallenge] = [:]
    private var challengeIssuedHistory: [Date] = []
    private var pairInitHistory: [Date] = []
    private var pairingSession: PairingSession?
    private var pendingHandshakes: [String: PendingPairHandshake] = [:]
    private var pairingLockoutUntil: Date?
    private var authFailuresByDevice: [String: AuthFailureState] = [:]
    private var _onUnlockAuthorized: (@Sendable (String) -> Void)?
    private var _unlockExecutor: (@Sendable (String) -> String?)?
    private var _macInfoProvider: (@Sendable () -> MacDisplayInfo?)?
    private var _macIconProvider: (@Sendable () -> Data?)?
    private var iconWindowUntil: Date = .distantPast
    private var _onPairingStateChanged: (@Sendable (PairingStatusSnapshot) -> Void)?
    private var _onPairedDevicesChanged: (@Sendable () -> Void)?

    public let macId: String

    public var rssiThreshold: Int {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _rssiThreshold
        }
        set {
            let clamped = min(max(newValue, ProtocolConstants.minConfigurableRSSI), ProtocolConstants.maxConfigurableRSSI)
            lock.lock()
            _rssiThreshold = clamped
            lock.unlock()
            auditLogger.record(
                event: .configChanged,
                macId: macId,
                rssi: clamped,
                reason: "rssi_threshold_updated"
            )
        }
    }

    public var requireRSSI: Bool {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _requireRSSI
        }
        set {
            lock.lock()
            _requireRSSI = newValue
            lock.unlock()
            auditLogger.record(
                event: .configChanged,
                macId: macId,
                reason: "require_rssi=\(newValue)"
            )
        }
    }

    /// Performs the real unlock. Returns nil on success, or a short reason code when the Mac could not act
    /// (already unlocked, permission missing, ...). The phone is told the truth about the outcome.
    public var unlockExecutor: (@Sendable (String) -> String?)? {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _unlockExecutor
        }
        set {
            lock.lock()
            _unlockExecutor = newValue
            lock.unlock()
        }
    }

    /// Optional cosmetic info about this Mac (model/colour). Attached only to successful PAIR_ACK / AUTH_STATUS messages.
    public var macInfoProvider: (@Sendable () -> MacDisplayInfo?)? {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _macInfoProvider
        }
        set {
            lock.lock()
            _macInfoProvider = newValue
            lock.unlock()
        }
    }

    /// PNG of this Mac, offered once to a phone that just paired or unlocked (display only).
    public var macIconProvider: (@Sendable () -> Data?)? {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _macIconProvider
        }
        set {
            lock.lock()
            _macIconProvider = newValue
            lock.unlock()
        }
    }

    public var onUnlockAuthorized: (@Sendable (String) -> Void)? {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _onUnlockAuthorized
        }
        set {
            lock.lock()
            _onUnlockAuthorized = newValue
            lock.unlock()
        }
    }

    public var onPairingStateChanged: (@Sendable (PairingStatusSnapshot) -> Void)? {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _onPairingStateChanged
        }
        set {
            lock.lock()
            _onPairingStateChanged = newValue
            lock.unlock()
        }
    }

    public var onPairedDevicesChanged: (@Sendable () -> Void)? {
        get {
            lock.lock()
            defer { lock.unlock() }
            return _onPairedDevicesChanged
        }
        set {
            lock.lock()
            _onPairedDevicesChanged = newValue
            lock.unlock()
        }
    }

    public init(
        storage: KeyStorage,
        rssiThreshold: Int = ProtocolConstants.defaultRSSIThreshold,
        requireRSSI: Bool = false,
        auditLogger: SecurityAuditLogger = SecurityAuditLogger(),
        nowProvider: @escaping @Sendable () -> Date = { Date() },
        uptimeProvider: (@Sendable () -> TimeInterval)? = nil
    ) throws {
        self.storage = storage
        self._rssiThreshold = min(max(rssiThreshold, ProtocolConstants.minConfigurableRSSI), ProtocolConstants.maxConfigurableRSSI)
        self._requireRSSI = requireRSSI
        self.auditLogger = auditLogger
        self.nowProvider = nowProvider
        self.uptimeProvider = uptimeProvider
        self.macId = try storage.getOrCreateMacId()
    }

    /// Canonical signed payload binding nonce, macId, timestamp, and phone-measured RSSI.
    public static func canonicalPayload(
        nonceB64: String,
        macId: String,
        timestamp: Int64,
        rssi: Int? = nil
    ) -> Data {
        let rssiTag = rssi.map(String.init) ?? "none"
        let message = "\(ProtocolConstants.payloadPrefix)|\(nonceB64)|\(macId)|\(timestamp)|\(rssiTag)"
        return Data(message.utf8)
    }

    public static func randomBytes(count: Int) throws -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        guard status == errSecSuccess else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
        }
        return Data(bytes)
    }

    // MARK: - Pairing Mode & Auto-Expiry

    @discardableResult
    public func startPairing(
        ttlSeconds: TimeInterval = ProtocolConstants.defaultPairingTTLSeconds,
        fixedCode: String? = nil,
        overrideLockout: Bool = false
    ) throws -> String {
        guard ttlSeconds > 0, ttlSeconds <= ProtocolConstants.maxPairingTTLSeconds else {
            throw PasskeyVerifierError.invalidPairingTTL
        }
        let code: String
        if let fixedCode {
            guard fixedCode.count == 6, fixedCode.allSatisfy(\.isNumber) else {
                throw PasskeyVerifierError.invalidPairingCode
            }
            code = fixedCode
        } else {
            let bytes = try Self.randomBytes(count: 4)
            let raw = (UInt32(bytes[0]) << 24) | (UInt32(bytes[1]) << 16) | (UInt32(bytes[2]) << 8) | UInt32(bytes[3])
            code = String(format: "%06u", raw % 1_000_000)
        }

        let now = nowProvider()
        lock.lock()
        if !overrideLockout, let lockedUntil = pairingLockoutUntil, now < lockedUntil {
            lock.unlock()
            throw PasskeyVerifierError.pairingLocked(until: lockedUntil)
        }
        pairingLockoutUntil = nil
        pendingHandshakes.removeAll()
        pairingSession = PairingSession(
            code: code,
            createdAt: now,
            expiresAt: now.addingTimeInterval(ttlSeconds),
            failedAttempts: 0,
            nextAttemptAllowedAt: nil
        )
        let snapshot = makePairingSnapshotLocked(now: now)
        let stateCb = _onPairingStateChanged
        lock.unlock()

        auditLogger.record(event: .pairStart, macId: macId, reason: "ttl=\(Int(ttlSeconds))s")
        stateCb?(snapshot)
        return code
    }

    public func stopPairing(reason: String = "manual") {
        let now = nowProvider()
        lock.lock()
        let wasActive = pairingSession != nil
        pairingSession = nil
        pendingHandshakes.removeAll()
        let snapshot = makePairingSnapshotLocked(now: now)
        let stateCb = _onPairingStateChanged
        lock.unlock()

        if wasActive {
            auditLogger.record(event: .pairExpired, macId: macId, reason: reason)
        }
        stateCb?(snapshot)
    }

    @discardableResult
    public func expirePairingIfNeeded() -> Bool {
        let now = nowProvider()
        lock.lock()
        pruneHandshakesLocked(now: now)
        var expiredNow = false
        if let session = pairingSession, now > session.expiresAt {
            pairingSession = nil
            pendingHandshakes.removeAll()
            expiredNow = true
        }
        if let lockedUntil = pairingLockoutUntil, now >= lockedUntil {
            pairingLockoutUntil = nil
        }
        let snapshot = makePairingSnapshotLocked(now: now)
        let stateCb = _onPairingStateChanged
        lock.unlock()

        if expiredNow {
            auditLogger.record(event: .pairExpired, macId: macId, reason: "ttl_expired")
            stateCb?(snapshot)
        }
        return expiredNow
    }

    public func isPairingActive() -> Bool {
        pairingStatus().isActive
    }

    public func pairingStatus() -> PairingStatusSnapshot {
        let now = nowProvider()
        lock.lock()
        var expiredNow = false
        if let session = pairingSession, now > session.expiresAt {
            pairingSession = nil
            pendingHandshakes.removeAll()
            expiredNow = true
        }
        if let lockedUntil = pairingLockoutUntil, now >= lockedUntil {
            pairingLockoutUntil = nil
        }
        let snapshot = makePairingSnapshotLocked(now: now)
        let stateCb = _onPairingStateChanged
        lock.unlock()

        if expiredNow {
            auditLogger.record(event: .pairExpired, macId: macId, reason: "ttl_expired")
            stateCb?(snapshot)
        }
        return snapshot
    }

    private func makePairingSnapshotLocked(now: Date) -> PairingStatusSnapshot {
        if let session = pairingSession, now <= session.expiresAt {
            let remaining = max(0, Int(ceil(session.expiresAt.timeIntervalSince(now))))
            return PairingStatusSnapshot(
                isActive: true,
                code: session.code,
                remainingSeconds: remaining,
                failedAttempts: session.failedAttempts,
                maxAttempts: ProtocolConstants.maxPairingFailedAttempts,
                lockedUntil: pairingLockoutUntil
            )
        }
        return PairingStatusSnapshot(
            isActive: false,
            code: nil,
            remainingSeconds: 0,
            failedAttempts: 0,
            maxAttempts: ProtocolConstants.maxPairingFailedAttempts,
            lockedUntil: pairingLockoutUntil
        )
    }

    // MARK: - Pairing v2 Handshake (ECDH + PBKDF2 + HKDF + Mutual HMAC)

    public func handlePairInit(_ request: PairInitRequest) -> Data? {
        let encoder = JSONEncoder()
        let trimmedDeviceId = request.deviceId.trimmingCharacters(in: .whitespacesAndNewlines)
        let safeDeviceName = Self.sanitizeOptionalName(request.deviceName)
        guard request.type == "PAIR_INIT",
              Self.isValidDeviceId(trimmedDeviceId),
              let clientEphData = Data(base64Encoded: request.clientEphemeralX963B64),
              clientEphData.count == ProtocolConstants.x963PublicKeyByteLength,
              (try? P256.KeyAgreement.PublicKey(x963Representation: clientEphData)) != nil else {
            auditLogger.record(event: .pairDenied, deviceId: trimmedDeviceId, macId: macId, reason: "invalid_pair_init")
            return try? encoder.encode(
                PairAck(
                    status: "DENIED",
                    macId: macId,
                    reason: "invalid_pair_init",
                    errorCode: ProtocolErrorCode.malformedMessage.rawValue
                )
            )
        }

        let now = nowProvider()

        lock.lock()
        pruneHandshakesLocked(now: now)
        pairInitHistory.removeAll { now.timeIntervalSince($0) > Self.challengeWindowSeconds }
        if let lockedUntil = pairingLockoutUntil {
            if now < lockedUntil {
                lock.unlock()
                auditLogger.record(event: .pairDenied, deviceId: trimmedDeviceId, macId: macId, reason: "pairing_locked")
                return try? encoder.encode(
                    PairAck(
                        status: "DENIED",
                        macId: macId,
                        reason: "pairing_locked",
                        errorCode: ProtocolErrorCode.pairingLocked.rawValue
                    )
                )
            }
            pairingLockoutUntil = nil
        }

        guard let session = pairingSession else {
            lock.unlock()
            auditLogger.record(event: .pairDenied, deviceId: trimmedDeviceId, macId: macId, reason: "pairing_inactive")
            return try? encoder.encode(
                PairAck(
                    status: "DENIED",
                    macId: macId,
                    reason: "pairing_inactive",
                    errorCode: ProtocolErrorCode.pairingInactive.rawValue
                )
            )
        }
        if now > session.expiresAt {
            pairingSession = nil
            pendingHandshakes.removeAll()
            let stateCb = _onPairingStateChanged
            let snapshot = makePairingSnapshotLocked(now: now)
            lock.unlock()
            auditLogger.record(event: .pairExpired, macId: macId, reason: "ttl_expired")
            stateCb?(snapshot)
            return try? encoder.encode(
                PairAck(
                    status: "DENIED",
                    macId: macId,
                    reason: "pairing_expired",
                    errorCode: ProtocolErrorCode.pairingExpired.rawValue
                )
            )
        }

        if let nextAllowed = session.nextAttemptAllowedAt, now < nextAllowed {
            lock.unlock()
            auditLogger.record(event: .pairDenied, deviceId: trimmedDeviceId, macId: macId, reason: "rate_limited")
            return try? encoder.encode(
                PairAck(
                    status: "DENIED",
                    macId: macId,
                    reason: "rate_limited",
                    errorCode: ProtocolErrorCode.rateLimited.rawValue
                )
            )
        }

        if pairInitHistory.count >= Self.maxPairInitsPerWindow || pendingHandshakes.count >= Self.maxPendingHandshakes {
            lock.unlock()
            auditLogger.record(event: .pairDenied, deviceId: trimmedDeviceId, macId: macId, reason: "pair_init_rate_limited")
            return try? encoder.encode(
                PairAck(
                    status: "DENIED",
                    macId: macId,
                    reason: "rate_limited",
                    errorCode: ProtocolErrorCode.rateLimited.rawValue
                )
            )
        }
        pairInitHistory.append(now)
        lock.unlock()

        guard let pairSessionId = try? Self.randomBytes(count: ProtocolConstants.pairSessionIdByteLength) else {
            return try? encoder.encode(
                PairAck(
                    status: "DENIED",
                    macId: macId,
                    reason: "rng_error",
                    errorCode: ProtocolErrorCode.internalError.rawValue
                )
            )
        }
        let pairSessionIdB64 = pairSessionId.base64EncodedString()
        let macEphPrivate = P256.KeyAgreement.PrivateKey()
        let macEphX963 = macEphPrivate.publicKey.x963Representation
        let macEphX963B64 = macEphX963.base64EncodedString()

        let handshake = PendingPairHandshake(
            pairSessionId: pairSessionId,
            pairSessionIdB64: pairSessionIdB64,
            deviceId: trimmedDeviceId,
            deviceName: safeDeviceName,
            clientEphemeralX963: clientEphData,
            clientEphemeralX963B64: request.clientEphemeralX963B64,
            macEphemeralPrivateKey: macEphPrivate,
            macEphemeralX963: macEphX963,
            macEphemeralX963B64: macEphX963B64,
            createdAt: now
        )

        lock.lock()
        pendingHandshakes[pairSessionIdB64] = handshake
        lock.unlock()

        // Zero code-derived material is returned here to eliminate unauthenticated offline code oracles.
        let challenge = PairChallengeResponse(
            macId: macId,
            pairSessionIdB64: pairSessionIdB64,
            macEphemeralX963B64: macEphX963B64
        )
        return try? encoder.encode(challenge)
    }

    public func handlePairConfirm(_ request: PairConfirmRequest) -> PairAck {
        let trimmedDeviceId = request.deviceId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard request.type == "PAIR_CONFIRM",
              Self.isValidDeviceId(trimmedDeviceId),
              let keyData = Data(base64Encoded: request.publicKeyX963B64),
              keyData.count == ProtocolConstants.x963PublicKeyByteLength,
              (try? P256.Signing.PublicKey(x963Representation: keyData)) != nil,
              let clientProofData = Data(base64Encoded: request.clientProofB64),
              clientProofData.count == 32 else {
            auditLogger.record(event: .pairDenied, deviceId: trimmedDeviceId, macId: macId, reason: "invalid_pair_confirm")
            return PairAck(
                status: "DENIED",
                macId: macId,
                reason: "invalid_pair_confirm",
                errorCode: ProtocolErrorCode.malformedMessage.rawValue
            )
        }

        let now = nowProvider()

        lock.lock()
        pruneHandshakesLocked(now: now)

        if let lockedUntil = pairingLockoutUntil {
            if now < lockedUntil {
                lock.unlock()
                auditLogger.record(event: .pairDenied, deviceId: trimmedDeviceId, macId: macId, reason: "pairing_locked")
                return PairAck(
                    status: "DENIED",
                    macId: macId,
                    reason: "pairing_locked",
                    errorCode: ProtocolErrorCode.pairingLocked.rawValue
                )
            }
            pairingLockoutUntil = nil
        }

        guard var session = pairingSession else {
            lock.unlock()
            auditLogger.record(event: .pairDenied, deviceId: trimmedDeviceId, macId: macId, reason: "pairing_inactive")
            return PairAck(
                status: "DENIED",
                macId: macId,
                reason: "pairing_inactive",
                errorCode: ProtocolErrorCode.pairingInactive.rawValue
            )
        }

        if now > session.expiresAt {
            pairingSession = nil
            pendingHandshakes.removeAll()
            let stateCb = _onPairingStateChanged
            let snapshot = makePairingSnapshotLocked(now: now)
            lock.unlock()
            auditLogger.record(event: .pairExpired, macId: macId, reason: "ttl_expired")
            stateCb?(snapshot)
            return PairAck(
                status: "DENIED",
                macId: macId,
                reason: "pairing_expired",
                errorCode: ProtocolErrorCode.pairingExpired.rawValue
            )
        }

        guard let handshake = pendingHandshakes.removeValue(forKey: request.pairSessionIdB64),
              handshake.deviceId == trimmedDeviceId else {
            let (reason, errorCode) = registerPairingFailureLocked(session: &session, now: now)
            let stateCb = _onPairingStateChanged
            let snapshot = makePairingSnapshotLocked(now: now)
            lock.unlock()
            stateCb?(snapshot)
            return PairAck(status: "DENIED", macId: macId, reason: reason, errorCode: errorCode.rawValue)
        }

        if let nextAllowed = session.nextAttemptAllowedAt, now < nextAllowed {
            let (reason, errorCode) = registerPairingFailureLocked(session: &session, now: now, wasRateLimited: true)
            let stateCb = _onPairingStateChanged
            let snapshot = makePairingSnapshotLocked(now: now)
            lock.unlock()
            stateCb?(snapshot)
            return PairAck(status: "DENIED", macId: macId, reason: reason, errorCode: errorCode.rawValue)
        }
        lock.unlock()

        do {
            let clientEphPub = try P256.KeyAgreement.PublicKey(x963Representation: handshake.clientEphemeralX963)
            let sharedSecret = try handshake.macEphemeralPrivateKey.sharedSecretFromKeyAgreement(with: clientEphPub)
            let kPair = try PairingCrypto.derivePairingKey(
                sharedSecret: sharedSecret,
                code: session.code,
                pairSessionId: handshake.pairSessionId,
                clientEphemeralX963: handshake.clientEphemeralX963,
                macEphemeralX963: handshake.macEphemeralX963
            )

            let expectedClientTranscript = PairingCrypto.clientConfirmTranscript(
                macId: macId,
                pairSessionIdB64: handshake.pairSessionIdB64,
                deviceId: trimmedDeviceId,
                clientEphemeralX963B64: handshake.clientEphemeralX963B64,
                macEphemeralX963B64: handshake.macEphemeralX963B64,
                publicKeyX963B64: request.publicKeyX963B64
            )

            guard PairingCrypto.verifyProof(key: kPair, transcript: expectedClientTranscript, proof: clientProofData) else {
                lock.lock()
                if var currentSession = pairingSession, currentSession.code == session.code {
                    let (reason, errorCode) = registerPairingFailureLocked(session: &currentSession, now: now)
                    let stateCb = _onPairingStateChanged
                    let snapshot = makePairingSnapshotLocked(now: now)
                    lock.unlock()
                    stateCb?(snapshot)
                    return PairAck(status: "DENIED", macId: macId, reason: reason, errorCode: errorCode.rawValue)
                }
                lock.unlock()
                return PairAck(
                    status: "DENIED",
                    macId: macId,
                    reason: "pairing_inactive",
                    errorCode: ProtocolErrorCode.pairingInactive.rawValue
                )
            }

            let macTranscript = PairingCrypto.macConfirmTranscript(
                macId: macId,
                pairSessionIdB64: handshake.pairSessionIdB64,
                deviceId: trimmedDeviceId,
                clientEphemeralX963B64: handshake.clientEphemeralX963B64,
                macEphemeralX963B64: handshake.macEphemeralX963B64,
                publicKeyX963B64: request.publicKeyX963B64
            )
            let macProofB64 = PairingCrypto.computeProof(key: kPair, transcript: macTranscript).base64EncodedString()

            lock.lock()
            guard pairingSession?.code == session.code, now <= session.expiresAt else {
                lock.unlock()
                return PairAck(
                    status: "DENIED",
                    macId: macId,
                    reason: "pairing_inactive",
                    errorCode: ProtocolErrorCode.pairingInactive.rawValue
                )
            }
            let attested = request.keyAttestationSummary?.contains("HARDWARE") == true
                || request.keyAttestationSummary?.contains("STRONGBOX") == true
                || request.keyAttestationSummary?.contains("TEE") == true
            let resolvedName = Self.sanitizeOptionalName(request.deviceName) ?? handshake.deviceName
            try storage.savePublicKey(
                keyData,
                forDeviceId: trimmedDeviceId,
                deviceName: resolvedName,
                attested: attested,
                attestationSummary: request.keyAttestationSummary
            )
            try storage.saveChannelKey(ChannelCrypto.deriveKey(from: kPair), forDeviceId: trimmedDeviceId)
            pairingSession = nil
            pendingHandshakes.removeAll()
            let stateCb = _onPairingStateChanged
            let devicesCb = _onPairedDevicesChanged
            let snapshot = makePairingSnapshotLocked(now: now)
            lock.unlock()

            auditLogger.record(
                event: .pairSuccess,
                deviceId: trimmedDeviceId,
                macId: macId,
                reason: request.keyAttestationSummary ?? "paired"
            )
            stateCb?(snapshot)
            devicesCb?()
            return PairAck(
                status: "PAIRED",
                macId: macId,
                macProofB64: macProofB64,
                reason: "ok",
                errorCode: ProtocolErrorCode.ok.rawValue
            )
        } catch {
            auditLogger.record(event: .pairDenied, deviceId: trimmedDeviceId, macId: macId, reason: "pairing_storage_or_crypto_error")
            return PairAck(
                status: "DENIED",
                macId: macId,
                reason: "pairing_error",
                errorCode: ProtocolErrorCode.internalError.rawValue
            )
        }
    }

    private func registerPairingFailureLocked(
        session: inout PairingSession,
        now: Date,
        wasRateLimited: Bool = false
    ) -> (String, ProtocolErrorCode) {
        session.failedAttempts += 1
        if session.failedAttempts >= ProtocolConstants.maxPairingFailedAttempts {
            pairingSession = nil
            pendingHandshakes.removeAll()
            pairingLockoutUntil = now.addingTimeInterval(Self.pairingLockoutSeconds)
            auditLogger.record(event: .pairLocked, macId: macId, reason: "max_attempts_exceeded")
            return ("pairing_locked", .pairingLocked)
        }
        let backoff = pow(2.0, Double(session.failedAttempts - 1))
        session.nextAttemptAllowedAt = now.addingTimeInterval(backoff)
        pairingSession = session
        let reason = wasRateLimited ? "rate_limited" : "invalid_pairing_proof"
        let code: ProtocolErrorCode = wasRateLimited ? .rateLimited : .pairingProofInvalid
        auditLogger.record(event: .pairDenied, macId: macId, reason: "\(reason)_attempt_\(session.failedAttempts)")
        return (reason, code)
    }

    // MARK: - Challenge & Unlock Verification

    public func issueChallenge() throws -> ChallengeMessage {
        let now = nowProvider()
        let uptime = currentUptime(now: now)

        lock.lock()
        pruneExpiredChallengesLocked(now: now, uptime: uptime)
        challengeIssuedHistory.removeAll { now.timeIntervalSince($0) > Self.challengeWindowSeconds }
        if challengeIssuedHistory.count >= Self.maxChallengesPerWindow || activeChallenges.count >= Self.maxActiveChallenges {
            lock.unlock()
            auditLogger.record(event: .unlockDenied, macId: macId, reason: "challenge_rate_limited")
            throw PasskeyVerifierError.challengeRateLimited
        }

        let nonceData = try Self.randomBytes(count: ProtocolConstants.nonceByteLength)
        let nonceB64 = nonceData.base64EncodedString()
        let timestamp = Int64(now.timeIntervalSince1970)
        activeChallenges[nonceB64] = ActiveChallenge(issuedAt: now, issuedUptime: uptime, timestamp: timestamp)
        challengeIssuedHistory.append(now)
        lock.unlock()

        auditLogger.record(event: .challengeIssued, macId: macId, reason: "nonce_prefix=\(nonceB64.prefix(8))")
        return ChallengeMessage(nonceB64: nonceB64, macId: macId, timestamp: timestamp)
    }

    public func verifyAuthResponse(_ response: AuthResponse, rssi: Int? = nil) -> AuthStatus {
        let trimmedDeviceId = response.deviceId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard response.type == "AUTH_RESP", Self.isValidDeviceId(trimmedDeviceId) else {
            auditLogger.record(event: .unlockDenied, deviceId: trimmedDeviceId, macId: macId, reason: "invalid_type_or_device")
            return AuthStatus(
                status: "DENIED",
                reason: "invalid_type",
                errorCode: ProtocolErrorCode.malformedMessage.rawValue
            )
        }

        let now = nowProvider()
        let uptime = currentUptime(now: now)

        // Lockout & exponential backoff gate evaluated before challenge consumption / crypto.
        lock.lock()
        if let (earlyReason, earlyCode) = checkAuthRateLimitLocked(deviceId: trimmedDeviceId, now: now) {
            lock.unlock()
            auditLogger.record(event: .unlockDenied, deviceId: trimmedDeviceId, macId: macId, rssi: rssi ?? response.rssi, reason: earlyReason)
            return AuthStatus(status: "DENIED", reason: earlyReason, errorCode: earlyCode.rawValue)
        }
        let threshold = _rssiThreshold
        let mustHaveRSSI = _requireRSSI
        let challenge = activeChallenges.removeValue(forKey: response.nonceB64)
        lock.unlock()

        let effectiveRSSI: Int?
        switch (rssi, response.rssi) {
        case (let macRssi?, let clientRssi?):
            effectiveRSSI = min(macRssi, clientRssi)
        case (let macRssi?, nil):
            effectiveRSSI = macRssi
        case (nil, let clientRssi?):
            effectiveRSSI = clientRssi
        case (nil, nil):
            effectiveRSSI = nil
        }

        if mustHaveRSSI, effectiveRSSI == nil {
            auditLogger.record(event: .unlockDenied, deviceId: trimmedDeviceId, macId: macId, reason: "rssi_required")
            return AuthStatus(
                status: "DENIED",
                reason: "rssi_required",
                errorCode: ProtocolErrorCode.rssiRequired.rawValue
            )
        }

        if let effectiveRSSI, effectiveRSSI < threshold {
            auditLogger.record(event: .unlockDenied, deviceId: trimmedDeviceId, macId: macId, rssi: effectiveRSSI, reason: "rssi_below_threshold")
            return AuthStatus(
                status: "DENIED",
                reason: "rssi_below_threshold",
                errorCode: ProtocolErrorCode.rssiTooLow.rawValue
            )
        }

        guard let challenge else {
            let (reason, code) = recordAuthFailure(
                deviceId: trimmedDeviceId,
                now: now,
                baseReason: "unknown_or_used_nonce",
                baseCode: .nonceInvalidOrUsed
            )
            auditLogger.record(event: .unlockDenied, deviceId: trimmedDeviceId, macId: macId, rssi: effectiveRSSI, reason: reason)
            return AuthStatus(status: "DENIED", reason: reason, errorCode: code.rawValue)
        }

        let elapsedUptime = uptime - challenge.issuedUptime
        let nowEpoch = now.timeIntervalSince1970
        let timestampDelta = abs(nowEpoch - Double(response.timestamp))

        if uptimeProvider == nil {
            // Wall-clock mode (e.g. unit test clock without injected monotonic uptime).
            let wallAge = now.timeIntervalSince(challenge.issuedAt)
            if wallAge < 0 {
                let (reason, code) = recordAuthFailure(
                    deviceId: trimmedDeviceId,
                    now: now,
                    baseReason: "clock_skew_rejected",
                    baseCode: .clockSkew
                )
                auditLogger.record(event: .unlockDenied, deviceId: trimmedDeviceId, macId: macId, rssi: effectiveRSSI, reason: reason)
                return AuthStatus(status: "DENIED", reason: reason, errorCode: code.rawValue)
            }
            if wallAge > ProtocolConstants.nonceTTLSeconds ||
                timestampDelta > ProtocolConstants.nonceTTLSeconds ||
                response.timestamp != challenge.timestamp {
                let (reason, code) = recordAuthFailure(
                    deviceId: trimmedDeviceId,
                    now: now,
                    baseReason: "challenge_expired",
                    baseCode: .challengeExpired
                )
                auditLogger.record(event: .unlockDenied, deviceId: trimmedDeviceId, macId: macId, rssi: effectiveRSSI, reason: reason)
                return AuthStatus(status: "DENIED", reason: reason, errorCode: code.rawValue)
            }
        } else {
            // Production monotonic TTL check: resilient to small backward NTP adjustments while rejecting large clock skew.
            if elapsedUptime < 0 || timestampDelta > ProtocolConstants.maxClockSkewSeconds {
                let (reason, code) = recordAuthFailure(
                    deviceId: trimmedDeviceId,
                    now: now,
                    baseReason: "clock_skew_rejected",
                    baseCode: .clockSkew
                )
                auditLogger.record(event: .unlockDenied, deviceId: trimmedDeviceId, macId: macId, rssi: effectiveRSSI, reason: reason)
                return AuthStatus(status: "DENIED", reason: reason, errorCode: code.rawValue)
            }
            if elapsedUptime > ProtocolConstants.nonceTTLSeconds || response.timestamp != challenge.timestamp {
                let (reason, code) = recordAuthFailure(
                    deviceId: trimmedDeviceId,
                    now: now,
                    baseReason: "challenge_expired",
                    baseCode: .challengeExpired
                )
                auditLogger.record(event: .unlockDenied, deviceId: trimmedDeviceId, macId: macId, rssi: effectiveRSSI, reason: reason)
                return AuthStatus(status: "DENIED", reason: reason, errorCode: code.rawValue)
            }
        }

        let loadedKey: Data?
        do {
            loadedKey = try storage.loadPublicKey(forDeviceId: trimmedDeviceId)
        } catch KeychainError.integrityCheckFailed {
            auditLogger.record(event: .unlockDenied, deviceId: trimmedDeviceId, macId: macId, rssi: effectiveRSSI, reason: "key_integrity_failed")
            return AuthStatus(
                status: "DENIED",
                reason: "key_integrity_failed",
                errorCode: ProtocolErrorCode.keyIntegrityFailed.rawValue
            )
        } catch {
            auditLogger.record(event: .unlockDenied, deviceId: trimmedDeviceId, macId: macId, rssi: effectiveRSSI, reason: "keychain_error")
            return AuthStatus(
                status: "DENIED",
                reason: "keychain_error",
                errorCode: ProtocolErrorCode.internalError.rawValue
            )
        }

        // A revoked phone is refused even if its old key item could not be deleted from the Keychain.
        let usableKey: Data? = (loadedKey != nil && ((try? storage.isDeviceRevoked(trimmedDeviceId)) ?? false)) ? nil : loadedKey
        guard let keyData = usableKey else {
            let wasRevoked = (try? storage.isDeviceRevoked(trimmedDeviceId)) ?? false
            let baseReason = wasRevoked ? "device_revoked" : "unpaired_device"
            let baseCode: ProtocolErrorCode = wasRevoked ? .deviceRevoked : .deviceUnpaired
            // Also track in the global unpaired bucket to thwart random-deviceId brute-force rotation.
            let (reason, code) = recordAuthFailure(
                deviceId: trimmedDeviceId,
                now: now,
                baseReason: baseReason,
                baseCode: baseCode,
                alsoTrackUnpairedBucket: true
            )
            auditLogger.record(event: .unlockDenied, deviceId: trimmedDeviceId, macId: macId, rssi: effectiveRSSI, reason: reason)
            return AuthStatus(status: "DENIED", reason: reason, errorCode: code.rawValue)
        }

        guard let signatureData = Data(base64Encoded: response.signatureDerB64),
              signatureData.count <= ProtocolConstants.maxSignatureDerBytes else {
            let (reason, code) = recordAuthFailure(
                deviceId: trimmedDeviceId,
                now: now,
                baseReason: "invalid_signature_encoding",
                baseCode: .signatureInvalid
            )
            auditLogger.record(event: .unlockDenied, deviceId: trimmedDeviceId, macId: macId, rssi: effectiveRSSI, reason: reason)
            return AuthStatus(status: "DENIED", reason: reason, errorCode: code.rawValue)
        }

        do {
            let publicKey = try P256.Signing.PublicKey(x963Representation: keyData)
            let signature = try P256.Signing.ECDSASignature(derRepresentation: signatureData)
            // Signed payload binds the client-reported RSSI directly under ECDSA so relays cannot rewrite RSSI.
            let payload = Self.canonicalPayload(
                nonceB64: response.nonceB64,
                macId: macId,
                timestamp: response.timestamp,
                rssi: response.rssi
            )
            if publicKey.isValidSignature(signature, for: payload) {
                resetAuthFailures(deviceId: trimmedDeviceId)
                try? storage.markDeviceUsed(trimmedDeviceId, at: now)
                let devicesCb = onPairedDevicesChanged
                devicesCb?()
                auditLogger.record(event: .unlockAllowed, deviceId: trimmedDeviceId, macId: macId, rssi: effectiveRSSI, reason: "ok")
                return AuthStatus(status: "UNLOCKED", reason: "ok", errorCode: ProtocolErrorCode.ok.rawValue)
            } else {
                let (reason, code) = recordAuthFailure(
                    deviceId: trimmedDeviceId,
                    now: now,
                    baseReason: "invalid_signature",
                    baseCode: .signatureInvalid
                )
                auditLogger.record(event: .unlockDenied, deviceId: trimmedDeviceId, macId: macId, rssi: effectiveRSSI, reason: reason)
                return AuthStatus(status: "DENIED", reason: reason, errorCode: code.rawValue)
            }
        } catch {
            let (reason, code) = recordAuthFailure(
                deviceId: trimmedDeviceId,
                now: now,
                baseReason: "crypto_error",
                baseCode: .signatureInvalid
            )
            auditLogger.record(event: .unlockDenied, deviceId: trimmedDeviceId, macId: macId, rssi: effectiveRSSI, reason: reason)
            return AuthStatus(status: "DENIED", reason: reason, errorCode: code.rawValue)
        }
    }

    public func revokeDevice(_ deviceId: String) throws {
        try storage.deletePublicKey(forDeviceId: deviceId)
        lock.lock()
        authFailuresByDevice.removeValue(forKey: deviceId)
        let devicesCb = _onPairedDevicesChanged
        lock.unlock()
        auditLogger.record(event: .deviceRevoked, deviceId: deviceId, macId: macId, reason: "single_device_revoked")
        devicesCb?()
    }

    public func revokeAllDevices() throws {
        try storage.revokeAllDevices()
        lock.lock()
        authFailuresByDevice.removeAll()
        let devicesCb = _onPairedDevicesChanged
        lock.unlock()
        auditLogger.record(event: .deviceRevoked, macId: macId, reason: "all_devices_revoked")
        devicesCb?()
    }

    // MARK: - Encrypted channel

    private func channelKey(forKid kid: String) -> (deviceId: String, key: Data)? {
        for id in (try? storage.listPairedDeviceIds()) ?? [] {
            if let k = try? storage.loadChannelKey(forDeviceId: id), ChannelCrypto.keyId(k) == kid { return (id, k) }
        }
        return nil
    }

    private func clearRefusal(_ reason: String, _ code: ProtocolErrorCode) -> Data? {
        try? JSONEncoder().encode(AuthStatus(status: "DENIED", reason: reason, errorCode: code.rawValue))
    }

    /// Entry point for bytes arriving over Bluetooth. Only the two pairing messages may be cleartext (they carry public
    /// values and proofs only); everything else must be an AES-GCM envelope from a paired phone. Replies are encrypted
    /// with the same key. `processIncomingData` below is the plaintext pipeline that runs after decryption.
    public func processSecureData(_ data: Data, rssi: Int? = nil) -> Data? {
        if let env = ChannelCrypto.parse(data) {
            guard let (_, key) = channelKey(forKid: env.kid) else {
                auditLogger.record(event: .unlockDenied, macId: macId, reason: "unknown_channel_key")
                return clearRefusal("unknown_channel", .encryptionRequired)
            }
            guard let inner = ChannelCrypto.open(env, key: key, direction: .phoneToMac) else {
                auditLogger.record(event: .unlockDenied, macId: macId, reason: "channel_decrypt_failed")
                return nil   // forged/corrupted: say nothing
            }
            let icon = iconResponse(for: inner)
            if icon.isIconRequest {
                return icon.response.flatMap { ChannelCrypto.seal($0, key: key, direction: .macToPhone, binary: true) }
            }
            guard let out = processIncomingData(inner, rssi: rssi) else { return nil }
            return ChannelCrypto.seal(out, key: key, direction: .macToPhone)
        }
        guard let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let type = obj["type"] as? String, type == "PAIR_INIT" || type == "PAIR_CONFIRM" else {
            auditLogger.record(event: .unlockDenied, macId: macId, reason: "cleartext_refused")
            return clearRefusal("encryption_required", .encryptionRequired)
        }
        guard let out = processIncomingData(data, rssi: rssi) else { return nil }
        // A successful pairing ack is already encrypted: it carries the Mac's description.
        if type == "PAIR_CONFIRM", let o = (try? JSONSerialization.jsonObject(with: out)) as? [String: Any], o["status"] as? String == "PAIRED",
           let did = (obj["deviceId"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
           let key = try? storage.loadChannelKey(forDeviceId: did) {
            return ChannelCrypto.seal(out, key: key, direction: .macToPhone) ?? out
        }
        return out
    }

    public func processIncomingData(_ data: Data, rssi: Int? = nil) -> Data? {
        let icon = iconResponse(for: data)
        if icon.isIconRequest { return icon.response }
        guard let out = processIncomingCore(data, rssi: rssi) else { return nil }
        return attachMacInfo(to: out)
    }

    /// ICON_REQ: only within 45 s after this Mac told a phone "PAIRED"/"UNLOCKED", and only once per window.
    /// Reply = one JSON header line followed by the raw PNG bytes.
    private func iconResponse(for data: Data) -> (isIconRequest: Bool, response: Data?) {
        guard data.count < 512,
              let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              (obj["type"] as? String) == "ICON_REQ" else { return (false, nil) }
        lock.lock()
        let allowed = nowProvider() < iconWindowUntil
        let provider = _macIconProvider
        if allowed { iconWindowUntil = .distantPast }      // single use
        lock.unlock()
        guard allowed, let png = provider?(), png.count <= 64 * 1024,
              let want = obj["iconId"] as? String, want == MacModelDetector.iconId(for: png) else { return (true, nil) }
        let header = "{\"v\":\(ProtocolConstants.protocolVersion),\"type\":\"ICON_DATA\",\"iconId\":\"\(want)\",\"size\":\(png.count)}"
        return (true, Data(header.utf8) + png)
    }

    /// Adds `"mac": {...}` to a successful pairing ack or unlock status when a provider is set. Pure decoration.
    private func attachMacInfo(to data: Data) -> Data {
        guard let info = macInfoProvider?(),
              var obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let type = obj["type"] as? String, let status = obj["status"] as? String,
              (type == "PAIR_ACK" && status == "PAIRED") || (type == "AUTH_STATUS" && status == "UNLOCKED"),
              let infoData = try? JSONEncoder().encode(info),
              let infoObj = try? JSONSerialization.jsonObject(with: infoData)
        else { return data }
        obj["mac"] = infoObj
        lock.lock(); iconWindowUntil = nowProvider().addingTimeInterval(45); lock.unlock()
        return (try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])) ?? data
    }

    func processIncomingCore(_ data: Data, rssi: Int? = nil) -> Data? {
        let encoder = JSONEncoder()
        do {
            let message = try IncomingBLEMessage.decode(from: data)
            switch message {
            case .pairInit(let req):
                return handlePairInit(req)
            case .pairConfirm(let req):
                let ack = handlePairConfirm(req)
                return try encoder.encode(ack)
            case .legacyPairRequest(let legacy):
                auditLogger.record(
                    event: .pairDenied,
                    deviceId: legacy.deviceId,
                    macId: macId,
                    reason: "legacy_plaintext_pairing_disabled"
                )
                return try encoder.encode(
                    PairAck(
                        status: "DENIED",
                        macId: macId,
                        reason: "legacy_plaintext_pairing_disabled",
                        errorCode: ProtocolErrorCode.legacyPairingDisabled.rawValue
                    )
                )
            case .challengeRequest:
                do {
                    let challenge = try issueChallenge()
                    return try encoder.encode(challenge)
                } catch PasskeyVerifierError.challengeRateLimited {
                    return try encoder.encode(
                        AuthStatus(
                            status: "DENIED",
                            reason: "rate_limited",
                            errorCode: ProtocolErrorCode.rateLimited.rawValue
                        )
                    )
                }
            case .authResponse(let resp):
                let status = verifyAuthResponse(resp, rssi: rssi)
                if status.status == "UNLOCKED" {
                    let id = resp.deviceId.trimmingCharacters(in: .whitespacesAndNewlines)
                    onUnlockAuthorized?(id)
                    if let reason = unlockExecutor?(id) {
                        auditLogger.record(event: .unlockDenied, deviceId: id, macId: macId, reason: "mac_action_failed:\(reason)")
                        return try encoder.encode(
                            AuthStatus(status: "DENIED", reason: reason, errorCode: ProtocolErrorCode.unlockActionFailed.rawValue)
                        )
                    }
                }
                return try encoder.encode(status)
            }
        } catch ProtocolCodecError.payloadTooLarge {
            auditLogger.record(event: .unlockDenied, macId: macId, reason: "payload_too_large")
            return try? encoder.encode(
                AuthStatus(
                    status: "DENIED",
                    reason: "payload_too_large",
                    errorCode: ProtocolErrorCode.payloadTooLarge.rawValue
                )
            )
        } catch ProtocolCodecError.unsupportedProtocolVersion {
            auditLogger.record(event: .unlockDenied, macId: macId, reason: "unsupported_protocol_version")
            return try? encoder.encode(
                AuthStatus(
                    status: "DENIED",
                    reason: "unsupported_protocol_version",
                    errorCode: ProtocolErrorCode.unsupportedVersion.rawValue
                )
            )
        } catch {
            auditLogger.record(event: .unlockDenied, macId: macId, reason: "malformed_message")
            return try? encoder.encode(
                AuthStatus(
                    status: "DENIED",
                    reason: "malformed_message",
                    errorCode: ProtocolErrorCode.malformedMessage.rawValue
                )
            )
        }
    }

    // MARK: - Helpers

    private func currentUptime(now: Date) -> TimeInterval {
        uptimeProvider?() ?? now.timeIntervalSince1970
    }

    private func checkAuthRateLimitLocked(deviceId: String, now: Date) -> (String, ProtocolErrorCode)? {
        if let denial = checkBucketLocked(key: deviceId, maxAttempts: Self.authMaxFailedAttempts, now: now) {
            return denial
        }
        // Only apply unpaired global lockout if this device isn't currently paired or already tripped unpaired bucket.
        if let unpairedDenial = checkBucketLocked(
            key: Self.unpairedBucketKey,
            maxAttempts: Self.unpairedBucketMaxFailedAttempts,
            now: now,
            onlyLockout: true
        ) {
            // Check whether deviceId itself is paired? Only enforce unpaired bucket lockout if deviceId isn't paired.
            if (try? storage.loadPublicKey(forDeviceId: deviceId)) == nil {
                return unpairedDenial
            }
        }
        return nil
    }

    private func checkBucketLocked(
        key: String,
        maxAttempts: Int,
        now: Date,
        onlyLockout: Bool = false
    ) -> (String, ProtocolErrorCode)? {
        guard var state = authFailuresByDevice[key] else { return nil }
        if let lockedUntil = state.lockedUntil {
            if now < lockedUntil {
                return ("auth_locked", .authLocked)
            }
            state.lockedUntil = nil
            state.consecutiveFailures = 0
            authFailuresByDevice[key] = state
        }
        if !onlyLockout, let nextAllowed = state.nextAllowedAt, now < nextAllowed {
            state.consecutiveFailures += 1
            if state.consecutiveFailures >= maxAttempts {
                let dur = min(Self.authBaseLockoutSeconds * pow(2.0, Double(state.lockoutLevel)), Self.authMaxLockoutSeconds)
                state.lockedUntil = now.addingTimeInterval(dur)
                state.lockoutLevel = min(state.lockoutLevel + 1, 5)
                authFailuresByDevice[key] = state
                return ("auth_locked", .authLocked)
            }
            authFailuresByDevice[key] = state
            return ("rate_limited", .rateLimited)
        }
        return nil
    }

    private func recordAuthFailure(
        deviceId: String,
        now: Date,
        baseReason: String,
        baseCode: ProtocolErrorCode,
        alsoTrackUnpairedBucket: Bool = false
    ) -> (String, ProtocolErrorCode) {
        lock.lock()
        defer { lock.unlock() }
        let res = recordBucketFailureLocked(
            key: deviceId,
            maxAttempts: Self.authMaxFailedAttempts,
            now: now,
            baseReason: baseReason,
            baseCode: baseCode
        )
        if alsoTrackUnpairedBucket {
            let bucketRes = recordBucketFailureLocked(
                key: Self.unpairedBucketKey,
                maxAttempts: Self.unpairedBucketMaxFailedAttempts,
                now: now,
                baseReason: baseReason,
                baseCode: baseCode
            )
            if bucketRes.1 == .authLocked {
                return bucketRes
            }
        }
        return res
    }

    private func recordBucketFailureLocked(
        key: String,
        maxAttempts: Int,
        now: Date,
        baseReason: String,
        baseCode: ProtocolErrorCode
    ) -> (String, ProtocolErrorCode) {
        var state = authFailuresByDevice[key] ?? AuthFailureState()
        state.consecutiveFailures += 1
        if state.consecutiveFailures >= maxAttempts {
            let dur = min(Self.authBaseLockoutSeconds * pow(2.0, Double(state.lockoutLevel)), Self.authMaxLockoutSeconds)
            state.lockedUntil = now.addingTimeInterval(dur)
            state.lockoutLevel = min(state.lockoutLevel + 1, 5)
            authFailuresByDevice[key] = state
            return ("auth_locked", .authLocked)
        }
        if state.consecutiveFailures >= 2 {
            let backoff = pow(2.0, Double(state.consecutiveFailures - 2))
            state.nextAllowedAt = now.addingTimeInterval(backoff)
        }
        authFailuresByDevice[key] = state
        return (baseReason, baseCode)
    }

    private func resetAuthFailures(deviceId: String) {
        lock.lock()
        authFailuresByDevice.removeValue(forKey: deviceId)
        lock.unlock()
    }

    private func pruneExpiredChallengesLocked(now: Date, uptime: TimeInterval) {
        activeChallenges = activeChallenges.filter { _, entry in
            if uptimeProvider == nil {
                let age = now.timeIntervalSince(entry.issuedAt)
                return age >= 0 && age <= ProtocolConstants.nonceTTLSeconds
            } else {
                let elapsed = uptime - entry.issuedUptime
                return elapsed >= 0 && elapsed <= ProtocolConstants.nonceTTLSeconds
            }
        }
    }

    private func pruneHandshakesLocked(now: Date) {
        pendingHandshakes = pendingHandshakes.filter { _, entry in
            let age = now.timeIntervalSince(entry.createdAt)
            return age >= 0 && age <= Self.handshakeTTLSeconds
        }
    }

    private static func isValidDeviceId(_ deviceId: String) -> Bool {
        guard !deviceId.isEmpty, deviceId.count <= ProtocolConstants.maxDeviceIdLength else {
            return false
        }
        return deviceId.unicodeScalars.allSatisfy { scalar in
            scalar.value >= 0x20 && scalar.value < 0x7F
        }
    }

    private static func sanitizeOptionalName(_ name: String?) -> String? {
        guard let name else { return nil }
        let filtered = name.unicodeScalars.filter { $0.value >= 0x20 && $0.value < 0x7F }
        let trimmed = String(String.UnicodeScalarView(filtered))
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .prefix(ProtocolConstants.maxDeviceNameLength)
        return trimmed.isEmpty ? nil : String(trimmed)
    }
}
