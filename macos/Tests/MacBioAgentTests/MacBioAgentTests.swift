import CryptoKit
import Foundation
import XCTest
@testable import MacBioAgentCore

private final class TestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var _now: Date
    private var _uptime: TimeInterval

    init(_ date: Date = Date(timeIntervalSince1970: 1_732_885_000), uptime: TimeInterval = 1000.0) {
        self._now = date
        self._uptime = uptime
    }

    var now: Date {
        get { lock.lock(); defer { lock.unlock() }; return _now }
        set { lock.lock(); _now = newValue; lock.unlock() }
    }

    var uptime: TimeInterval {
        get { lock.lock(); defer { lock.unlock() }; return _uptime }
        set { lock.lock(); _uptime = newValue; lock.unlock() }
    }

    func advance(by seconds: TimeInterval) {
        lock.lock()
        _now = _now.addingTimeInterval(seconds)
        if seconds > 0 {
            _uptime += seconds
        }
        lock.unlock()
    }

    func skewWallClockOnly(by seconds: TimeInterval) {
        lock.lock()
        _now = _now.addingTimeInterval(seconds)
        lock.unlock()
    }
}

private final class MockUnlocker: ScreenUnlocking, @unchecked Sendable {
    private let lock = NSLock()
    private var _locked: Bool = true
    private var _accessible: Bool = true
    private var _touchIDResult: Result<Void, Error> = .success(())
    private var _unlockCalls: [Bool] = []
    private var _result: Result<String, Error> = .success("mock-unlocked")

    var locked: Bool {
        get { lock.lock(); defer { lock.unlock() }; return _locked }
        set { lock.lock(); _locked = newValue; lock.unlock() }
    }

    var accessible: Bool {
        get { lock.lock(); defer { lock.unlock() }; return _accessible }
        set { lock.lock(); _accessible = newValue; lock.unlock() }
    }

    var touchIDResult: Result<Void, Error> {
        get { lock.lock(); defer { lock.unlock() }; return _touchIDResult }
        set { lock.lock(); _touchIDResult = newValue; lock.unlock() }
    }

    var unlockCalls: [Bool] {
        lock.lock(); defer { lock.unlock() }; return _unlockCalls
    }

    func isScreenLocked() -> Bool { locked }
    func isAccessibilityTrusted(prompt: Bool) -> Bool { accessible }
    func verifyTouchIDGateIfRequired(reason: String) -> Result<Void, Error> { touchIDResult }

    func unlock(dryRun: Bool) -> Result<String, Error> {
        lock.lock()
        _unlockCalls.append(dryRun)
        let res = _result
        lock.unlock()
        return res
    }
}

private final class MockBiometricGate: BiometricAuthenticating, @unchecked Sendable {
    var available: Bool = true
    var outcome: Result<Void, Error> = .success(())
    var calls: [String] = []

    func isAvailable() -> Bool { available }
    func authenticate(reason: String) -> Result<Void, Error> {
        calls.append(reason)
        return outcome
    }
}

private func performClientPairingV2(
    verifier: PasskeyVerifier,
    deviceId: String,
    identityKey: P256.Signing.PrivateKey,
    code: String,
    tamperPublicKeyInConfirm: P256.Signing.PrivateKey? = nil,
    tamperProof: Bool = false
) throws -> (ack: PairAck, wireBytes: [Data], macProofValid: Bool) {
    let ephPrivate = P256.KeyAgreement.PrivateKey()
    let ephX963 = ephPrivate.publicKey.x963Representation
    let ephX963B64 = ephX963.base64EncodedString()

    let initReq = PairInitRequest(deviceId: deviceId, clientEphemeralX963B64: ephX963B64)
    let initBytes = try JSONEncoder().encode(initReq)
    guard let challengeBytes = verifier.processIncomingData(initBytes) else {
        throw NSError(domain: "Test", code: 1, userInfo: [NSLocalizedDescriptionKey: "Missing PAIR_CHALLENGE"])
    }

    if let ack = try? JSONDecoder().decode(PairAck.self, from: challengeBytes), ack.type == "PAIR_ACK" {
        return (ack, [initBytes, challengeBytes], false)
    }

    let challenge = try JSONDecoder().decode(PairChallengeResponse.self, from: challengeBytes)
    let macEphData = try XCTUnwrap(Data(base64Encoded: challenge.macEphemeralX963B64))
    let macEphPub = try P256.KeyAgreement.PublicKey(x963Representation: macEphData)
    let pairSessionId = try XCTUnwrap(Data(base64Encoded: challenge.pairSessionIdB64))

    let sharedSecret = try ephPrivate.sharedSecretFromKeyAgreement(with: macEphPub)
    let kPair = try PairingCrypto.derivePairingKey(
        sharedSecret: sharedSecret,
        code: code,
        pairSessionId: pairSessionId,
        clientEphemeralX963: ephX963,
        macEphemeralX963: macEphData
    )

    let identityX963B64 = (tamperPublicKeyInConfirm ?? identityKey).publicKey.x963Representation.base64EncodedString()
    let realIdentityX963B64 = identityKey.publicKey.x963Representation.base64EncodedString()
    let clientTranscript = PairingCrypto.clientConfirmTranscript(
        macId: challenge.macId,
        pairSessionIdB64: challenge.pairSessionIdB64,
        deviceId: deviceId,
        clientEphemeralX963B64: ephX963B64,
        macEphemeralX963B64: challenge.macEphemeralX963B64,
        publicKeyX963B64: realIdentityX963B64
    )
    var proof = PairingCrypto.computeProof(key: kPair, transcript: clientTranscript)
    if tamperProof {
        proof[0] ^= 0xFF
    }

    let confirmReq = PairConfirmRequest(
        pairSessionIdB64: challenge.pairSessionIdB64,
        deviceId: deviceId,
        publicKeyX963B64: identityX963B64,
        clientProofB64: proof.base64EncodedString(),
        keyAttestationSummary: "TEE_TEST"
    )
    let confirmBytes = try JSONEncoder().encode(confirmReq)
    let ackBytes = try XCTUnwrap(verifier.processIncomingData(confirmBytes))
    let ack = try JSONDecoder().decode(PairAck.self, from: ackBytes)

    var macProofValid = false
    if let macProofB64 = ack.macProofB64, let macProof = Data(base64Encoded: macProofB64) {
        let macTranscript = PairingCrypto.macConfirmTranscript(
            macId: challenge.macId,
            pairSessionIdB64: challenge.pairSessionIdB64,
            deviceId: deviceId,
            clientEphemeralX963B64: ephX963B64,
            macEphemeralX963B64: challenge.macEphemeralX963B64,
            publicKeyX963B64: identityX963B64
        )
        macProofValid = PairingCrypto.verifyProof(key: kPair, transcript: macTranscript, proof: macProof)
    }

    return (ack, [initBytes, challengeBytes, confirmBytes, ackBytes], macProofValid)
}

private final class ExecutorCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var n = 0
    func bump() { lock.lock(); n += 1; lock.unlock() }
    var count: Int { lock.lock(); defer { lock.unlock() }; return n }
}

final class MacBioAgentTests: XCTestCase {

    func testPairingV2NeverTransmitsCodeRejectsLegacyAndAuthenticatesMutually() throws {
        let storage = InMemoryKeyStorage(macId: "mac-test-001")
        let clock = TestClock()
        let verifier = try PasskeyVerifier(storage: storage, nowProvider: { clock.now })
        let identityKey = P256.Signing.PrivateKey()

        // Inactive pairing -> DENIED
        let inactive = try performClientPairingV2(
            verifier: verifier,
            deviceId: "pixel-9",
            identityKey: identityKey,
            code: "123456"
        )
        XCTAssertEqual(inactive.ack.status, "DENIED")
        XCTAssertEqual(inactive.ack.reason, "pairing_inactive")

        let code = try verifier.startPairing(ttlSeconds: 60, fixedCode: "654321")

        // Legacy plaintext PAIR_REQ must be hard-rejected even with the exact right code!
        let legacyBytes = Data("""
        {"type":"PAIR_REQ","deviceId":"pixel-9","publicKeyX963B64":"\(identityKey.publicKey.x963Representation.base64EncodedString())","code":"654321"}
        """.utf8)
        let legacyAckBytes = try XCTUnwrap(verifier.processIncomingData(legacyBytes))
        let legacyAck = try JSONDecoder().decode(PairAck.self, from: legacyAckBytes)
        XCTAssertEqual(legacyAck.status, "DENIED")
        XCTAssertEqual(legacyAck.reason, "legacy_plaintext_pairing_disabled")
        XCTAssertTrue(try storage.listPairedDeviceIds().isEmpty)

        // Wrong code -> DENIED
        let wrongRes = try performClientPairingV2(
            verifier: verifier,
            deviceId: "pixel-9",
            identityKey: identityKey,
            code: "000000"
        )
        XCTAssertEqual(wrongRes.ack.status, "DENIED")
        XCTAssertEqual(wrongRes.ack.reason, "invalid_pairing_proof")

        clock.advance(by: 2)

        // Active MITM key substitution -> DENIED
        let attackerKey = P256.Signing.PrivateKey()
        let mitmRes = try performClientPairingV2(
            verifier: verifier,
            deviceId: "pixel-9",
            identityKey: identityKey,
            code: code,
            tamperPublicKeyInConfirm: attackerKey
        )
        XCTAssertEqual(mitmRes.ack.status, "DENIED")
        XCTAssertTrue(try storage.listPairedDeviceIds().isEmpty)

        clock.advance(by: 5)

        // Valid Pairing v2 -> PAIRED, mutual macProof valid, code NEVER present in wire bytes
        let okRes = try performClientPairingV2(
            verifier: verifier,
            deviceId: "pixel-9",
            identityKey: identityKey,
            code: code
        )
        XCTAssertEqual(okRes.ack.status, "PAIRED")
        XCTAssertEqual(okRes.ack.macId, "mac-test-001")
        XCTAssertTrue(okRes.macProofValid)
        XCTAssertEqual(try storage.listPairedDeviceIds(), ["pixel-9"])
        XCTAssertFalse(verifier.isPairingActive())

        for frame in okRes.wireBytes {
            let text = try XCTUnwrap(String(data: frame, encoding: .utf8))
            XCTAssertFalse(text.contains(code), "Pairing code must NEVER appear on the BLE wire!")
        }

        // Expired session -> DENIED
        _ = try verifier.startPairing(ttlSeconds: 30, fixedCode: "111222")
        clock.advance(by: 31)
        let expiredRes = try performClientPairingV2(
            verifier: verifier,
            deviceId: "pixel-10",
            identityKey: identityKey,
            code: "111222"
        )
        XCTAssertEqual(expiredRes.ack.status, "DENIED")
    }

    func testPairingBruteForceLockoutAndExponentialBackoff() throws {
        let storage = InMemoryKeyStorage(macId: "mac-lockout")
        let clock = TestClock()
        let auditLogger = SecurityAuditLogger()
        let verifier = try PasskeyVerifier(storage: storage, auditLogger: auditLogger, nowProvider: { clock.now })

        let code = try verifier.startPairing(ttlSeconds: 180, fixedCode: "839201")
        let key = P256.Signing.PrivateKey()

        // Attempt 1 wrong -> invalid_pairing_proof (sets 1s backoff)
        let a1 = try performClientPairingV2(verifier: verifier, deviceId: "dev", identityKey: key, code: "000001")
        XCTAssertEqual(a1.ack.reason, "invalid_pairing_proof")

        // Rapid attempt < 1s -> rate_limited
        clock.advance(by: 0.3)
        let rapid = try performClientPairingV2(verifier: verifier, deviceId: "dev", identityKey: key, code: "000002")
        XCTAssertEqual(rapid.ack.reason, "rate_limited")

        // Advance past backoff and trigger failures up to 5 -> pairing_locked
        for i in 2...5 {
            clock.advance(by: 20)
            let res = try performClientPairingV2(verifier: verifier, deviceId: "dev", identityKey: key, code: "00000\(i)")
            if i < 5 {
                XCTAssertEqual(res.ack.status, "DENIED")
            } else {
                XCTAssertEqual(res.ack.status, "DENIED")
                XCTAssertEqual(res.ack.reason, "pairing_locked")
            }
        }

        XCTAssertFalse(verifier.isPairingActive())

        // Even with the EXACT right code, lockout rejects it!
        let afterLockout = try performClientPairingV2(verifier: verifier, deviceId: "dev", identityKey: key, code: code)
        XCTAssertEqual(afterLockout.ack.status, "DENIED")
        XCTAssertEqual(afterLockout.ack.reason, "pairing_locked")

        // Starting a new pairing during lockout window also fails unless lockout elapsed
        XCTAssertThrowsError(try verifier.startPairing(ttlSeconds: 60))
        XCTAssertTrue(auditLogger.recentEvents().contains { $0.event == .pairLocked })
    }

    func testAuthBruteForceLockoutAndChallengeRateLimiting() throws {
        let storage = InMemoryKeyStorage(macId: "mac-auth-lock")
        let clock = TestClock()
        let verifier = try PasskeyVerifier(storage: storage, requireRSSI: false, nowProvider: { clock.now })

        let realKey = P256.Signing.PrivateKey()
        let attackerKey = P256.Signing.PrivateKey()
        try storage.savePublicKey(realKey.publicKey.x963Representation, forDeviceId: "dev-1")

        // 5 bad auth attempts -> auth_locked
        for _ in 0..<5 {
            clock.advance(by: 5)
            let ch = try verifier.issueChallenge()
            let payload = PasskeyVerifier.canonicalPayload(nonceB64: ch.nonceB64, macId: ch.macId, timestamp: ch.timestamp)
            let badSig = try attackerKey.signature(for: payload)
            let status = verifier.verifyAuthResponse(
                AuthResponse(
                    deviceId: "dev-1",
                    nonceB64: ch.nonceB64,
                    timestamp: ch.timestamp,
                    signatureDerB64: badSig.derRepresentation.base64EncodedString()
                )
            )
            XCTAssertEqual(status.status, "DENIED")
        }

        // Valid signature must now be rejected while locked out
        clock.advance(by: 2)
        let chLocked = try verifier.issueChallenge()
        let validPayload = PasskeyVerifier.canonicalPayload(nonceB64: chLocked.nonceB64, macId: chLocked.macId, timestamp: chLocked.timestamp)
        let validSig = try realKey.signature(for: validPayload)
        let lockedStatus = verifier.verifyAuthResponse(
            AuthResponse(
                deviceId: "dev-1",
                nonceB64: chLocked.nonceB64,
                timestamp: chLocked.timestamp,
                signatureDerB64: validSig.derRepresentation.base64EncodedString()
            )
        )
        XCTAssertEqual(lockedStatus, AuthStatus(status: "DENIED", reason: "auth_locked", errorCode: ProtocolErrorCode.authLocked.rawValue))

        // Advance past lockout -> succeeds
        clock.advance(by: 35)
        let chOk = try verifier.issueChallenge()
        let okPayload = PasskeyVerifier.canonicalPayload(nonceB64: chOk.nonceB64, macId: chOk.macId, timestamp: chOk.timestamp)
        let okSig = try realKey.signature(for: okPayload)
        let okStatus = verifier.verifyAuthResponse(
            AuthResponse(
                deviceId: "dev-1",
                nonceB64: chOk.nonceB64,
                timestamp: chOk.timestamp,
                signatureDerB64: okSig.derRepresentation.base64EncodedString()
            )
        )
        XCTAssertEqual(okStatus, AuthStatus(status: "UNLOCKED", reason: "ok", errorCode: ProtocolErrorCode.ok.rawValue))

        // Challenge flooding hits window rate limit without evicting legitimate challenge
        clock.advance(by: 120)
        let legit = try verifier.issueChallenge()
        for _ in 0..<19 {
            _ = try verifier.issueChallenge()
        }
        XCTAssertThrowsError(try verifier.issueChallenge()) { err in
            XCTAssertEqual(err as? PasskeyVerifierError, .challengeRateLimited)
        }
        // Legitimate challenge is STILL usable!
        let legitPayload = PasskeyVerifier.canonicalPayload(nonceB64: legit.nonceB64, macId: legit.macId, timestamp: legit.timestamp)
        let legitSig = try realKey.signature(for: legitPayload)
        XCTAssertEqual(
            verifier.verifyAuthResponse(
                AuthResponse(
                    deviceId: "dev-1",
                    nonceB64: legit.nonceB64,
                    timestamp: legit.timestamp,
                    signatureDerB64: legitSig.derRepresentation.base64EncodedString()
                )
            ),
            AuthStatus(status: "UNLOCKED", reason: "ok", errorCode: ProtocolErrorCode.ok.rawValue)
        )
    }

    func testChallengeBindingNegativeCasesReplayExpirySkewWrongMacIdTamperedSigUnpaired() throws {
        let storage = InMemoryKeyStorage(macId: "mac-test-002")
        let clock = TestClock()
        let verifier = try PasskeyVerifier(storage: storage, requireRSSI: false, nowProvider: { clock.now })

        let privateKey = P256.Signing.PrivateKey()
        try storage.savePublicKey(privateKey.publicKey.x963Representation, forDeviceId: "android-replay")
        try storage.savePublicKey(privateKey.publicKey.x963Representation, forDeviceId: "android-macid")
        try storage.savePublicKey(privateKey.publicKey.x963Representation, forDeviceId: "android-tamper")
        try storage.savePublicKey(privateKey.publicKey.x963Representation, forDeviceId: "android-skew")
        try storage.savePublicKey(privateKey.publicKey.x963Representation, forDeviceId: "android-exp")

        // 1. Valid + replay rejection
        let challenge = try verifier.issueChallenge()
        let payload = PasskeyVerifier.canonicalPayload(nonceB64: challenge.nonceB64, macId: challenge.macId, timestamp: challenge.timestamp)
        let signature = try privateKey.signature(for: payload)
        let authResp = AuthResponse(
            deviceId: "android-replay",
            nonceB64: challenge.nonceB64,
            timestamp: challenge.timestamp,
            signatureDerB64: signature.derRepresentation.base64EncodedString()
        )
        XCTAssertEqual(verifier.verifyAuthResponse(authResp), AuthStatus(status: "UNLOCKED", reason: "ok", errorCode: ProtocolErrorCode.ok.rawValue))
        XCTAssertEqual(verifier.verifyAuthResponse(authResp), AuthStatus(status: "DENIED", reason: "unknown_or_used_nonce", errorCode: ProtocolErrorCode.nonceInvalidOrUsed.rawValue))

        // 2. Wrong macId signed -> invalid_signature
        let chMac = try verifier.issueChallenge()
        let wrongMacPayload = PasskeyVerifier.canonicalPayload(nonceB64: chMac.nonceB64, macId: "other-evil-mac", timestamp: chMac.timestamp)
        let wrongMacSig = try privateKey.signature(for: wrongMacPayload)
        XCTAssertEqual(
            verifier.verifyAuthResponse(
                AuthResponse(
                    deviceId: "android-macid",
                    nonceB64: chMac.nonceB64,
                    timestamp: chMac.timestamp,
                    signatureDerB64: wrongMacSig.derRepresentation.base64EncodedString()
                )
            ),
            AuthStatus(status: "DENIED", reason: "invalid_signature", errorCode: ProtocolErrorCode.signatureInvalid.rawValue)
        )

        // 3. Tampered DER signature -> invalid_signature
        clock.advance(by: 5)
        let chTamper = try verifier.issueChallenge()
        let pTamper = PasskeyVerifier.canonicalPayload(nonceB64: chTamper.nonceB64, macId: chTamper.macId, timestamp: chTamper.timestamp)
        var sigBytes = try privateKey.signature(for: pTamper).derRepresentation
        sigBytes[sigBytes.count - 1] ^= 0x01
        let tamperedStatus = verifier.verifyAuthResponse(
            AuthResponse(
                deviceId: "android-tamper",
                nonceB64: chTamper.nonceB64,
                timestamp: chTamper.timestamp,
                signatureDerB64: sigBytes.base64EncodedString()
            )
        )
        XCTAssertEqual(tamperedStatus, AuthStatus(status: "DENIED", reason: "invalid_signature", errorCode: ProtocolErrorCode.signatureInvalid.rawValue))

        // 4. Unpaired device -> unpaired_device
        clock.advance(by: 5)
        let chUnpaired = try verifier.issueChallenge()
        let pUnpaired = PasskeyVerifier.canonicalPayload(nonceB64: chUnpaired.nonceB64, macId: chUnpaired.macId, timestamp: chUnpaired.timestamp)
        let sigUnpaired = try privateKey.signature(for: pUnpaired)
        XCTAssertEqual(
            verifier.verifyAuthResponse(
                AuthResponse(
                    deviceId: "never-paired",
                    nonceB64: chUnpaired.nonceB64,
                    timestamp: chUnpaired.timestamp,
                    signatureDerB64: sigUnpaired.derRepresentation.base64EncodedString()
                )
            ),
            AuthStatus(status: "DENIED", reason: "unpaired_device", errorCode: ProtocolErrorCode.deviceUnpaired.rawValue)
        )

        // 5. Clock skew backward (now < issuedAt) -> clock_skew_rejected
        let chSkew = try verifier.issueChallenge()
        let pSkew = PasskeyVerifier.canonicalPayload(nonceB64: chSkew.nonceB64, macId: chSkew.macId, timestamp: chSkew.timestamp)
        let sigSkew = try privateKey.signature(for: pSkew)
        clock.advance(by: -5)
        XCTAssertEqual(
            verifier.verifyAuthResponse(
                AuthResponse(
                    deviceId: "android-skew",
                    nonceB64: chSkew.nonceB64,
                    timestamp: chSkew.timestamp,
                    signatureDerB64: sigSkew.derRepresentation.base64EncodedString()
                )
            ),
            AuthStatus(status: "DENIED", reason: "clock_skew_rejected", errorCode: ProtocolErrorCode.clockSkew.rawValue)
        )

        // 6. Expiry (>20s) -> challenge_expired
        clock.advance(by: 10)
        let chExp = try verifier.issueChallenge()
        let pExp = PasskeyVerifier.canonicalPayload(nonceB64: chExp.nonceB64, macId: chExp.macId, timestamp: chExp.timestamp)
        let sigExp = try privateKey.signature(for: pExp)
        clock.advance(by: 21)
        XCTAssertEqual(
            verifier.verifyAuthResponse(
                AuthResponse(
                    deviceId: "android-exp",
                    nonceB64: chExp.nonceB64,
                    timestamp: chExp.timestamp,
                    signatureDerB64: sigExp.derRepresentation.base64EncodedString()
                )
            ),
            AuthStatus(status: "DENIED", reason: "challenge_expired", errorCode: ProtocolErrorCode.challengeExpired.rawValue)
        )
    }

    func testRSSIConfigurableAndRequiredProximityGate() throws {
        let storage = InMemoryKeyStorage(macId: "mac-rssi")
        let now = Date(timeIntervalSince1970: 1_732_885_000)
        let verifier = try PasskeyVerifier(storage: storage, rssiThreshold: -65, requireRSSI: true, nowProvider: { now })
        let key = P256.Signing.PrivateKey()
        try storage.savePublicKey(key.publicKey.x963Representation, forDeviceId: "dev-rssi")

        // Missing RSSI when required -> denied
        let ch1 = try verifier.issueChallenge()
        let p1 = PasskeyVerifier.canonicalPayload(nonceB64: ch1.nonceB64, macId: ch1.macId, timestamp: ch1.timestamp, rssi: nil)
        let s1 = try key.signature(for: p1)
        XCTAssertEqual(
            verifier.verifyAuthResponse(
                AuthResponse(deviceId: "dev-rssi", nonceB64: ch1.nonceB64, timestamp: ch1.timestamp, signatureDerB64: s1.derRepresentation.base64EncodedString())
            ),
            AuthStatus(status: "DENIED", reason: "rssi_required", errorCode: ProtocolErrorCode.rssiRequired.rawValue)
        )

        // Client RSSI below threshold (-72 < -65) -> denied
        let ch2 = try verifier.issueChallenge()
        let p2 = PasskeyVerifier.canonicalPayload(nonceB64: ch2.nonceB64, macId: ch2.macId, timestamp: ch2.timestamp, rssi: -72)
        let s2 = try key.signature(for: p2)
        XCTAssertEqual(
            verifier.verifyAuthResponse(
                AuthResponse(deviceId: "dev-rssi", nonceB64: ch2.nonceB64, timestamp: ch2.timestamp, signatureDerB64: s2.derRepresentation.base64EncodedString(), rssi: -72)
            ),
            AuthStatus(status: "DENIED", reason: "rssi_below_threshold", errorCode: ProtocolErrorCode.rssiTooLow.rawValue)
        )

        // Relay tampering RSSI in JSON from signed -82 to forged -50 MUST FAIL signature check!
        let chTamper = try verifier.issueChallenge()
        let pSignedWeak = PasskeyVerifier.canonicalPayload(nonceB64: chTamper.nonceB64, macId: chTamper.macId, timestamp: chTamper.timestamp, rssi: -82)
        let sTamper = try key.signature(for: pSignedWeak)
        XCTAssertEqual(
            verifier.verifyAuthResponse(
                AuthResponse(deviceId: "dev-rssi", nonceB64: chTamper.nonceB64, timestamp: chTamper.timestamp, signatureDerB64: sTamper.derRepresentation.base64EncodedString(), rssi: -50)
            ),
            AuthStatus(status: "DENIED", reason: "invalid_signature", errorCode: ProtocolErrorCode.signatureInvalid.rawValue)
        )

        // Reconfigure threshold dynamically to -75 -> -72 now passes when signed with -72!
        verifier.rssiThreshold = -75
        let ch3 = try verifier.issueChallenge()
        let p3 = PasskeyVerifier.canonicalPayload(nonceB64: ch3.nonceB64, macId: ch3.macId, timestamp: ch3.timestamp, rssi: -72)
        let s3 = try key.signature(for: p3)
        XCTAssertEqual(
            verifier.verifyAuthResponse(
                AuthResponse(deviceId: "dev-rssi", nonceB64: ch3.nonceB64, timestamp: ch3.timestamp, signatureDerB64: s3.derRepresentation.base64EncodedString(), rssi: -72)
            ),
            AuthStatus(status: "UNLOCKED", reason: "ok", errorCode: ProtocolErrorCode.ok.rawValue)
        )
    }

    func testPinnedKeyIntegrityTamperingAndRevocation() throws {
        let storage = InMemoryKeyStorage(macId: "mac-integrity")
        let verifier = try PasskeyVerifier(storage: storage, requireRSSI: false)
        let key1 = P256.Signing.PrivateKey()
        let key2 = P256.Signing.PrivateKey()
        try storage.savePublicKey(key1.publicKey.x963Representation, forDeviceId: "dev-pin")

        // Out-of-band tampering replaces public key without valid HMAC tag -> fails closed!
        storage.tamperPublicKeyForTesting(forDeviceId: "dev-pin", with: key2.publicKey.x963Representation)
        let ch = try verifier.issueChallenge()
        let payload = PasskeyVerifier.canonicalPayload(nonceB64: ch.nonceB64, macId: ch.macId, timestamp: ch.timestamp)
        let sig2 = try key2.signature(for: payload)
        let status = verifier.verifyAuthResponse(
            AuthResponse(deviceId: "dev-pin", nonceB64: ch.nonceB64, timestamp: ch.timestamp, signatureDerB64: sig2.derRepresentation.base64EncodedString())
        )
        XCTAssertEqual(status, AuthStatus(status: "DENIED", reason: "key_integrity_failed", errorCode: ProtocolErrorCode.keyIntegrityFailed.rawValue))

        // Revoke removes key completely and marks revocation tombstone -> E_DEVICE_REVOKED
        try verifier.revokeDevice("dev-pin")
        XCTAssertTrue(try storage.listPairedDeviceIds().isEmpty)
        XCTAssertNil(try storage.loadPublicKey(forDeviceId: "dev-pin"))

        let chRev = try verifier.issueChallenge()
        let pRev = PasskeyVerifier.canonicalPayload(nonceB64: chRev.nonceB64, macId: chRev.macId, timestamp: chRev.timestamp)
        let sRev = try key1.signature(for: pRev)
        let revokedStatus = verifier.verifyAuthResponse(
            AuthResponse(deviceId: "dev-pin", nonceB64: chRev.nonceB64, timestamp: chRev.timestamp, signatureDerB64: sRev.derRepresentation.base64EncodedString())
        )
        XCTAssertEqual(revokedStatus, AuthStatus(status: "DENIED", reason: "device_revoked", errorCode: ProtocolErrorCode.deviceRevoked.rawValue))
    }

    func testKeychainHelperRoundTripIntegrityAndRevoke() throws {
        let testService = "com.macbiounlock.tests.\(UUID().uuidString)"
        let kc = KeychainHelper(service: testService, useStrictAccessACL: false)
        defer {
            try? kc.revokeAllDevices()
            try? kc.deleteLoginPassword()
        }

        let key = P256.Signing.PrivateKey()
        let x963 = key.publicKey.x963Representation
        try kc.savePublicKey(x963, forDeviceId: "kc-dev-1", attested: true, attestationSummary: "STRONGBOX")
        XCTAssertEqual(try kc.loadPublicKey(forDeviceId: "kc-dev-1"), x963)
        XCTAssertEqual(try kc.listPairedDeviceIds(), ["kc-dev-1"])
        let meta = try kc.listPairedDeviceMetadata()
        XCTAssertEqual(meta.first?.attested, true)

        try kc.deletePublicKey(forDeviceId: "kc-dev-1")
        XCTAssertNil(try kc.loadPublicKey(forDeviceId: "kc-dev-1"))
        XCTAssertTrue(try kc.listPairedDeviceIds().isEmpty)
    }

    func testScreenUnlockerRefusesWhenUnlockedAndTouchIDGate() throws {
        final class UnlockerHarness: @unchecked Sendable {
            private let lock = NSLock()
            private var _isLocked = false
            private var _postedChars: [UInt16] = []

            var isLocked: Bool {
                get { lock.lock(); defer { lock.unlock() }; return _isLocked }
                set { lock.lock(); _isLocked = newValue; lock.unlock() }
            }
            var postedChars: [UInt16] {
                get { lock.lock(); defer { lock.unlock() }; return _postedChars }
                set { lock.lock(); _postedChars = newValue; lock.unlock() }
            }
        }

        let storage = InMemoryKeyStorage(macId: "mac-unlocker")
        try storage.saveLoginPassword("super-secret-pw")
        try storage.setTouchIDGateEnabled(true)

        let gate = MockBiometricGate()
        gate.outcome = .failure(NSError(domain: "LA", code: -2, userInfo: [NSLocalizedDescriptionKey: "Cancelled"]))

        let harness = UnlockerHarness()
        let unlocker = ScreenUnlocker(
            storage: storage,
            touchIDGate: gate,
            enforceTouchIDOnRealUnlock: false,
            screenLockChecker: { harness.isLocked },
            accessibilityChecker: { _ in true },
            eventPoster: { chars in harness.postedChars = chars }
        )

        // Refuses real unlock when desktop is NOT locked!
        if case .failure(let err) = unlocker.unlock(dryRun: false) {
            XCTAssertEqual(err as? ScreenUnlockError, .screenNotLocked)
        } else {
            XCTFail("Must refuse real unlock when screen is not locked")
        }
        XCTAssertTrue(harness.postedChars.isEmpty)

        // Touch ID gate blocks admin operation when Touch ID fails
        if case .failure = unlocker.verifyTouchIDGateIfRequired(reason: "Enable real mode") {
            // expected
        } else {
            XCTFail("Expected Touch ID gate failure")
        }

        // When locked & Accessibility granted, real unlock succeeds in mock harness
        harness.isLocked = true
        if case .failure(let err) = unlocker.unlock(dryRun: false) {
            XCTFail("Unexpected failure: \(err)")
        }
        XCTAssertEqual(String(utf16CodeUnits: harness.postedChars, count: harness.postedChars.count), "super-secret-pw")

        // Dry run always safe even when unlocked
        harness.isLocked = false
        if case .failure(let err) = unlocker.unlock(dryRun: true) {
            XCTFail("Dry run should succeed: \(err)")
        }
    }

    func testOversizedMalformedAndFuzzedJSONRejectedSafely() throws {
        let storage = InMemoryKeyStorage(macId: "mac-fuzz")
        let verifier = try PasskeyVerifier(storage: storage)

        let hugePayload = Data(repeating: 0x41, count: ProtocolConstants.maxIncomingMessageBytes + 1)
        let hugeStatus = try JSONDecoder().decode(AuthStatus.self, from: XCTUnwrap(verifier.processIncomingData(hugePayload)))
        XCTAssertEqual(hugeStatus, AuthStatus(status: "DENIED", reason: "payload_too_large", errorCode: ProtocolErrorCode.payloadTooLarge.rawValue))

        let deepNest = Data((String(repeating: "{\"a\":", count: 24) + "1" + String(repeating: "}", count: 24)).utf8)
        let corpus: [Data] = [
            Data(),
            Data([0xFF, 0xFE, 0xFD]),
            Data("[]".utf8),
            Data("not-json".utf8),
            Data("{\"type\":\"UNKNOWN\"}".utf8),
            Data("{\"type\":\"PAIR_INIT\",\"deviceId\":123}".utf8),
            Data("{\"type\":\"AUTH_RESP\",\"deviceId\":\"x\0y\"}".utf8),
            deepNest
        ]
        for bad in corpus {
            let resp = try XCTUnwrap(verifier.processIncomingData(bad))
            let status = try JSONDecoder().decode(AuthStatus.self, from: resp)
            XCTAssertEqual(status.status, "DENIED")
        }
    }

    func testSecurityAuditLoggerHashChainAndNoSecretsInLogs() throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("macbio-audit-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let auditURL = tempDir.appendingPathComponent("security-audit.jsonl")
        let logURL = tempDir.appendingPathComponent("mac-agent.log")
        let logger = SecurityAuditLogger(fileURL: auditURL)
        let storage = InMemoryKeyStorage(macId: "mac-audit")
        let verifier = try PasskeyVerifier(storage: storage, requireRSSI: false, auditLogger: logger)
        let sink = AgentLogSink(logURL: logURL, mirrorToStdout: false)

        let pairingCode = try verifier.startPairing(ttlSeconds: 120, fixedCode: "918273")
        let key = P256.Signing.PrivateKey()
        _ = try performClientPairingV2(verifier: verifier, deviceId: "audit-dev", identityKey: key, code: pairingCode)

        let ch = try verifier.issueChallenge()
        let p = PasskeyVerifier.canonicalPayload(nonceB64: ch.nonceB64, macId: ch.macId, timestamp: ch.timestamp)
        let sig = try key.signature(for: p)
        _ = verifier.verifyAuthResponse(
            AuthResponse(deviceId: "audit-dev", nonceB64: ch.nonceB64, timestamp: ch.timestamp, signatureDerB64: sig.derRepresentation.base64EncodedString())
        )
        sink.append("Authorized unlock for device 'audit-dev' (dryRun=true)")

        XCTAssertTrue(try SecurityAuditLogger.verifyChain(at: auditURL))
        let auditContents = try String(contentsOf: auditURL, encoding: .utf8)
        let logContents = try String(contentsOf: logURL, encoding: .utf8)
        XCTAssertFalse(auditContents.contains(pairingCode))
        XCTAssertFalse(logContents.contains(pairingCode))
        XCTAssertTrue(auditContents.contains("\"PAIR_START\""))
        XCTAssertTrue(auditContents.contains("\"PAIR_SUCCESS\""))
        XCTAssertTrue(auditContents.contains("\"UNLOCK_ALLOWED\""))

        // Tampering with audit log invalidates chain verification
        let tampered = auditContents.replacingOccurrences(of: "\"UNLOCK_ALLOWED\"", with: "\"UNLOCK_DENIED\"")
        try tampered.write(to: auditURL, atomically: true, encoding: .utf8)
        XCTAssertFalse(try SecurityAuditLogger.verifyChain(at: auditURL))
    }

    func testPairingAutoExpiryAndScreenLockCancellation() throws {
        let storage = InMemoryKeyStorage(macId: "mac-expiry")
        let clock = TestClock()
        let verifier = try PasskeyVerifier(storage: storage, nowProvider: { clock.now })
        _ = try verifier.startPairing(ttlSeconds: 30, fixedCode: "112233")
        XCTAssertTrue(verifier.isPairingActive())

        clock.advance(by: 31)
        XCTAssertTrue(verifier.expirePairingIfNeeded())
        XCTAssertFalse(verifier.isPairingActive())
    }

    @MainActor
    func testAgentControllerGuardsDryRunRevokeAndAutoExpiresOnScreenLock() throws {
        let storage = InMemoryKeyStorage(macId: "mac-ctrl")
        let unlocker = MockUnlocker()
        unlocker.locked = false
        unlocker.accessible = false

        let clock = TestClock()
        let controller = try AgentController(
            storage: storage,
            auditLogger: SecurityAuditLogger(),
            logURL: nil,
            mirrorToStdout: false,
            requireRSSIDefault: true,
            unlocker: unlocker,
            bluetoothAuthProvider: { .allowedAlways },
            nowProvider: { clock.now }
        )

        // Always boots in dryRun = true
        XCTAssertTrue(controller.dryRun)
        // Refuses Real Unlock without password / accessibility
        XCTAssertFalse(controller.setDryRun(false))
        XCTAssertTrue(controller.dryRun)

        try storage.saveLoginPassword("secret")
        unlocker.accessible = true
        XCTAssertTrue(controller.setDryRun(false))
        XCTAssertFalse(controller.dryRun)

        // Pairing starts, screen locks -> auto cancelled!
        controller.startPairing(ttlSeconds: 60, fixedCode: "445566")
        XCTAssertTrue(controller.isPairingActive)
        XCTAssertEqual(controller.pairingCode, "445566")
        unlocker.locked = true
        controller.tickHousekeeping()
        XCTAssertFalse(controller.isPairingActive)
        XCTAssertNil(controller.pairingCode)

        // Revoke from controller
        let key = P256.Signing.PrivateKey()
        try storage.savePublicKey(key.publicKey.x963Representation, forDeviceId: "dev-ui")
        controller.refreshAll()
        XCTAssertEqual(controller.pairedDevices.count, 1)
        controller.revokeDevice("dev-ui")
        XCTAssertTrue(controller.pairedDevices.isEmpty)
        clock.advance(by: 1)
    }

    func testJVMPairingV2AndECDSASignatureInteroperateWithCryptoKit() throws {
        let jbrJava = "/Applications/Android Studio.app/Contents/jbr/Contents/Home/bin/java"
        let javaExec = FileManager.default.isExecutableFile(atPath: jbrJava) ? jbrJava : "/usr/bin/java"
        try XCTSkipUnless(FileManager.default.isExecutableFile(atPath: javaExec), "Java runtime not available")

        let storage = InMemoryKeyStorage(macId: "jvm-crosscheck-party-b")
        let now = Date(timeIntervalSince1970: 1_732_885_000)
        let verifier = try PasskeyVerifier(storage: storage, requireRSSI: true, nowProvider: { now })
        let code = try verifier.startPairing(ttlSeconds: 120, fixedCode: "572914")

        // Also test full Pairing v2 key derivation & proof in JVM -> Mac verifier -> JVM verifies macProof!
        let javaSource = """
        import java.math.BigInteger;
        import java.nio.charset.StandardCharsets;
        import java.security.*;
        import java.security.interfaces.ECPublicKey;
        import java.security.spec.*;
        import java.util.Base64;
        import javax.crypto.*;
        import javax.crypto.spec.*;

        public class CrossCheckV2PartyB {
            private static byte[] toUnsigned32(BigInteger v) {
                byte[] raw = v.toByteArray();
                byte[] out = new byte[32];
                if (raw.length == 32) return raw;
                if (raw.length > 32) System.arraycopy(raw, raw.length - 32, out, 0, 32);
                else System.arraycopy(raw, 0, out, 32 - raw.length, raw.length);
                return out;
            }
            private static byte[] encodeX963(ECPublicKey pub) {
                byte[] out = new byte[65];
                out[0] = 0x04;
                System.arraycopy(toUnsigned32(pub.getW().getAffineX()), 0, out, 1, 32);
                System.arraycopy(toUnsigned32(pub.getW().getAffineY()), 0, out, 33, 32);
                return out;
            }
            private static ECPublicKey decodeX963(byte[] x963) throws Exception {
                AlgorithmParameters ap = AlgorithmParameters.getInstance("EC");
                ap.init(new ECGenParameterSpec("secp256r1"));
                ECParameterSpec spec = ap.getParameterSpec(ECParameterSpec.class);
                byte[] xb = new byte[32], yb = new byte[32];
                System.arraycopy(x963, 1, xb, 0, 32);
                System.arraycopy(x963, 33, yb, 0, 32);
                ECPoint pt = new ECPoint(new BigInteger(1, xb), new BigInteger(1, yb));
                return (ECPublicKey) KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(pt, spec));
            }
            private static byte[] hkdfSha256(byte[] ikm, byte[] salt, byte[] info) throws Exception {
                Mac mac = Mac.getInstance("HmacSHA256");
                mac.init(new SecretKeySpec(salt, "HmacSHA256"));
                byte[] prk = mac.doFinal(ikm);
                mac.init(new SecretKeySpec(prk, "HmacSHA256"));
                mac.update(info);
                mac.update((byte) 1);
                return mac.doFinal();
            }
            public static void main(String[] args) throws Exception {
                String mode = args[0];
                if ("pair1".equals(mode)) {
                    KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
                    kpg.initialize(new ECGenParameterSpec("secp256r1"));
                    KeyPair eph = kpg.generateKeyPair();
                    KeyPair id = kpg.generateKeyPair();
                    System.out.println(Base64.getEncoder().encodeToString(eph.getPrivate().getEncoded()));
                    System.out.println(Base64.getEncoder().encodeToString(encodeX963((ECPublicKey) eph.getPublic())));
                    System.out.println(Base64.getEncoder().encodeToString(id.getPrivate().getEncoded()));
                    System.out.println(Base64.getEncoder().encodeToString(encodeX963((ECPublicKey) id.getPublic())));
                } else if ("pair2".equals(mode)) {
                    byte[] ephPrivDer = Base64.getDecoder().decode(args[1]);
                    String ephPubB64 = args[2];
                    byte[] ephPubBytes = Base64.getDecoder().decode(ephPubB64);
                    String idPubB64 = args[3];
                    String macId = args[4];
                    String pairSessionIdB64 = args[5];
                    String macEphPubB64 = args[6];
                    String deviceId = args[7];
                    String code = args[8];

                    PrivateKey ephPriv = KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(ephPrivDer));
                    byte[] macEphBytes = Base64.getDecoder().decode(macEphPubB64);
                    ECPublicKey macEphPub = decodeX963(macEphBytes);

                    KeyAgreement ka = KeyAgreement.getInstance("ECDH");
                    ka.init(ephPriv);
                    ka.doPhase(macEphPub, true);
                    byte[] sharedSecret = ka.generateSecret();

                    byte[] sessBytes = Base64.getDecoder().decode(pairSessionIdB64);
                    byte[] prefix = "MACBIO-PAIR-PBKDF2|".getBytes(StandardCharsets.UTF_8);
                    byte[] pbSalt = new byte[prefix.length + sessBytes.length];
                    System.arraycopy(prefix, 0, pbSalt, 0, prefix.length);
                    System.arraycopy(sessBytes, 0, pbSalt, prefix.length, sessBytes.length);

                    SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
                    PBEKeySpec pbe = new PBEKeySpec(code.toCharArray(), pbSalt, 20000, 256);
                    byte[] stretched = skf.generateSecret(pbe).getEncoded();

                    byte[] ikm = new byte[sharedSecret.length + stretched.length];
                    System.arraycopy(sharedSecret, 0, ikm, 0, sharedSecret.length);
                    System.arraycopy(stretched, 0, ikm, sharedSecret.length, stretched.length);

                    byte[] hkdfSalt = new byte[ephPubBytes.length + macEphBytes.length];
                    System.arraycopy(ephPubBytes, 0, hkdfSalt, 0, ephPubBytes.length);
                    System.arraycopy(macEphBytes, 0, hkdfSalt, ephPubBytes.length, macEphBytes.length);

                    byte[] kPair = hkdfSha256(ikm, hkdfSalt, "MACBIOUNLOCK-PAIR-V2".getBytes(StandardCharsets.UTF_8));
                    String ct = "CLIENT-CONFIRM|" + macId + "|" + pairSessionIdB64 + "|" + deviceId + "|" + ephPubB64 + "|" + macEphPubB64 + "|" + idPubB64;
                    Mac hmac = Mac.getInstance("HmacSHA256");
                    hmac.init(new SecretKeySpec(kPair, "HmacSHA256"));
                    byte[] clientProof = hmac.doFinal(ct.getBytes(StandardCharsets.UTF_8));

                    String mt = "MAC-CONFIRM|" + macId + "|" + pairSessionIdB64 + "|" + deviceId + "|" + ephPubB64 + "|" + macEphPubB64 + "|" + idPubB64;
                    hmac.init(new SecretKeySpec(kPair, "HmacSHA256"));
                    byte[] expectedMacProof = hmac.doFinal(mt.getBytes(StandardCharsets.UTF_8));

                    System.out.println(Base64.getEncoder().encodeToString(clientProof));
                    System.out.println(Base64.getEncoder().encodeToString(expectedMacProof));
                } else {
                    byte[] idPrivDer = Base64.getDecoder().decode(args[1]);
                    PrivateKey idPriv = KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(idPrivDer));
                    byte[] payload = ("MACBIOUNLOCK-V2|" + args[2] + "|" + args[3] + "|" + args[4] + "|" + args[5]).getBytes(StandardCharsets.UTF_8);
                    Signature sig = Signature.getInstance("SHA256withECDSA");
                    sig.initSign(idPriv);
                    sig.update(payload);
                    System.out.println(Base64.getEncoder().encodeToString(sig.sign()));
                }
            }
        }
        """

        let tempFile = FileManager.default.temporaryDirectory.appendingPathComponent("CrossCheckV2PartyB_\(UUID().uuidString).java")
        try javaSource.write(to: tempFile, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(at: tempFile) }

        func runJava(_ args: [String]) throws -> [String] {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: javaExec)
            p.arguments = [tempFile.path] + args
            let out = Pipe()
            let err = Pipe()
            p.standardOutput = out
            p.standardError = err
            try p.run()
            p.waitUntilExit()
            let errStr = String(data: err.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
            XCTAssertEqual(p.terminationStatus, 0, "Java failed: \(errStr)")
            return (String(data: out.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? "")
                .split(whereSeparator: \.isNewline).map(String.init)
        }

        let keys = try runJava(["pair1"])
        XCTAssertEqual(keys.count, 4)
        let ephPrivB64 = keys[0], ephPubB64 = keys[1], idPrivB64 = keys[2], idPubB64 = keys[3]

        let pairInitData = try JSONEncoder().encode(PairInitRequest(deviceId: "jvm-android-b", clientEphemeralX963B64: ephPubB64))
        let pairChData = try XCTUnwrap(verifier.processIncomingData(pairInitData))
        let pairCh = try JSONDecoder().decode(PairChallengeResponse.self, from: pairChData)

        let proofs = try runJava(["pair2", ephPrivB64, ephPubB64, idPubB64, pairCh.macId, pairCh.pairSessionIdB64, pairCh.macEphemeralX963B64, "jvm-android-b", code])
        XCTAssertEqual(proofs.count, 2)

        let confirmData = try JSONEncoder().encode(
            PairConfirmRequest(
                pairSessionIdB64: pairCh.pairSessionIdB64,
                deviceId: "jvm-android-b",
                publicKeyX963B64: idPubB64,
                clientProofB64: proofs[0]
            )
        )
        let ackData = try XCTUnwrap(verifier.processIncomingData(confirmData))
        let ack = try JSONDecoder().decode(PairAck.self, from: ackData)
        XCTAssertEqual(ack.status, "PAIRED")
        XCTAssertEqual(ack.macProofB64, proofs[1])

        let challenge = try verifier.issueChallenge()
        let sigLines = try runJava(["sign", idPrivB64, challenge.nonceB64, challenge.macId, String(challenge.timestamp), "-52"])
        XCTAssertEqual(sigLines.count, 1)

        let status = verifier.verifyAuthResponse(
            AuthResponse(
                deviceId: "jvm-android-b",
                nonceB64: challenge.nonceB64,
                timestamp: challenge.timestamp,
                signatureDerB64: sigLines[0],
                rssi: -52
            )
        )
        XCTAssertEqual(status, AuthStatus(status: "UNLOCKED", reason: "ok", errorCode: ProtocolErrorCode.ok.rawValue))
    }

    func testConcurrentPairingV2RequestsOnlyAllowSingleWinner() throws {
        final class ResultsBox: @unchecked Sendable {
            private let lock = NSLock()
            private var values: [String] = []
            func append(_ v: String) { lock.lock(); values.append(v); lock.unlock() }
            func snapshot() -> [String] { lock.lock(); defer { lock.unlock() }; return values }
        }

        let storage = InMemoryKeyStorage(macId: "mac-test-race")
        let verifier = try PasskeyVerifier(storage: storage)
        let code = try verifier.startPairing(ttlSeconds: 60)

        let results = ResultsBox()
        let group = DispatchGroup()
        for idx in 0..<8 {
            group.enter()
            let idKey = P256.Signing.PrivateKey()
            DispatchQueue.global(qos: .userInitiated).async {
                if let res = try? performClientPairingV2(
                    verifier: verifier,
                    deviceId: "android-\(idx)",
                    identityKey: idKey,
                    code: code
                ) {
                    results.append(res.ack.status)
                }
                group.leave()
            }
        }
        group.wait()

        XCTAssertEqual(results.snapshot().filter { $0 == "PAIRED" }.count, 1)
        XCTAssertEqual(try storage.listPairedDeviceIds().count, 1)
    }

    func testKeychainErrorsAreSurfacedAndWakeDisplayHandlesMissingCaffeinate() throws {
        final class FailingKeyStorage: KeyStorage, @unchecked Sendable {
            func savePublicKey(_ x963Data: Data, forDeviceId deviceId: String) throws {}
            func loadPublicKey(forDeviceId deviceId: String) throws -> Data? {
                throw KeychainError.unexpectedStatus(errSecInteractionNotAllowed)
            }
            func deletePublicKey(forDeviceId deviceId: String) throws {}
            func saveChannelKey(_ key: Data, forDeviceId deviceId: String) throws {}
            func loadChannelKey(forDeviceId deviceId: String) throws -> Data? { nil }
            func listPairedDeviceIds() throws -> [String] { [] }
            func revokeAllDevices() throws {}
            func saveLoginPassword(_ password: String) throws {}
            func loadLoginPassword() throws -> String? { nil }
            func deleteLoginPassword() throws {}
            func getOrCreateMacId() throws -> String { "mac-fail-kc" }
        }

        let storage = FailingKeyStorage()
        let verifier = try PasskeyVerifier(storage: storage, requireRSSI: false)
        let ch = try verifier.issueChallenge()
        let key = P256.Signing.PrivateKey()
        let sig = try key.signature(for: PasskeyVerifier.canonicalPayload(nonceB64: ch.nonceB64, macId: ch.macId, timestamp: ch.timestamp))
        let status = verifier.verifyAuthResponse(
            AuthResponse(deviceId: "dev-1", nonceB64: ch.nonceB64, timestamp: ch.timestamp, signatureDerB64: sig.derRepresentation.base64EncodedString())
        )
        XCTAssertEqual(status, AuthStatus(status: "DENIED", reason: "keychain_error", errorCode: ProtocolErrorCode.internalError.rawValue))

        let unlocker = ScreenUnlocker(storage: storage)
        unlocker.wakeDisplay(caffeinatePath: "/nonexistent/path/to/caffeinate")
    }

    /// Unlock, again and again: every cycle works, a wrong attempt in between never blocks the next good one,
    /// and a Mac that cannot act (already unlocked) is reported honestly and recovers on the next try.
    func testRepeatedUnlockCyclesRecoverAndReportTheTruth() throws {
        let storage = InMemoryKeyStorage(macId: "mac-repeat")
        let clock = TestClock()
        let verifier = try PasskeyVerifier(storage: storage, requireRSSI: false, nowProvider: { clock.now })
        let key = P256.Signing.PrivateKey()
        let attacker = P256.Signing.PrivateKey()
        try storage.savePublicKey(key.publicKey.x963Representation, forDeviceId: "dev-r")

        func attempt(with signer: P256.Signing.PrivateKey) throws -> AuthStatus {
            let ch = try verifier.issueChallenge()
            let payload = PasskeyVerifier.canonicalPayload(nonceB64: ch.nonceB64, macId: ch.macId, timestamp: ch.timestamp)
            let sig = try signer.signature(for: payload)
            // Same path the Bluetooth service uses: bytes in, status bytes out.
            let data = try JSONEncoder().encode(AuthResponse(
                deviceId: "dev-r", nonceB64: ch.nonceB64, timestamp: ch.timestamp,
                signatureDerB64: sig.derRepresentation.base64EncodedString()))
            let out = try XCTUnwrap(verifier.processIncomingData(data))
            return try JSONDecoder().decode(AuthStatus.self, from: out)
        }

        let executed = ExecutorCounter()
        verifier.unlockExecutor = { _ in executed.bump(); return nil }

        // 40 consecutive unlocks, with a wrong-key attempt before every 4th one.
        for i in 1...40 {
            clock.advance(by: 7)
            if i % 4 == 0 { XCTAssertEqual(try attempt(with: attacker).status, "DENIED") }
            clock.advance(by: 7)
            XCTAssertEqual(try attempt(with: key).status, "UNLOCKED", "cycle \(i) must succeed")
        }
        XCTAssertEqual(executed.count, 40)

        // The Mac could not act (already unlocked): phone must hear DENIED, not UNLOCKED.
        verifier.unlockExecutor = { _ in "mac_already_unlocked" }
        clock.advance(by: 7)
        let refused = try attempt(with: key)
        XCTAssertEqual(refused.status, "DENIED")
        XCTAssertEqual(refused.reason, "mac_already_unlocked")
        XCTAssertEqual(refused.errorCode, ProtocolErrorCode.unlockActionFailed.rawValue)

        // Next try after the Mac is locked again works immediately (no lock-out from a refusal).
        verifier.unlockExecutor = { _ in nil }
        clock.advance(by: 7)
        XCTAssertEqual(try attempt(with: key).status, "UNLOCKED")
    }

    func testBLEServiceMapsUnlockErrorsToPlainReasonCodes() {
        XCTAssertEqual(BLEPeripheralService.reasonCode(for: ScreenUnlockError.screenNotLocked), "mac_already_unlocked")
        XCTAssertEqual(BLEPeripheralService.reasonCode(for: ScreenUnlockError.accessibilityPermissionMissing), "accessibility_missing")
        XCTAssertEqual(BLEPeripheralService.reasonCode(for: ScreenUnlockError.passwordNotConfigured), "password_not_set")
        XCTAssertEqual(BLEPeripheralService.reasonCode(for: ScreenUnlockError.touchIDGateFailed("x")), "touch_id_required")
    }

    /// The Mac's model/colour rides along only on a *successful* pairing ack or unlock, and never affects the decision.
    func testMacLookIsAttachedOnlyOnSuccess() throws {
        let storage = InMemoryKeyStorage(macId: "mac-look")
        let clock = TestClock()
        let verifier = try PasskeyVerifier(storage: storage, requireRSSI: false, nowProvider: { clock.now })
        let key = P256.Signing.PrivateKey()
        try storage.savePublicKey(key.publicKey.x963Representation, forDeviceId: "dev-l")
        verifier.macInfoProvider = { MacDisplayInfo(family: "macbook-pro", name: "MacBook Pro", color: "space-black", colorHex: "#2E2E30", chip: "Apple M3 Pro") }

        func run(signer: P256.Signing.PrivateKey) throws -> [String: Any] {
            clock.advance(by: 7)
            let ch = try verifier.issueChallenge()
            let sig = try signer.signature(for: PasskeyVerifier.canonicalPayload(nonceB64: ch.nonceB64, macId: ch.macId, timestamp: ch.timestamp))
            let data = try JSONEncoder().encode(AuthResponse(deviceId: "dev-l", nonceB64: ch.nonceB64, timestamp: ch.timestamp,
                                                             signatureDerB64: sig.derRepresentation.base64EncodedString()))
            let out = try XCTUnwrap(verifier.processIncomingData(data))
            return try XCTUnwrap(JSONSerialization.jsonObject(with: out) as? [String: Any])
        }
        let ok = try run(signer: key)
        XCTAssertEqual(ok["status"] as? String, "UNLOCKED")
        XCTAssertEqual((ok["mac"] as? [String: Any])?["color"] as? String, "space-black")
        XCTAssertEqual((ok["mac"] as? [String: Any])?["family"] as? String, "macbook-pro")

        let denied = try run(signer: P256.Signing.PrivateKey())
        XCTAssertEqual(denied["status"] as? String, "DENIED")
        XCTAssertNil(denied["mac"], "no cosmetic data on a refusal")

        verifier.macInfoProvider = nil
        XCTAssertNil(try run(signer: key)["mac"])
    }

    func testMacModelDetectorSnapsColoursToAppleFinishes() {
        XCTAssertEqual(MacModelDetector.classify((0.17, 0.17, 0.18)).0, "space-black")
        XCTAssertEqual(MacModelDetector.classify((0.88, 0.89, 0.90)).0, "silver")
        XCTAssertEqual(MacModelDetector.classify((0.49, 0.50, 0.51)).0, "space-gray")
        XCTAssertEqual(MacModelDetector.classify((0.18, 0.23, 0.32)).0, "midnight")
        XCTAssertEqual(MacModelDetector.classify((0.94, 0.89, 0.82)).0, "starlight")
        XCTAssertEqual(MacModelDetector.classify(nil).0, "unknown")
        XCTAssertEqual(MacModelDetector.familyKey(for: "MacBook Pro"), "macbook-pro")
        XCTAssertEqual(MacModelDetector.familyKey(for: "Mac mini"), "mac-mini")
        XCTAssertEqual(MacModelDetector.familyKey(for: "iMac"), "imac")
    }

    func testIconIsOfferedOnceAndOnlyRightAfterASuccessfulUnlock() throws {
        let storage = InMemoryKeyStorage(macId: "mac-icon")
        let clock = TestClock()
        let verifier = try PasskeyVerifier(storage: storage, requireRSSI: false, nowProvider: { clock.now })
        let key = P256.Signing.PrivateKey()
        try storage.savePublicKey(key.publicKey.x963Representation, forDeviceId: "dev-i")
        let png = Data((0..<3000).map { UInt8($0 % 251) })
        let id = MacModelDetector.iconId(for: png)
        verifier.macIconProvider = { png }
        verifier.macInfoProvider = { MacDisplayInfo(family: "imac", name: "iMac", color: "blue", colorHex: "#3B6FE0", iconId: id) }
        let ask = try JSONEncoder().encode(["v": "2", "type": "ICON_REQ", "iconId": id])

        // Not allowed before any successful unlock.
        XCTAssertNil(verifier.processIncomingData(ask))

        func unlock() throws {
            clock.advance(by: 7)
            let ch = try verifier.issueChallenge()
            let sig = try key.signature(for: PasskeyVerifier.canonicalPayload(nonceB64: ch.nonceB64, macId: ch.macId, timestamp: ch.timestamp))
            let data = try JSONEncoder().encode(AuthResponse(deviceId: "dev-i", nonceB64: ch.nonceB64, timestamp: ch.timestamp,
                                                             signatureDerB64: sig.derRepresentation.base64EncodedString()))
            let out = try XCTUnwrap(verifier.processIncomingData(data))
            XCTAssertEqual((try JSONSerialization.jsonObject(with: out) as? [String: Any])?["status"] as? String, "UNLOCKED")
        }
        try unlock()
        let reply = try XCTUnwrap(verifier.processIncomingData(ask))
        XCTAssertEqual(reply.suffix(png.count), png)
        XCTAssertTrue(String(decoding: reply.prefix(reply.count - png.count), as: UTF8.self).contains("\"size\":\(png.count)"))
        // Single use: asking again fails until the next successful unlock.
        XCTAssertNil(verifier.processIncomingData(ask))
        // Expired window.
        try unlock(); clock.advance(by: 60)
        XCTAssertNil(verifier.processIncomingData(ask))
        // Wrong id.
        try unlock()
        XCTAssertNil(verifier.processIncomingData(try JSONEncoder().encode(["v": "2", "type": "ICON_REQ", "iconId": "deadbeefdeadbeef"])))
    }

    func testBLEPeripheralServiceDryRunUnlockCallback() throws {
        let storage = InMemoryKeyStorage(macId: "mac-test-ble-cb")
        let verifier = try PasskeyVerifier(storage: storage, requireRSSI: true)
        let mockUnlocker = MockUnlocker()
        let ble = BLEPeripheralService(verifier: verifier, unlocker: mockUnlocker, dryRun: true)
        _ = ble

        let key = P256.Signing.PrivateKey()
        try storage.savePublicKey(key.publicKey.x963Representation, forDeviceId: "android-dry")
        let chData = try XCTUnwrap(verifier.processIncomingData(try JSONEncoder().encode(ChallengeRequest())))
        let ch = try JSONDecoder().decode(ChallengeMessage.self, from: chData)
        let payload = PasskeyVerifier.canonicalPayload(nonceB64: ch.nonceB64, macId: ch.macId, timestamp: ch.timestamp, rssi: -55)
        let sig = try key.signature(for: payload)
        let authData = try JSONEncoder().encode(
            AuthResponse(deviceId: "android-dry", nonceB64: ch.nonceB64, timestamp: ch.timestamp, signatureDerB64: sig.derRepresentation.base64EncodedString(), rssi: -55)
        )
        let statusData = try XCTUnwrap(verifier.processIncomingData(authData))
        let status = try JSONDecoder().decode(AuthStatus.self, from: statusData)
        XCTAssertEqual(status, AuthStatus(status: "UNLOCKED", reason: "ok", errorCode: ProtocolErrorCode.ok.rawValue))
        XCTAssertEqual(mockUnlocker.unlockCalls, [true])
    }

    func testAuditLogRotationInAuditLogFileWithValidHashChains() throws {
        let tempDir = FileManager.default.temporaryDirectory.appendingPathComponent("macbio-rot-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let auditURL = tempDir.appendingPathComponent("audit.log")
        let logger = SecurityAuditLogger(fileURL: auditURL, maxFileBytes: 420, maxRotatedFiles: 2)
        for idx in 1...12 {
            logger.record(event: .unlockDenied, deviceId: "dev-\(idx)", macId: "mac-rot", rssi: -75, reason: "rssi_below_threshold")
        }

        XCTAssertTrue(FileManager.default.fileExists(atPath: auditURL.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: "\(auditURL.path).1"))
        XCTAssertTrue(FileManager.default.fileExists(atPath: "\(auditURL.path).2"))
        XCTAssertFalse(FileManager.default.fileExists(atPath: "\(auditURL.path).3"))
        XCTAssertTrue(try SecurityAuditLogger.verifyChain(at: auditURL))
        XCTAssertTrue(try SecurityAuditLogger.verifyChain(at: URL(fileURLWithPath: "\(auditURL.path).1")))
        XCTAssertTrue(try SecurityAuditLogger.verifyChain(at: URL(fileURLWithPath: "\(auditURL.path).2")))

        let attrs = try FileManager.default.attributesOfItem(atPath: auditURL.path)
        XCTAssertEqual((attrs[.posixPermissions] as? NSNumber)?.intValue, 0o600)
    }

    func testProtocolVersionRejectionAndMonotonicClockSkewHandling() throws {
        let storage = InMemoryKeyStorage(macId: "mac-ver-skew")
        let clock = TestClock()
        let verifier = try PasskeyVerifier(
            storage: storage,
            requireRSSI: false,
            nowProvider: { clock.now },
            uptimeProvider: { clock.uptime }
        )
        let key = P256.Signing.PrivateKey()
        try storage.savePublicKey(key.publicKey.x963Representation, forDeviceId: "dev-skew", deviceName: "Note 8", attested: true, attestationSummary: "TEE")

        // Unsupported protocol version v: 99 -> E_UNSUPPORTED_VERSION
        let badVer = Data("{\"v\":99,\"type\":\"CHALLENGE_REQ\"}".utf8)
        let badVerResp = try JSONDecoder().decode(AuthStatus.self, from: XCTUnwrap(verifier.processIncomingData(badVer)))
        XCTAssertEqual(badVerResp.errorCode, ProtocolErrorCode.unsupportedVersion.rawValue)

        // Small backward NTP adjustment (-3s) while monotonic uptime moves +3s should STILL succeed!
        let chOk = try verifier.issueChallenge()
        clock.advance(by: 3)
        clock.skewWallClockOnly(by: -6) // wall clock now -3s behind challenge.timestamp (within 20s skew)
        let pOk = PasskeyVerifier.canonicalPayload(nonceB64: chOk.nonceB64, macId: chOk.macId, timestamp: chOk.timestamp)
        let sOk = try key.signature(for: pOk)
        let okRes = verifier.verifyAuthResponse(
            AuthResponse(deviceId: "dev-skew", nonceB64: chOk.nonceB64, timestamp: chOk.timestamp, signatureDerB64: sOk.derRepresentation.base64EncodedString())
        )
        XCTAssertEqual(okRes, AuthStatus(status: "UNLOCKED", reason: "ok", errorCode: ProtocolErrorCode.ok.rawValue))
        let metas = try storage.listPairedDeviceMetadata()
        XCTAssertEqual(metas.first?.deviceName, "Note 8")
        XCTAssertNotNil(metas.first?.lastUsedAt)

        // Huge wall-clock skew (>20s) -> E_CLOCK_SKEW
        let chBigSkew = try verifier.issueChallenge()
        clock.skewWallClockOnly(by: 25)
        let pBig = PasskeyVerifier.canonicalPayload(nonceB64: chBigSkew.nonceB64, macId: chBigSkew.macId, timestamp: chBigSkew.timestamp)
        let sBig = try key.signature(for: pBig)
        let bigRes = verifier.verifyAuthResponse(
            AuthResponse(deviceId: "dev-skew", nonceB64: chBigSkew.nonceB64, timestamp: chBigSkew.timestamp, signatureDerB64: sBig.derRepresentation.base64EncodedString())
        )
        XCTAssertEqual(bigRes, AuthStatus(status: "DENIED", reason: "clock_skew_rejected", errorCode: ProtocolErrorCode.clockSkew.rawValue))
    }

    func testScreenUnlockerKeyTypingSequenceAndSecureInputHandling() throws {
        final class CaptureBox: @unchecked Sendable {
            private let lock = NSLock()
            var woke = false
            var events: [(UInt16?, CGKeyCode, Bool)] = []
            func record(u: UInt16?, vk: CGKeyCode, down: Bool) {
                lock.lock(); events.append((u, vk, down)); lock.unlock()
            }
        }

        let storage = InMemoryKeyStorage(macId: "mac-real-mock")
        try storage.saveLoginPassword("Ab1!")
        let box = CaptureBox()

        let unlocker = ScreenUnlocker(
            storage: storage,
            rejectWhenSecureInputActive: true,
            screenLockChecker: { true },
            accessibilityChecker: { _ in true },
            secureInputChecker: { true },
            wakeHandler: { box.woke = true },
            keyEventPoster: { u, vk, down in box.record(u: u, vk: vk, down: down) },
            postWakeDelaySeconds: 0,
            keystrokeDelaySeconds: 0
        )

        // When strict secure input rejection is enabled and secure input is active -> refuses!
        if case .failure(let err) = unlocker.unlock(dryRun: false) {
            XCTAssertEqual(err as? ScreenUnlockError, .secureInputActive)
        } else {
            XCTFail("Expected secureInputActive failure")
        }
        XCTAssertFalse(box.woke)

        // Standard lock-screen mode (allow loginwindow secure input) wakes display, types UTF-16 scalars, presses Return (0x24)
        let permissiveUnlocker = ScreenUnlocker(
            storage: storage,
            rejectWhenSecureInputActive: false,
            screenLockChecker: { true },
            accessibilityChecker: { _ in true },
            secureInputChecker: { true },
            wakeHandler: { box.woke = true },
            keyEventPoster: { u, vk, down in box.record(u: u, vk: vk, down: down) },
            postWakeDelaySeconds: 0,
            keystrokeDelaySeconds: 0
        )
        if case .failure(let err) = permissiveUnlocker.unlock(dryRun: false) {
            XCTFail("Expected mocked unlock success, got \(err)")
        }
        XCTAssertTrue(box.woke)
        // 4 characters * 2 (down/up) + Return * 2 = 10 key events
        XCTAssertEqual(box.events.count, 10)
        XCTAssertEqual(box.events[8].1, 0x24)
        XCTAssertEqual(box.events[8].2, true)
        XCTAssertEqual(box.events[9].1, 0x24)
        XCTAssertEqual(box.events[9].2, false)
    }
}

final class ChannelEncryptionTests: XCTestCase {
    // Vector computed independently with Python `cryptography` AESGCM; the Kotlin test asserts the same value.
    static let vectorKey = Data(0..<32)
    static let vectorIV = Data(0..<12)
    static let vectorPlain = Data(#"{"v":2,"type":"CHALLENGE_REQ"}"#.utf8)
    static let vectorKid = "630dcd2966c43366"
    static let vectorCipherB64 = "PCCgOf/X7jn5OOfuk9NaLsuXy3i1NRg5ZzWg1D8UcVmSxMOkwN8c7b86d6w4Fw=="

    func testKnownAnswerVectorAndRoundTrip() throws {
        XCTAssertEqual(ChannelCrypto.keyId(Self.vectorKey), Self.vectorKid)
        let wire = try XCTUnwrap(ChannelCrypto.seal(Self.vectorPlain, key: Self.vectorKey, direction: .phoneToMac, iv: Self.vectorIV))
        let obj = try XCTUnwrap(try JSONSerialization.jsonObject(with: wire) as? [String: Any])
        XCTAssertEqual(obj["c"] as? String, Self.vectorCipherB64)
        let env = try XCTUnwrap(ChannelCrypto.parse(wire))
        XCTAssertEqual(ChannelCrypto.open(env, key: Self.vectorKey, direction: .phoneToMac), Self.vectorPlain)
        XCTAssertNil(ChannelCrypto.open(env, key: Self.vectorKey, direction: .macToPhone), "wrong direction must fail (no reflection)")
        var bad = env.sealed; bad[0] ^= 1
        XCTAssertNil(ChannelCrypto.open(.init(kid: env.kid, iv: env.iv, sealed: bad), key: Self.vectorKey, direction: .phoneToMac))
    }

    private func pairedVerifier() throws -> (PasskeyVerifier, InMemoryKeyStorage, Data, P256.Signing.PrivateKey) {
        let storage = InMemoryKeyStorage(macId: "mac-enc-001")
        let verifier = try PasskeyVerifier(storage: storage, requireRSSI: false)
        let identity = P256.Signing.PrivateKey()
        _ = try verifier.startPairing(ttlSeconds: 60, fixedCode: "654321")
        let r = try performClientPairingV2(verifier: verifier, deviceId: "pixel-9", identityKey: identity, code: "654321")
        XCTAssertEqual(r.ack.status, "PAIRED")
        let k = try XCTUnwrap(try storage.loadChannelKey(forDeviceId: "pixel-9"))
        return (verifier, storage, k, identity)
    }

    func testEncryptedUnlockFlowAndCleartextRefused() throws {
        let (verifier, _, key, identity) = try pairedVerifier()
        // cleartext challenge request / auth / icon request are refused
        for body in [#"{"v":2,"type":"CHALLENGE_REQ"}"#, #"{"v":2,"type":"AUTH_RESP"}"#, #"{"type":"ICON_REQ","iconId":"x"}"#] {
            let r = try XCTUnwrap(verifier.processSecureData(Data(body.utf8)))
            XCTAssertEqual(try JSONDecoder().decode(AuthStatus.self, from: r).errorCode, ProtocolErrorCode.encryptionRequired.rawValue)
        }
        // encrypted challenge request -> encrypted challenge (m2p)
        let req = try XCTUnwrap(ChannelCrypto.seal(Data(#"{"v":2,"type":"CHALLENGE_REQ"}"#.utf8), key: key, direction: .phoneToMac))
        let resp = try XCTUnwrap(verifier.processSecureData(req))
        XCTAssertNil(try? JSONDecoder().decode(ChallengeMessage.self, from: resp), "reply must not be plaintext")
        let plain = try XCTUnwrap(ChannelCrypto.open(try XCTUnwrap(ChannelCrypto.parse(resp)), key: key, direction: .macToPhone))
        let ch = try JSONDecoder().decode(ChallengeMessage.self, from: plain)
        // sign and unlock over the encrypted channel
        let sig = try identity.signature(for: PasskeyVerifier.canonicalPayload(nonceB64: ch.nonceB64, macId: ch.macId, timestamp: ch.timestamp))
        let auth = AuthResponse(deviceId: "pixel-9", nonceB64: ch.nonceB64, timestamp: ch.timestamp, signatureDerB64: sig.derRepresentation.base64EncodedString())
        let authWire = try XCTUnwrap(ChannelCrypto.seal(try JSONEncoder().encode(auth), key: key, direction: .phoneToMac))
        let st = try XCTUnwrap(verifier.processSecureData(authWire))
        let stPlain = try XCTUnwrap(ChannelCrypto.open(try XCTUnwrap(ChannelCrypto.parse(st)), key: key, direction: .macToPhone))
        XCTAssertEqual(try JSONDecoder().decode(AuthStatus.self, from: stPlain).status, "UNLOCKED")
    }

    func testTamperedOrUnknownOrReflectedEnvelopesGetNoUsefulAnswer() throws {
        let (verifier, _, key, _) = try pairedVerifier()
        let good = try XCTUnwrap(ChannelCrypto.seal(Data(#"{"v":2,"type":"CHALLENGE_REQ"}"#.utf8), key: key, direction: .phoneToMac))
        var o = try XCTUnwrap(try JSONSerialization.jsonObject(with: good) as? [String: Any])
        var c = try XCTUnwrap(Data(base64Encoded: o["c"] as! String)); c[2] ^= 1
        o["c"] = c.base64EncodedString()
        XCTAssertNil(verifier.processSecureData(try JSONSerialization.data(withJSONObject: o)), "tampered ciphertext")
        let reflected = try XCTUnwrap(ChannelCrypto.seal(Data(#"{"v":2,"type":"CHALLENGE_REQ"}"#.utf8), key: key, direction: .macToPhone))
        XCTAssertNil(verifier.processSecureData(reflected), "wrong direction")
        let other = try XCTUnwrap(ChannelCrypto.seal(Data(#"{"v":2,"type":"CHALLENGE_REQ"}"#.utf8), key: Data(repeating: 7, count: 32), direction: .phoneToMac))
        let r = try XCTUnwrap(verifier.processSecureData(other))
        XCTAssertEqual(try JSONDecoder().decode(AuthStatus.self, from: r).reason, "unknown_channel")
    }

    func testRevokedDeviceKeyIsGoneAndStopsWorking() throws {
        let (verifier, storage, key, _) = try pairedVerifier()
        try verifier.revokeDevice("pixel-9")
        XCTAssertNil(try storage.loadChannelKey(forDeviceId: "pixel-9"))
        let req = try XCTUnwrap(ChannelCrypto.seal(Data(#"{"v":2,"type":"CHALLENGE_REQ"}"#.utf8), key: key, direction: .phoneToMac))
        let r = try XCTUnwrap(verifier.processSecureData(req))
        XCTAssertEqual(try JSONDecoder().decode(AuthStatus.self, from: r).reason, "unknown_channel")
    }
}

final class ScreenUnlockRaceTests: XCTestCase {
    final class RaceHarness: @unchecked Sendable {
        private let lock = NSLock()
        private var _isLocked = true
        private var _posted = false
        var isLocked: Bool {
            get { lock.lock(); defer { lock.unlock() }; return _isLocked }
            set { lock.lock(); _isLocked = newValue; lock.unlock() }
        }
        var posted: Bool {
            get { lock.lock(); defer { lock.unlock() }; return _posted }
            set { lock.lock(); _posted = newValue; lock.unlock() }
        }
    }

    func testRefusesToTypeIfScreenWasUnlockedDuringWake() throws {
        let storage = InMemoryKeyStorage(macId: "mac-race-001")
        try storage.saveLoginPassword("super-secret-pw")

        let harness = RaceHarness()
        let unlocker = ScreenUnlocker(
            storage: storage,
            screenLockChecker: { harness.isLocked },
            accessibilityChecker: { _ in true },
            // Simulates the user unlocking the Mac themselves during the wake step, before any keystroke is sent.
            wakeHandler: { harness.isLocked = false },
            eventPoster: { _ in harness.posted = true }
        )

        guard case .failure(let err) = unlocker.unlock(dryRun: false) else {
            return XCTFail("Must refuse to type the password once the screen is no longer locked")
        }
        XCTAssertEqual(err as? ScreenUnlockError, .screenNotLocked)
        XCTAssertFalse(harness.posted, "Password must never be posted as keystrokes once unlocked mid-wake")
    }
}
