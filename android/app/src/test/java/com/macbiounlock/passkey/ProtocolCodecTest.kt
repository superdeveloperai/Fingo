package com.macbiounlock.passkey

import android.security.keystore.KeyPermanentlyInvalidatedException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Signature
import java.security.SignatureSpi
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64

class ProtocolCodecTest {
    @Test
    fun canonicalPayloadMatchesProtocolV2WithSignedRssi() {
        val withRssi = ProtocolCodec.buildSignedPayload(
            nonceB64 = "abc123==",
            macId = "mac-uuid-1",
            timestamp = 1732885000L,
            rssi = -54
        )
        assertEquals(
            "MACBIOUNLOCK-V2|abc123==|mac-uuid-1|1732885000|-54",
            String(withRssi, StandardCharsets.UTF_8)
        )

        val withoutRssi = ProtocolCodec.buildSignedPayload(
            nonceB64 = "abc123==",
            macId = "mac-uuid-1",
            timestamp = 1732885000L,
            rssi = null
        )
        assertEquals(
            "MACBIOUNLOCK-V2|abc123==|mac-uuid-1|1732885000|none",
            String(withoutRssi, StandardCharsets.UTF_8)
        )
    }

    @Test
    fun x963PublicKeyEncodingIs65BytesWith0x04Prefix() {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        val keyPair = kpg.generateKeyPair()
        val pubKey = keyPair.public as ECPublicKey

        val x963 = ProtocolCodec.encodePublicKeyX963(pubKey)
        assertEquals(65, x963.size)
        assertEquals(0x04.toByte(), x963[0])

        val b64 = ProtocolCodec.encodePublicKeyX963Base64(pubKey)
        val decoded = Base64.getDecoder().decode(b64)
        assertEquals(65, decoded.size)
    }

    @Test
    fun pairingV2EcdhHmacAndAuthCodecRoundTripNeverTransmitsCode() {
        val clientEph = PairingSessionCrypto.generateEphemeralKeyPair()
        val macEph = PairingSessionCrypto.generateEphemeralKeyPair()
        val identityKp = PairingSessionCrypto.generateEphemeralKeyPair()

        val clientEphX963 = ProtocolCodec.encodePublicKeyX963(clientEph.public as ECPublicKey)
        val clientEphB64 = Base64.getEncoder().encodeToString(clientEphX963)
        val macEphX963 = ProtocolCodec.encodePublicKeyX963(macEph.public as ECPublicKey)
        val macEphB64 = Base64.getEncoder().encodeToString(macEphX963)
        val idPubB64 = ProtocolCodec.encodePublicKeyX963Base64(identityKp.public as ECPublicKey)

        val secretCode = "748291"
        val pairInitBytes = ProtocolCodec.encodePairInit(
            PairInitRequest("pixel-9", clientEphB64, deviceName = "SM-N950F")
        )
        val pairInitStr = String(pairInitBytes, StandardCharsets.UTF_8)
        assertTrue(pairInitStr.contains("\"v\":2"))
        assertTrue(pairInitStr.contains("\"type\":\"PAIR_INIT\""))
        assertTrue(pairInitStr.contains("\"deviceName\":\"SM-N950F\""))
        assertFalse(pairInitStr.contains(secretCode))

        val sessBytes = ByteArray(16) { (it + 1).toByte() }
        val sessB64 = Base64.getEncoder().encodeToString(sessBytes)
        val kClient = PairingSessionCrypto.derivePairingKey(
            ephemeralPrivateKey = clientEph.private,
            clientEphemeralX963 = clientEphX963,
            macEphemeralX963 = macEphX963,
            pairingCode = secretCode,
            pairSessionId = sessBytes
        )
        val kMac = PairingSessionCrypto.derivePairingKey(
            ephemeralPrivateKey = macEph.private,
            clientEphemeralX963 = clientEphX963,
            macEphemeralX963 = macEphX963,
            pairingCode = secretCode,
            pairSessionId = sessBytes,
            peerEphemeralX963 = clientEphX963
        )
        assertTrue(kClient.contentEquals(kMac))

        val clientProof = PairingSessionCrypto.computeClientProofB64(
            kPair = kClient,
            macId = "mac-1",
            pairSessionIdB64 = sessB64,
            deviceId = "pixel-9",
            clientEphemeralX963B64 = clientEphB64,
            macEphemeralX963B64 = macEphB64,
            publicKeyX963B64 = idPubB64
        )
        val confirmBytes = ProtocolCodec.encodePairConfirm(
            PairConfirmRequest(sessB64, "pixel-9", idPubB64, clientProof, "HARDWARE_TEE|ATTESTED=true", "SM-N950F")
        )
        val confirmStr = String(confirmBytes, StandardCharsets.UTF_8)
        assertTrue(confirmStr.contains("\"v\":2"))
        assertTrue(confirmStr.contains("\"type\":\"PAIR_CONFIRM\""))
        assertFalse(confirmStr.contains(secretCode))

        // Wrong pairing code must derive a different key & fail proof verification
        val kWrong = PairingSessionCrypto.derivePairingKey(
            ephemeralPrivateKey = macEph.private,
            clientEphemeralX963 = clientEphX963,
            macEphemeralX963 = macEphX963,
            pairingCode = "000000",
            pairSessionId = sessBytes
        )
        assertFalse(kClient.contentEquals(kWrong))
        assertFalse(
            PairingSessionCrypto.verifyMacProof(
                kPair = kWrong,
                macProofB64 = clientProof,
                macId = "mac-1",
                pairSessionIdB64 = sessB64,
                deviceId = "pixel-9",
                clientEphemeralX963B64 = clientEphB64,
                macEphemeralX963B64 = macEphB64,
                publicKeyX963B64 = idPubB64
            )
        )

        val nonceB64 = Base64.getEncoder().encodeToString(ByteArray(32) { 0x11 })
        val challengeJson = """{"v":2,"type":"CHALLENGE","nonceB64":"$nonceB64","macId":"mac-1","timestamp":1732885000}"""
        val incoming = ProtocolCodec.decodeIncomingMessage(challengeJson.toByteArray(StandardCharsets.UTF_8))
        assertTrue(incoming is IncomingProtocolMessage.ChallengeMsg)
        val challenge = (incoming as IncomingProtocolMessage.ChallengeMsg).challenge

        val payload = ProtocolCodec.buildSignedPayload(challenge.nonceB64, challenge.macId, challenge.timestamp, -54)
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(identityKp.private)
        signer.update(payload)
        val derSig = signer.sign()
        assertEquals(0x30.toByte(), derSig[0])

        val authRespBytes = ProtocolCodec.encodeAuthResponse(
            AuthResponse(
                deviceId = "pixel-9",
                nonceB64 = challenge.nonceB64,
                timestamp = challenge.timestamp,
                signatureDerB64 = Base64.getEncoder().encodeToString(derSig),
                rssi = -54
            )
        )
        val authRespStr = String(authRespBytes, StandardCharsets.UTF_8)
        assertTrue(authRespStr.contains("\"v\":2"))
        assertTrue(authRespStr.contains("\"rssi\":-54"))

        // Decode AUTH_STATUS with canonical errorCode
        val statusJson = """{"v":2,"type":"AUTH_STATUS","status":"DENIED","reason":"device_revoked","errorCode":"E_DEVICE_REVOKED"}"""
        val decodedStatus = ProtocolCodec.decodeIncomingMessage(statusJson.toByteArray(StandardCharsets.UTF_8))
        assertEquals(
            IncomingProtocolMessage.AuthStatusMsg(AuthStatus("DENIED", "device_revoked", "E_DEVICE_REVOKED")),
            decodedStatus
        )
    }

    @Test(expected = IllegalArgumentException::class)
    fun decodeRejectsUnsupportedProtocolVersion() {
        val json = """{"v":99,"type":"AUTH_STATUS","status":"UNLOCKED","reason":"ok"}"""
        ProtocolCodec.decodeIncomingMessage(json.toByteArray(StandardCharsets.UTF_8))
    }

    @Test
    fun pairedMacStoreCodecSupportsMultiMacUpsertAndRemoval() {
        val r1 = PairedMacRecord("mac-1", "MacBook Pro", "AA:BB:CC:DD:EE:01", 1000L)
        val r2 = PairedMacRecord("mac-2", "Mac Studio", "AA:BB:CC:DD:EE:02", 2000L)
        val list = PairedMacStoreCodec.upsert(PairedMacStoreCodec.upsert(emptyList(), r1), r2)
        val encoded = PairedMacStoreCodec.encodeList(list)
        val decoded = PairedMacStoreCodec.decodeList(encoded)
        assertEquals(2, decoded.size)
        assertEquals("mac-2", decoded[0].macId)
        assertEquals("mac-1", decoded[1].macId)

        val afterRemove = PairedMacStoreCodec.removeByMacId(decoded, "mac-2")
        assertEquals(1, afterRemove.size)
        assertEquals("mac-1", afterRemove[0].macId)
    }

    @Test
    fun biometricKeyManagerDeletesKeyAndThrowsInvalidatedExceptionOnNewEnrollment() {
        val deletedAliases = mutableListOf<String>()
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        val dummyPrivate = kpg.generateKeyPair().private

        val throwingSignature = object : Signature("SHA256withECDSA") {
            init {
                // Delegate constructor; engineInitSign throws KeyPermanentlyInvalidatedException
            }
            override fun engineInitVerify(publicKey: java.security.PublicKey?) {}
            override fun engineInitSign(privateKey: PrivateKey?) {
                throw KeyPermanentlyInvalidatedException("New fingerprint enrolled")
            }
            override fun engineUpdate(b: Byte) {}
            override fun engineUpdate(b: ByteArray?, off: Int, len: Int) {}
            override fun engineSign(): ByteArray = ByteArray(0)
            override fun engineVerify(sigBytes: ByteArray?): Boolean = false
            @Deprecated("Deprecated in Java")
            override fun engineSetParameter(param: String?, value: Any?) {}
            @Deprecated("Deprecated in Java")
            override fun engineGetParameter(param: String?): Any? = null
        }

        val mgr = BiometricKeyManager(
            keyAlias = "MacBioUnlockP256Key_mac1",
            signatureFactory = { throwingSignature },
            keyLoader = { dummyPrivate },
            keyDeleter = { deletedAliases.add(it) }
        )

        var caught: BiometricKeyInvalidatedException? = null
        try {
            mgr.createCryptoObject()
        } catch (e: BiometricKeyInvalidatedException) {
            caught = e
        }
        assertTrue(caught != null)
        assertTrue(caught!!.message!!.contains("re-pair", ignoreCase = true))
        assertEquals(listOf("MacBioUnlockP256Key_mac1"), deletedAliases)
    }

    @Test
    fun challengeValidatorRejectsWrongMacIdUnpairedClockSkewAndWeakRssi() {
        val validNonce = Base64.getEncoder().encodeToString(ByteArray(32) { 0x22 })
        val now = 1_732_885_000L
        val validChallenge = ChallengeMessage(nonceB64 = validNonce, macId = "mac-pinned", timestamp = now)

        assertTrue(
            ChallengeSecurityValidator.validateBeforeSigning(
                challenge = validChallenge,
                pinnedMacId = "mac-pinned",
                measuredRssi = -58,
                minRssiThreshold = -70,
                requireRssi = true,
                nowEpochSeconds = now + 2
            ) is ChallengeValidationResult.Valid
        )

        // Wrong macId refused
        assertTrue(
            ChallengeSecurityValidator.validateBeforeSigning(
                challenge = validChallenge.copy(macId = "evil-mac"),
                pinnedMacId = "mac-pinned",
                measuredRssi = -50,
                nowEpochSeconds = now
            ) is ChallengeValidationResult.Rejected
        )

        // Unpaired (null pinnedMacId) refused
        assertTrue(
            ChallengeSecurityValidator.validateBeforeSigning(
                challenge = validChallenge,
                pinnedMacId = null,
                measuredRssi = -50,
                nowEpochSeconds = now
            ) is ChallengeValidationResult.Rejected
        )

        // Excessive clock skew (>30s) refused with clear message
        val skewRes = ChallengeSecurityValidator.validateBeforeSigning(
            challenge = validChallenge.copy(timestamp = now - 45),
            pinnedMacId = "mac-pinned",
            measuredRssi = -50,
            nowEpochSeconds = now
        )
        assertTrue(skewRes is ChallengeValidationResult.Rejected)
        assertTrue((skewRes as ChallengeValidationResult.Rejected).reason.contains("clock skew"))

        // Weak RSSI refused
        assertTrue(
            ChallengeSecurityValidator.validateBeforeSigning(
                challenge = validChallenge,
                pinnedMacId = "mac-pinned",
                measuredRssi = -82,
                minRssiThreshold = -70,
                nowEpochSeconds = now
            ) is ChallengeValidationResult.Rejected
        )

        // Missing RSSI when required refused
        assertTrue(
            ChallengeSecurityValidator.validateBeforeSigning(
                challenge = validChallenge,
                pinnedMacId = "mac-pinned",
                measuredRssi = null,
                requireRssi = true,
                nowEpochSeconds = now
            ) is ChallengeValidationResult.Rejected
        )
    }

    @Test
    fun keyAttestationParserVerifiesTeeLevelAndRejectsChallengeMismatch() {
        val challenge = byteArrayOf(1, 2, 3, 4)
        // Construct minimal DER KeyDescription: SEQUENCE { INT 3, ENUM 1 (TEE), INT 4, ENUM 1, OCTET(challenge) }
        val inner = byteArrayOf(
            0x02, 0x01, 0x03,
            0x0A, 0x01, 0x01,
            0x02, 0x01, 0x04,
            0x0A, 0x01, 0x01,
            0x04, 0x04, 1, 2, 3, 4
        )
        val seq = byteArrayOf(0x30, inner.size.toByte()) + inner
        val outerOctet = byteArrayOf(0x04, seq.size.toByte()) + seq

        val report = KeyAttestationVerifier.parseFromExtensionValue(outerOctet, expectedChallenge = challenge)
        assertEquals("TEE", report.securityLevelLabel)
        assertEquals(1, report.attestationSecurityLevel)

        val mismatched = runCatching {
            KeyAttestationVerifier.parseFromExtensionValue(outerOctet, expectedChallenge = byteArrayOf(9, 9, 9, 9))
        }
        assertTrue(mismatched.isFailure)
    }

    @Test(expected = SecurityException::class)
    fun debugSoftwareKeySignerBlockedInNonDebugReleaseBuild() {
        val signer = DebugSoftwareKeySigner(isDebugBuild = false)
        signer.getPublicKeyX963Base64()
    }

    @Test(expected = IllegalArgumentException::class)
    fun decodeIncomingMessageRejectsUnsupportedType() {
        ProtocolCodec.decodeIncomingMessage("""{"v":2,"type":"UNKNOWN"}""".toByteArray(StandardCharsets.UTF_8))
    }

    @Test(expected = org.json.JSONException::class)
    fun decodeIncomingMessageRejectsMalformedJson() {
        ProtocolCodec.decodeIncomingMessage("not valid json".toByteArray(StandardCharsets.UTF_8))
    }

    @Test
    fun x963EncodingPadsShortCoordinatesTo32Bytes() {
        val params = java.security.AlgorithmParameters.getInstance("EC")
        params.init(ECGenParameterSpec("secp256r1"))
        val ecSpec = params.getParameterSpec(java.security.spec.ECParameterSpec::class.java)
        val point = java.security.spec.ECPoint(java.math.BigInteger.ONE, java.math.BigInteger.valueOf(2))
        val keySpec = java.security.spec.ECPublicKeySpec(point, ecSpec)
        val kf = java.security.KeyFactory.getInstance("EC")
        val pubKey = kf.generatePublic(keySpec) as ECPublicKey

        val encoded = ProtocolCodec.encodePublicKeyX963(pubKey)
        assertEquals(65, encoded.size)
        assertEquals(0x04.toByte(), encoded[0])
        assertEquals(1.toByte(), encoded[32])
        assertEquals(2.toByte(), encoded[64])
    }
}
