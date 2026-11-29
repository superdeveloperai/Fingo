package com.macbiounlock.passkey

import org.json.JSONArray
import org.json.JSONObject
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.util.Base64
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

data class PairInitRequest(
    val deviceId: String,
    val clientEphemeralX963B64: String,
    val deviceName: String? = null
)

data class PairChallengeResponse(
    val macId: String,
    val pairSessionIdB64: String,
    val macEphemeralX963B64: String
)

data class PairConfirmRequest(
    val pairSessionIdB64: String,
    val deviceId: String,
    val publicKeyX963B64: String,
    val clientProofB64: String,
    val keyAttestationSummary: String? = null,
    val deviceName: String? = null
)

/** Cosmetic description of the paired Mac (model family + finish) so the phone can draw and colour it. Display only. */
data class MacLook(
    val family: String,     // macbook-pro, macbook-air, imac, mac-mini, mac-studio, mac-pro, mac
    val name: String,       // "MacBook Pro"
    val color: String,      // space-black, silver, space-gray, midnight, starlight, sky-blue, gold, blue, green, pink, ...
    val colorHex: String,   // "#2E2E30"
    val chip: String? = null,
    val iconId: String? = null
) {
    fun toJson(): JSONObject = JSONObject()
        .put("family", family).put("name", name).put("color", color).put("colorHex", colorHex)
        .also { if (chip != null) it.put("chip", chip); if (iconId != null) it.put("iconId", iconId) }

    companion object {
        fun fromJson(o: JSONObject?): MacLook? {
            if (o == null) return null
            val family = o.optString("family", "").take(24)
            val color = o.optString("color", "").take(24)
            if (family.isBlank() || color.isBlank()) return null
            return MacLook(
                family = family,
                name = o.optString("name", "Mac").take(40).ifBlank { "Mac" },
                color = color,
                colorHex = o.optString("colorHex", "#8E8E93").take(9),
                chip = o.optString("chip", "").take(40).ifBlank { null },
                iconId = o.optString("iconId", "").take(32).ifBlank { null }
            )
        }
    }
}

data class PairAck(
    val status: String,
    val macId: String,
    val macProofB64: String? = null,
    val reason: String? = null,
    val errorCode: String? = null,
    val mac: MacLook? = null
)

data class ChallengeMessage(
    val nonceB64: String,
    val macId: String,
    val timestamp: Long
)

data class AuthResponse(
    val deviceId: String,
    val nonceB64: String,
    val timestamp: Long,
    val signatureDerB64: String,
    val rssi: Int? = null
)

data class AuthStatus(
    val status: String,
    val reason: String,
    val errorCode: String? = null,
    val mac: MacLook? = null
)

data class PairedMacRecord(
    val macId: String,
    val name: String,
    val address: String,
    val lastUnlockedEpoch: Long? = null,
    val look: MacLook? = null
)

object PairedMacStoreCodec {
    fun encodeList(records: List<PairedMacRecord>): String {
        val arr = JSONArray()
        for (rec in records) {
            val obj = JSONObject()
                .put("macId", rec.macId)
                .put("name", rec.name)
                .put("address", rec.address)
            if (rec.lastUnlockedEpoch != null) {
                obj.put("lastUnlockedEpoch", rec.lastUnlockedEpoch)
            }
            if (rec.look != null) obj.put("look", rec.look.toJson())
            arr.put(obj)
        }
        return arr.toString()
    }

    fun decodeList(json: String?): List<PairedMacRecord> {
        if (json.isNullOrBlank()) return emptyList()
        return runCatching {
            val arr = JSONArray(json)
            val out = mutableListOf<PairedMacRecord>()
            for (i in 0 until arr.length()) {
                val obj = arr.getJSONObject(i)
                val macId = obj.optString("macId", "").trim()
                val address = obj.optString("address", "").trim()
                if (macId.isNotEmpty() && address.isNotEmpty()) {
                    out.add(
                        PairedMacRecord(
                            macId = macId,
                            name = obj.optString("name", "MacBioUnlock").ifBlank { "MacBioUnlock" },
                            address = address,
                            lastUnlockedEpoch = if (obj.has("lastUnlockedEpoch") && !obj.isNull("lastUnlockedEpoch")) {
                                obj.getLong("lastUnlockedEpoch")
                            } else null,
                            look = MacLook.fromJson(obj.optJSONObject("look"))
                        )
                    )
                }
            }
            out
        }.getOrDefault(emptyList())
    }

    fun upsert(records: List<PairedMacRecord>, newRecord: PairedMacRecord): List<PairedMacRecord> {
        val filtered = records.filterNot { it.macId == newRecord.macId }
        return listOf(newRecord) + filtered
    }

    fun removeByMacId(records: List<PairedMacRecord>, macId: String): List<PairedMacRecord> {
        return records.filterNot { it.macId == macId }
    }
}

sealed class IncomingProtocolMessage {
    data class PairChallengeMsg(val challenge: PairChallengeResponse) : IncomingProtocolMessage()
    data class PairAckMsg(val ack: PairAck) : IncomingProtocolMessage()
    data class ChallengeMsg(val challenge: ChallengeMessage) : IncomingProtocolMessage()
    data class AuthStatusMsg(val authStatus: AuthStatus) : IncomingProtocolMessage()
}

object PairingSessionCrypto {
    private const val PBKDF2_PREFIX = "MACBIO-PAIR-PBKDF2|"
    private const val PAIRING_INFO = "MACBIOUNLOCK-PAIR-V2"
    private const val PBKDF2_ITERATIONS = 20_000

    fun generateEphemeralKeyPair(): KeyPair {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        return kpg.generateKeyPair()
    }

    fun decodePublicKeyX963(x963Bytes: ByteArray): ECPublicKey {
        require(x963Bytes.size == 65 && x963Bytes[0] == 0x04.toByte()) {
            "Invalid X9.63 uncompressed P-256 public key"
        }
        val params = AlgorithmParameters.getInstance("EC")
        params.init(ECGenParameterSpec("secp256r1"))
        val ecSpec = params.getParameterSpec(ECParameterSpec::class.java)
        val xBytes = x963Bytes.copyOfRange(1, 33)
        val yBytes = x963Bytes.copyOfRange(33, 65)
        val point = ECPoint(BigInteger(1, xBytes), BigInteger(1, yBytes))
        val kf = KeyFactory.getInstance("EC")
        return kf.generatePublic(ECPublicKeySpec(point, ecSpec)) as ECPublicKey
    }

    fun derivePairingKey(
        ephemeralPrivateKey: PrivateKey,
        clientEphemeralX963: ByteArray,
        macEphemeralX963: ByteArray,
        pairingCode: String,
        pairSessionId: ByteArray,
        peerEphemeralX963: ByteArray = macEphemeralX963
    ): ByteArray {
        require(pairingCode.isNotEmpty()) { "Pairing code must not be empty" }
        val peerPub = decodePublicKeyX963(peerEphemeralX963)
        val ka = KeyAgreement.getInstance("ECDH")
        ka.init(ephemeralPrivateKey)
        ka.doPhase(peerPub, true)
        val sharedSecret = ka.generateSecret()

        val prefixBytes = PBKDF2_PREFIX.toByteArray(StandardCharsets.UTF_8)
        val pbkdfSalt = ByteArray(prefixBytes.size + pairSessionId.size)
        System.arraycopy(prefixBytes, 0, pbkdfSalt, 0, prefixBytes.size)
        System.arraycopy(pairSessionId, 0, pbkdfSalt, prefixBytes.size, pairSessionId.size)

        val chars = pairingCode.toCharArray()
        val stretchedCode = try {
            val skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
            val spec = PBEKeySpec(chars, pbkdfSalt, PBKDF2_ITERATIONS, 256)
            skf.generateSecret(spec).encoded
        } finally {
            chars.fill('\u0000')
        }

        val ikm = ByteArray(sharedSecret.size + stretchedCode.size)
        System.arraycopy(sharedSecret, 0, ikm, 0, sharedSecret.size)
        System.arraycopy(stretchedCode, 0, ikm, sharedSecret.size, stretchedCode.size)

        val hkdfSalt = ByteArray(clientEphemeralX963.size + macEphemeralX963.size)
        System.arraycopy(clientEphemeralX963, 0, hkdfSalt, 0, clientEphemeralX963.size)
        System.arraycopy(macEphemeralX963, 0, hkdfSalt, clientEphemeralX963.size, macEphemeralX963.size)

        return try {
            hkdfSha256(
                ikm = ikm,
                salt = hkdfSalt,
                info = PAIRING_INFO.toByteArray(StandardCharsets.UTF_8)
            )
        } finally {
            sharedSecret.fill(0)
            stretchedCode.fill(0)
            ikm.fill(0)
        }
    }

    fun computeClientProofB64(
        kPair: ByteArray,
        macId: String,
        pairSessionIdB64: String,
        deviceId: String,
        clientEphemeralX963B64: String,
        macEphemeralX963B64: String,
        publicKeyX963B64: String
    ): String {
        val transcript = "CLIENT-CONFIRM|$macId|$pairSessionIdB64|$deviceId|$clientEphemeralX963B64|$macEphemeralX963B64|$publicKeyX963B64"
        return Base64.getEncoder().encodeToString(hmacSha256(kPair, transcript.toByteArray(StandardCharsets.UTF_8)))
    }

    fun verifyMacProof(
        kPair: ByteArray,
        macProofB64: String?,
        macId: String,
        pairSessionIdB64: String,
        deviceId: String,
        clientEphemeralX963B64: String,
        macEphemeralX963B64: String,
        publicKeyX963B64: String
    ): Boolean {
        if (macProofB64.isNullOrBlank()) return false
        val provided = runCatching { Base64.getDecoder().decode(macProofB64) }.getOrNull() ?: return false
        val transcript = "MAC-CONFIRM|$macId|$pairSessionIdB64|$deviceId|$clientEphemeralX963B64|$macEphemeralX963B64|$publicKeyX963B64"
        val expected = hmacSha256(kPair, transcript.toByteArray(StandardCharsets.UTF_8))
        return MessageDigest.isEqual(provided, expected)
    }

    internal fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray): ByteArray {
        val prk = hmacSha256(salt, ikm)
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(prk, "HmacSHA256"))
        mac.update(info)
        mac.update(0x01.toByte())
        return mac.doFinal()
    }

    private fun hmacSha256(key: ByteArray, message: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(message)
    }
}

object ProtocolCodec {
    const val PROTOCOL_VERSION = 2
    const val SERVICE_UUID = "6E400001-B5A3-F393-E0A9-E50E24DCCA9E"
    const val CHALLENGE_CHAR_UUID = "6E400002-B5A3-F393-E0A9-E50E24DCCA9E"
    const val RESPONSE_CHAR_UUID = "6E400003-B5A3-F393-E0A9-E50E24DCCA9E"
    const val PAYLOAD_PREFIX = "MACBIOUNLOCK-V2"
    const val MAX_INCOMING_FRAME_BYTES = 16384
    const val MAX_JSON_DEPTH = 16
    const val DEFAULT_MIN_RSSI = -70
    const val MAX_CLOCK_SKEW_SECONDS = 30L

    const val ERR_DEVICE_REVOKED = "E_DEVICE_REVOKED"
    const val ERR_DEVICE_UNPAIRED = "E_DEVICE_UNPAIRED"

    fun encodePublicKeyX963(publicKey: ECPublicKey): ByteArray {
        val x = toUnsigned32Bytes(publicKey.w.affineX)
        val y = toUnsigned32Bytes(publicKey.w.affineY)
        val out = ByteArray(65)
        out[0] = 0x04
        System.arraycopy(x, 0, out, 1, 32)
        System.arraycopy(y, 0, out, 33, 32)
        return out
    }

    fun encodePublicKeyX963Base64(publicKey: ECPublicKey): String {
        return Base64.getEncoder().encodeToString(encodePublicKeyX963(publicKey))
    }

    /** Canonical payload signed by AndroidKeyStore binding nonce, macId, timestamp, and measured RSSI. */
    fun buildSignedPayload(
        nonceB64: String,
        macId: String,
        timestamp: Long,
        rssi: Int? = null
    ): ByteArray {
        val rssiTag = rssi?.toString() ?: "none"
        val text = "$PAYLOAD_PREFIX|$nonceB64|$macId|$timestamp|$rssiTag"
        return text.toByteArray(StandardCharsets.UTF_8)
    }

    fun encodePairInit(req: PairInitRequest): ByteArray {
        val obj = JSONObject()
            .put("v", PROTOCOL_VERSION)
            .put("type", "PAIR_INIT")
            .put("deviceId", req.deviceId)
            .put("clientEphemeralX963B64", req.clientEphemeralX963B64)
        if (!req.deviceName.isNullOrBlank()) {
            obj.put("deviceName", req.deviceName.take(64))
        }
        return obj.toString().toByteArray(StandardCharsets.UTF_8)
    }

    fun encodePairConfirm(req: PairConfirmRequest): ByteArray {
        val obj = JSONObject()
            .put("v", PROTOCOL_VERSION)
            .put("type", "PAIR_CONFIRM")
            .put("pairSessionIdB64", req.pairSessionIdB64)
            .put("deviceId", req.deviceId)
            .put("publicKeyX963B64", req.publicKeyX963B64)
            .put("clientProofB64", req.clientProofB64)
        if (!req.deviceName.isNullOrBlank()) {
            obj.put("deviceName", req.deviceName.take(64))
        }
        if (!req.keyAttestationSummary.isNullOrBlank()) {
            obj.put("keyAttestationSummary", req.keyAttestationSummary)
        }
        return obj.toString().toByteArray(StandardCharsets.UTF_8)
    }

    fun encodeChallengeRequest(): ByteArray {
        val obj = JSONObject()
            .put("v", PROTOCOL_VERSION)
            .put("type", "CHALLENGE_REQ")
        return obj.toString().toByteArray(StandardCharsets.UTF_8)
    }

    fun encodeAuthResponse(resp: AuthResponse): ByteArray {
        val obj = JSONObject()
            .put("v", PROTOCOL_VERSION)
            .put("type", "AUTH_RESP")
            .put("deviceId", resp.deviceId)
            .put("nonceB64", resp.nonceB64)
            .put("timestamp", resp.timestamp)
            .put("signatureDerB64", resp.signatureDerB64)
        if (resp.rssi != null) {
            obj.put("rssi", resp.rssi)
        }
        return obj.toString().toByteArray(StandardCharsets.UTF_8)
    }

    fun decodeIncomingMessage(bytes: ByteArray): IncomingProtocolMessage {
        require(bytes.isNotEmpty() && bytes.size <= MAX_INCOMING_FRAME_BYTES) {
            "Invalid incoming BLE message size: ${bytes.size}"
        }
        val json = JSONObject(String(bytes, StandardCharsets.UTF_8))
        if (json.has("v") && !json.isNull("v")) {
            val version = json.getInt("v")
            require(version == PROTOCOL_VERSION) {
                "Unsupported protocol version: $version"
            }
        }
        return when (val type = json.getString("type")) {
            "PAIR_CHALLENGE" -> {
                val macId = json.getString("macId").trim()
                val pairSessionIdB64 = json.getString("pairSessionIdB64")
                val macEphemeralX963B64 = json.getString("macEphemeralX963B64")
                require(macId.isNotEmpty()) { "Empty macId in PAIR_CHALLENGE" }
                val sessBytes = Base64.getDecoder().decode(pairSessionIdB64)
                require(sessBytes.size in 16..64) { "Invalid pairSessionId length" }
                val ephBytes = Base64.getDecoder().decode(macEphemeralX963B64)
                require(ephBytes.size == 65 && ephBytes[0] == 0x04.toByte()) { "Invalid mac ephemeral key" }
                IncomingProtocolMessage.PairChallengeMsg(
                    PairChallengeResponse(
                        macId = macId,
                        pairSessionIdB64 = pairSessionIdB64,
                        macEphemeralX963B64 = macEphemeralX963B64
                    )
                )
            }
            "PAIR_ACK" -> IncomingProtocolMessage.PairAckMsg(
                PairAck(
                    status = json.getString("status"),
                    macId = json.getString("macId"),
                    macProofB64 = if (json.has("macProofB64") && !json.isNull("macProofB64")) json.getString("macProofB64") else null,
                    reason = if (json.has("reason") && !json.isNull("reason")) json.getString("reason") else null,
                    errorCode = if (json.has("errorCode") && !json.isNull("errorCode")) json.getString("errorCode") else null,
                    mac = MacLook.fromJson(json.optJSONObject("mac"))
                )
            )
            "CHALLENGE" -> {
                val nonceB64 = json.getString("nonceB64")
                val macId = json.getString("macId").trim()
                val timestamp = json.getLong("timestamp")
                require(macId.isNotEmpty()) { "Empty macId in CHALLENGE" }
                val nonceBytes = Base64.getDecoder().decode(nonceB64)
                require(nonceBytes.size == 32) { "Invalid challenge nonce length" }
                IncomingProtocolMessage.ChallengeMsg(
                    ChallengeMessage(
                        nonceB64 = nonceB64,
                        macId = macId,
                        timestamp = timestamp
                    )
                )
            }
            "AUTH_STATUS" -> IncomingProtocolMessage.AuthStatusMsg(
                AuthStatus(
                    status = json.getString("status"),
                    reason = json.optString("reason", ""),
                    errorCode = if (json.has("errorCode") && !json.isNull("errorCode")) json.getString("errorCode") else null,
                    mac = MacLook.fromJson(json.optJSONObject("mac"))
                )
            )
            else -> throw IllegalArgumentException("Unsupported message type: $type")
        }
    }

    private fun toUnsigned32Bytes(value: BigInteger): ByteArray {
        require(value.signum() >= 0) { "EC coordinate must be non-negative" }
        val raw = value.toByteArray()
        val out = ByteArray(32)
        if (raw.size == 32) {
            return raw
        }
        if (raw.size > 32) {
            // BigInteger may include a leading 0x00 sign byte
            val offset = raw.size - 32
            System.arraycopy(raw, offset, out, 0, 32)
        } else {
            val destOffset = 32 - raw.size
            System.arraycopy(raw, 0, out, destOffset, raw.size)
        }
        return out
    }
}
