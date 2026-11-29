package com.macbiounlock.passkey

import android.content.Context
import android.security.keystore.KeyProperties
import android.security.keystore.KeyProtection
import org.json.JSONObject
import java.security.Key
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Per-pairing encrypted channel, byte-compatible with the Mac's `ChannelCrypto` (AES-256-GCM).
 * Key = HKDF(kPair, "fingo-channel-v1"). Envelope: {"v":3,"type":"ENC","kid","n":b64 IV,"c":b64 ciphertext‖tag};
 * `ENC_BIN` = same header with "size" followed by that many raw bytes (used for the picture).
 */
object ChannelCrypto {
    enum class Dir(val tag: String) { P2M("p2m"), M2P("m2p") }
    class Envelope(val kid: String, val iv: ByteArray, val sealed: ByteArray)

    fun deriveKey(kPair: ByteArray): ByteArray =
        PairingSessionCrypto.hkdfSha256(kPair, ByteArray(32), "fingo-channel-v1".toByteArray())

    fun keyId(raw: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(raw).take(8).joinToString("") { "%02x".format(it) }

    private fun aad(kid: String, dir: Dir) = "fingo-v3|$kid|${dir.tag}".toByteArray()

    fun seal(plain: ByteArray, key: Key, kid: String, dir: Dir, binary: Boolean = false, iv: ByteArray? = null): ByteArray {
        val nonce = iv ?: ByteArray(12).also { SecureRandom().nextBytes(it) }
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, nonce))
        c.updateAAD(aad(kid, dir))
        val sealed = c.doFinal(plain)
        val o = JSONObject().put("v", 3).put("type", if (binary) "ENC_BIN" else "ENC").put("kid", kid)
            .put("n", Base64.getEncoder().encodeToString(nonce))
        if (binary) o.put("size", sealed.size) else o.put("c", Base64.getEncoder().encodeToString(sealed))
        val head = o.toString().toByteArray()
        return if (binary) head + sealed else head
    }

    fun parse(bytes: ByteArray): Envelope? = runCatching {
        if (bytes.size >= 8192) return null
        val o = JSONObject(String(bytes))
        if (o.optString("type") != "ENC" || o.optInt("v") != 3) return null
        val iv = Base64.getDecoder().decode(o.getString("n"))
        val sealed = Base64.getDecoder().decode(o.getString("c"))
        if (iv.size != 12 || sealed.size < 16) null else Envelope(o.getString("kid"), iv, sealed)
    }.getOrNull()

    fun open(env: Envelope, key: Key, dir: Dir): ByteArray? = runCatching {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, env.iv))
        c.updateAAD(aad(env.kid, dir))
        c.doFinal(env.sealed)
    }.getOrNull()
}

/** Where the phone finds the channel key for a paired Mac. */
interface ChannelKeyLookup {
    /** (key, key id) or null when this Mac was paired before encryption existed. */
    fun get(macId: String): Pair<Key, String>?
}

/** Keys live in the AndroidKeyStore as non-exportable AES keys, one per paired Mac. Only the (non-secret) key id is kept in prefs. */
class AndroidChannelKeys(private val context: Context) : ChannelKeyLookup {
    private val prefs by lazy { context.applicationContext.getSharedPreferences("fingo_channel", Context.MODE_PRIVATE) }
    private fun alias(macId: String) = "fingo.channel.$macId"
    private fun store() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    fun put(macId: String, raw: ByteArray) {
        val prot = KeyProtection.Builder(KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(false) // the IV is chosen per message by ChannelCrypto
            .build()
        store().setEntry(alias(macId), KeyStore.SecretKeyEntry(SecretKeySpec(raw, "AES")), prot)
        prefs.edit().putString("kid_$macId", ChannelCrypto.keyId(raw)).apply()
    }

    override fun get(macId: String): Pair<Key, String>? = runCatching {
        val kid = prefs.getString("kid_$macId", null) ?: return null
        val key = store().getKey(alias(macId), null) ?: return null
        key to kid
    }.getOrNull()

    fun delete(macId: String) {
        runCatching { store().deleteEntry(alias(macId)) }
        prefs.edit().remove("kid_$macId").apply()
    }
}
