package com.macbiounlock.passkey

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import javax.crypto.spec.SecretKeySpec
import java.util.Base64

class ChannelCryptoTest {
    // Same vector as the Mac test (computed independently with Python `cryptography`).
    private val raw = ByteArray(32) { it.toByte() }
    private val iv = ByteArray(12) { it.toByte() }
    private val plain = """{"v":2,"type":"CHALLENGE_REQ"}""".toByteArray()
    private val kid = "630dcd2966c43366"
    private val cipherB64 = "PCCgOf/X7jn5OOfuk9NaLsuXy3i1NRg5ZzWg1D8UcVmSxMOkwN8c7b86d6w4Fw=="

    @Test fun knownAnswerVectorMatchesMacAndPython() {
        assertEquals(kid, ChannelCrypto.keyId(raw))
        val key = SecretKeySpec(raw, "AES")
        val wire = ChannelCrypto.seal(plain, key, kid, ChannelCrypto.Dir.P2M, iv = iv)
        val o = org.json.JSONObject(String(wire))
        assertEquals(cipherB64, o.getString("c"))
        val env = ChannelCrypto.parse(wire)!!
        assertArrayEquals(plain, ChannelCrypto.open(env, key, ChannelCrypto.Dir.P2M))
    }

    @Test fun wrongDirectionTamperAndWrongKeyAreRejected() {
        val key = SecretKeySpec(raw, "AES")
        val env = ChannelCrypto.parse(ChannelCrypto.seal(plain, key, kid, ChannelCrypto.Dir.P2M))!!
        assertNull(ChannelCrypto.open(env, key, ChannelCrypto.Dir.M2P))
        val bad = env.sealed.clone().also { it[3] = (it[3].toInt() xor 1).toByte() }
        assertNull(ChannelCrypto.open(ChannelCrypto.Envelope(kid, env.iv, bad), key, ChannelCrypto.Dir.P2M))
        assertNull(ChannelCrypto.open(env, SecretKeySpec(ByteArray(32) { 9 }, "AES"), ChannelCrypto.Dir.P2M))
        assertNull(ChannelCrypto.parse("""{"v":2,"type":"CHALLENGE_REQ"}""".toByteArray()))
    }

    @Test fun encryptedPictureRoundTripAndIdCheck() {
        val key = SecretKeySpec(raw, "AES")
        val png = ByteArray(5000) { (it * 7).toByte() }
        val id = MacIconReceiver.idOf(png)
        val inner = """{"v":2,"type":"ICON_DATA","iconId":"$id","size":${png.size}}""".toByteArray() + png
        val wire = ChannelCrypto.seal(inner, key, kid, ChannelCrypto.Dir.M2P, binary = true)
        val rx = MacIconReceiver(id, channel = key to kid)
        var res: MacIconReceiver.Result = MacIconReceiver.Result.Progress
        wire.toList().chunked(20).forEach { res = rx.feed(it.toByteArray()) }
        assertArrayEquals(png, (res as MacIconReceiver.Result.Done).png)
        // wrong key id -> refused
        val rx2 = MacIconReceiver(id, channel = key to "0000000000000000")
        assert(rx2.feed(wire) is MacIconReceiver.Result.Failed)
        // flipped byte in the sealed part -> refused
        val bad = wire.clone().also { it[it.size - 3] = (it[it.size - 3].toInt() xor 1).toByte() }
        assert(MacIconReceiver(id, channel = key to kid).feed(bad) is MacIconReceiver.Result.Failed)
    }
}
