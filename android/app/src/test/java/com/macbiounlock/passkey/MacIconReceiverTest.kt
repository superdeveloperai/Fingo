package com.macbiounlock.passkey

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class MacIconReceiverTest {
    private val png = ByteArray(3000) { (it % 251).toByte() }
    private val id = MacIconReceiver.idOf(png)
    private fun frame(size: Int = png.size, iconId: String = id, data: ByteArray = png) =
        """{"v":2,"type":"ICON_DATA","iconId":"$iconId","size":$size}""".toByteArray() + data

    private fun feedInPieces(rx: MacIconReceiver, all: ByteArray, piece: Int): MacIconReceiver.Result {
        var last: MacIconReceiver.Result = MacIconReceiver.Result.Progress
        var i = 0
        while (i < all.size) { last = rx.feed(all.copyOfRange(i, minOf(all.size, i + piece))); i += piece }
        return last
    }

    @Test fun acceptsAnImageArrivingInTinyBlePieces() {
        val r = feedInPieces(MacIconReceiver(id), frame(), 20)
        assertTrue(r is MacIconReceiver.Result.Done)
        assertArrayEquals(png, (r as MacIconReceiver.Result.Done).png)
    }

    @Test fun rejectsWrongIdOversizeAndCorruptedBytes() {
        assertTrue(feedInPieces(MacIconReceiver(id), frame(iconId = "0000000000000000"), 20) is MacIconReceiver.Result.Failed)
        assertTrue(MacIconReceiver(id).feed(frame(size = 999_999)) is MacIconReceiver.Result.Failed)
        val bad = png.copyOf().also { it[10] = (it[10] + 1).toByte() }
        assertTrue(feedInPieces(MacIconReceiver(id), frame(data = bad), 20) is MacIconReceiver.Result.Failed)
    }

    @Test fun nonIconRepliesAreRefused() {
        val r = MacIconReceiver(id).feed("""{"type":"AUTH_STATUS","status":"X"}""".toByteArray())
        assertTrue(r is MacIconReceiver.Result.Failed)
    }
}
