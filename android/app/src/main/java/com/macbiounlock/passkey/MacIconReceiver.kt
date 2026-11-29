package com.macbiounlock.passkey

import java.io.ByteArrayOutputStream
import java.security.MessageDigest

/**
 * Receives the one-off picture of the paired Mac: a small JSON header line, then exactly `size` raw PNG bytes.
 * Verifies the size cap and the id (first 8 bytes of SHA-256) before anything is accepted.
 */
class MacIconReceiver(private val expectedId: String, private val maxBytes: Int = 64 * 1024) {
    sealed class Result {
        object Progress : Result()
        data class Done(val png: ByteArray) : Result()
        data class Failed(val reason: String) : Result()
    }

    private val head = ByteArrayOutputStream()
    private var body: ByteArrayOutputStream? = null
    private var expectedSize = -1

    fun feed(bytes: ByteArray): Result {
        if (body == null) {
            head.write(bytes)
            val all = head.toByteArray()
            if (all.size > 1024 && endOfObject(all) < 0) return Result.Failed("icon header too long")
            val end = endOfObject(all)
            if (end < 0) return Result.Progress
            val json = runCatching { org.json.JSONObject(String(all, 0, end + 1, Charsets.UTF_8)) }.getOrNull()
                ?: return Result.Failed("icon header unreadable")
            if (json.optString("type") != "ICON_DATA") return Result.Failed("unexpected reply")
            if (json.optString("iconId") != expectedId) return Result.Failed("icon id mismatch")
            val size = json.optInt("size", -1)
            if (size <= 0 || size > maxBytes) return Result.Failed("icon size not allowed")
            expectedSize = size
            body = ByteArrayOutputStream(size).also { it.write(all, end + 1, all.size - end - 1) }
        } else {
            body!!.write(bytes)
        }
        val b = body!!
        if (b.size() < expectedSize) return Result.Progress
        val png = b.toByteArray().copyOf(expectedSize)
        return if (idOf(png) == expectedId) Result.Done(png) else Result.Failed("icon hash mismatch")
    }

    private fun endOfObject(a: ByteArray): Int {
        var depth = 0; var inStr = false; var esc = false; var seen = false
        for (i in a.indices) {
            val c = a[i].toInt() and 0xFF
            if (inStr) { if (esc) esc = false else if (c == 0x5C) esc = true else if (c == 0x22) inStr = false }
            else if (c == 0x22) inStr = true
            else if (c == 0x7B) { depth++; seen = true }
            else if (c == 0x7D) { depth--; if (seen && depth == 0) return i }
        }
        return -1
    }

    companion object {
        fun idOf(png: ByteArray): String =
            MessageDigest.getInstance("SHA-256").digest(png).take(8).joinToString("") { "%02x".format(it) }
    }
}
