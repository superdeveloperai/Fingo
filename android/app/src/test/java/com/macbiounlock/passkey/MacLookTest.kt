package com.macbiounlock.passkey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class MacLookTest {
    private val macJson = """{"family":"macbook-pro","name":"MacBook Pro","color":"space-black","colorHex":"#2E2E30","chip":"Apple M3 Pro"}"""

    @Test fun pairAckCarriesTheMacLook() {
        val raw = """{"v":2,"type":"PAIR_ACK","status":"PAIRED","macId":"m1","mac":$macJson}"""
        val msg = ProtocolCodec.decodeIncomingMessage(raw.toByteArray()) as IncomingProtocolMessage.PairAckMsg
        assertEquals("space-black", msg.ack.mac?.color)
        assertEquals("macbook-pro", msg.ack.mac?.family)
        assertEquals("Apple M3 Pro", msg.ack.mac?.chip)
    }

    @Test fun unlockStatusCarriesItAndDeniedDoesNot() {
        val ok = """{"v":2,"type":"AUTH_STATUS","status":"UNLOCKED","reason":"ok","mac":$macJson}"""
        val m1 = ProtocolCodec.decodeIncomingMessage(ok.toByteArray()) as IncomingProtocolMessage.AuthStatusMsg
        assertEquals("MacBook Pro", m1.authStatus.mac?.name)
        val no = """{"v":2,"type":"AUTH_STATUS","status":"DENIED","reason":"auth_locked"}"""
        val m2 = ProtocolCodec.decodeIncomingMessage(no.toByteArray()) as IncomingProtocolMessage.AuthStatusMsg
        assertNull(m2.authStatus.mac)
    }

    @Test fun missingOrJunkLookIsIgnoredNotFatal() {
        assertNull(MacLook.fromJson(null))
        assertNull(MacLook.fromJson(org.json.JSONObject("""{"family":"","color":""}""")))
        val long = MacLook.fromJson(org.json.JSONObject("""{"family":"imac","name":"${"x".repeat(500)}","color":"blue"}"""))
        assertTrue((long?.name?.length ?: 999) <= 40)
    }

    @Test fun lookSurvivesTheSavedPairingList() {
        val look = MacLook("imac", "iMac", "blue", "#3B6FE0", "Apple M3")
        val json = PairedMacStoreCodec.encodeList(listOf(PairedMacRecord("m1", "Fingo", "AA:BB:CC:DD:EE:11", look = look)))
        assertEquals(look, PairedMacStoreCodec.decodeList(json).single().look)
        // Old saved lists (no look) still load.
        val legacy = """[{"macId":"m0","name":"Fingo","address":"AA:BB:CC:DD:EE:22"}]"""
        assertNull(PairedMacStoreCodec.decodeList(legacy).single().look)
    }

    @Test fun everyFinishHasReadableTextOnItsAccent() {
        // WCAG 2.x relative luminance; 3:1 is the bar for large/bold text such as the unlock button label.
        fun lin(v: Float) = if (v <= 0.03928f) v / 12.92f else Math.pow(((v + 0.055f) / 1.055f).toDouble(), 2.4).toFloat()
        fun lum(c: androidx.compose.ui.graphics.Color) = 0.2126f * lin(c.red) + 0.7152f * lin(c.green) + 0.0722f * lin(c.blue)
        listOf("space-black","space-gray","silver","midnight","starlight","sky-blue","gold","blue","green","pink","purple","yellow","orange","unknown").forEach {
            val p = MacPalettes.forColor(it)
            val hi = maxOf(lum(p.accent), lum(p.onAccent)) + 0.05f
            val lo = minOf(lum(p.accent), lum(p.onAccent)) + 0.05f
            assertTrue("$it contrast ${hi / lo}", hi / lo >= 3.0f)
        }
    }
}
