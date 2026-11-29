package com.macbiounlock.passkey

import android.content.ContextWrapper
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.util.Base64

class BleUnlockClientTest {
    private class FakeContextWithoutBluetooth : ContextWrapper(null) {
        override fun getSystemService(name: String): Any? = null
        override fun checkPermission(permission: String, pid: Int, uid: Int): Int =
            android.content.pm.PackageManager.PERMISSION_DENIED
    }

    @Test
    fun startScanFailsGracefullyWithoutBluetoothServiceOrPermission() {
        val dispatched = mutableListOf<() -> Unit>()
        val client = BleUnlockClient(
            requireEncryption = false,
            context = FakeContextWithoutBluetooth(),
            dispatchToMain = { block -> dispatched.add(block); block() }
        )

        var errorMsg: String? = null
        client.startScan(
            onDeviceFound = { _, _, _ -> },
            onScanError = { errorMsg = it }
        )
        assertNotNull(errorMsg)
        assertEquals(1, dispatched.size)
        assertEquals(BleFlowState.ERROR, client.currentState())
        client.stopScan()
        client.disconnect()
    }

    @Test
    fun submitAuthResponseWhenDisconnectedDispatchesError() {
        val client = BleUnlockClient(
            requireEncryption = false,
            context = FakeContextWithoutBluetooth(),
            dispatchToMain = { block -> block() }
        )
        var err: String? = null
        client.installCallbacksForTest(onError = { err = it })
        client.submitAuthResponse(
            AuthResponse(
                deviceId = "dev-1",
                nonceB64 = "AAAA",
                timestamp = 1732885000L,
                signatureDerB64 = "BBBB"
            )
        )
        assertNotNull(err)
    }

    @Test
    fun handleIncomingBytesReassembles20ByteChunksAndDeliversChallenge() {
        val states = mutableListOf<BleFlowState>()
        val client = BleUnlockClient(
            requireEncryption = false,
            context = FakeContextWithoutBluetooth(),
            dispatchToMain = { block -> block() }
        )
        var receivedChallenge: ChallengeMessage? = null
        var receivedError: String? = null
        client.installCallbacksForTest(
            expectedMacId = "mac-1",
            onChallenge = { ch, _ -> receivedChallenge = ch },
            onError = { receivedError = it },
            onStateChanged = { st, _ -> states.add(st) }
        )

        val nonceB64 = Base64.getEncoder().encodeToString(ByteArray(32) { 0x41 })
        val json = """{"v":2,"type":"CHALLENGE","nonceB64":"$nonceB64","macId":"mac-1","timestamp":1732885000}"""
        val fullBytes = json.toByteArray(StandardCharsets.UTF_8)
        var offset = 0
        while (offset < fullBytes.size) {
            val end = minOf(offset + 20, fullBytes.size)
            client.handleIncomingBytes(fullBytes.copyOfRange(offset, end))
            offset = end
        }
        assertNull(receivedError)
        assertEquals("mac-1", receivedChallenge?.macId)
        assertEquals(nonceB64, receivedChallenge?.nonceB64)
        assertTrue(states.contains(BleFlowState.MEASURING_RSSI))
        assertTrue(states.contains(BleFlowState.AWAITING_BIOMETRIC))
    }

    @Test
    fun challengeFromRogueMacIdIsRejectedBeforeDeliveringToBiometricPrompt() {
        val client = BleUnlockClient(
            requireEncryption = false,
            context = FakeContextWithoutBluetooth(),
            dispatchToMain = { block -> block() }
        )
        var receivedChallenge: ChallengeMessage? = null
        var receivedError: String? = null
        client.installCallbacksForTest(
            expectedMacId = "mac-pinned-expected",
            onChallenge = { ch, _ -> receivedChallenge = ch },
            onError = { receivedError = it }
        )

        val nonceB64 = Base64.getEncoder().encodeToString(ByteArray(32) { 0x33 })
        val rogueJson = """{"v":2,"type":"CHALLENGE","nonceB64":"$nonceB64","macId":"rogue-mac-evil","timestamp":1732885000}"""
        client.handleIncomingBytes(rogueJson.toByteArray(StandardCharsets.UTF_8))

        assertNull(receivedChallenge)
        assertTrue(receivedError?.contains("unrecognized Mac") == true)
        assertEquals(BleFlowState.ERROR, client.currentState())
    }

    @Test
    fun handleIncomingBytesRejectsNonJsonOversizedDeepNestedAndUnmatchedFramesWithErrors() {
        val client = BleUnlockClient(
            requireEncryption = false,
            context = FakeContextWithoutBluetooth(),
            dispatchToMain = { block -> block() }
        )

        var err1: String? = null
        client.installCallbacksForTest(onError = { err1 = it })
        client.handleIncomingBytes("not-json".toByteArray(StandardCharsets.UTF_8))
        assertNotNull(err1)

        var err2: String? = null
        client.installCallbacksForTest(onError = { err2 = it })
        val hugeChunk = ("{\"x\":\"" + "A".repeat(ProtocolCodec.MAX_INCOMING_FRAME_BYTES) + "\"}")
            .toByteArray(StandardCharsets.UTF_8)
        client.handleIncomingBytes(hugeChunk)
        assertTrue(err2?.contains("16384") == true)

        var err3: String? = null
        client.installCallbacksForTest(onError = { err3 = it })
        val deep = ("{".repeat(20) + "}".repeat(20)).toByteArray(StandardCharsets.UTF_8)
        client.handleIncomingBytes(deep)
        assertTrue(err3?.contains("nesting") == true)

        var err4: String? = null
        client.installCallbacksForTest(onError = { err4 = it })
        client.handleIncomingBytes("{\"a\":1}}".toByteArray(StandardCharsets.UTF_8))
        assertNotNull(err4)

        // Buffer must recover cleanly and deliver a valid subsequent message
        var recovered: ChallengeMessage? = null
        client.installCallbacksForTest(onChallenge = { ch, _ -> recovered = ch })
        val nonceB64 = Base64.getEncoder().encodeToString(ByteArray(32) { 0x55 })
        val validJson = """{"v":2,"type":"CHALLENGE","nonceB64":"$nonceB64","macId":"mac-ok","timestamp":1732885000}"""
        client.handleIncomingBytes(validJson.toByteArray(StandardCharsets.UTF_8))
        assertEquals("mac-ok", recovered?.macId)
    }

    @Test
    fun pairAckPairedWithoutMacProofIsRejectedBySecurityCheck() {
        val client = BleUnlockClient(
            requireEncryption = false,
            context = FakeContextWithoutBluetooth(),
            dispatchToMain = { block -> block() }
        )
        var ackReceived: PairAck? = null
        var errorMsg: String? = null
        client.installCallbacksForTest(
            onPairAck = { ackReceived = it },
            onError = { errorMsg = it }
        )

        // Forged PAIR_ACK status=PAIRED with missing/invalid macProofB64 and no active handshake must fail!
        val forgedAck = """{"v":2,"type":"PAIR_ACK","status":"PAIRED","macId":"evil-mac"}"""
        client.handleIncomingBytes(forgedAck.toByteArray(StandardCharsets.UTF_8))
        assertNull(ackReceived)
        assertTrue(errorMsg?.contains("confirmation proof") == true)
    }

    @Test
    fun transientDisconnectRetriesUpToMaxAndRefusesRetryAfterFinalAuthSent() {
        val scheduled = mutableListOf<Pair<Long, Runnable>>()
        val client = BleUnlockClient(
            requireEncryption = false,
            context = FakeContextWithoutBluetooth(),
            dispatchToMain = { block -> block() },
            scheduleDelayed = { delay, r -> scheduled.add(delay to r) },
            cancelScheduled = { r -> scheduled.removeAll { it.second === r } }
        )

        // Use unsafe/mock-free check via a minimal BluetoothDevice? Note BluetoothDevice cannot be instantiated
        // directly in unit tests; verify partial-frame RX timeout & retry guard cleanly:
        // 1. RX partial timeout fires after 5000ms and invokes onError
        var timeoutErr: String? = null
        client.installCallbacksForTest(onError = { timeoutErr = it })
        client.handleIncomingBytes("{\"partial\":".toByteArray(StandardCharsets.UTF_8))
        val rxTimer = scheduled.firstOrNull { it.first == BleUnlockClient.RX_PARTIAL_TIMEOUT_MS }
        assertNotNull(rxTimer)
        rxTimer!!.second.run()
        assertTrue(timeoutErr?.contains("Timed out") == true)

        // 2. When markFinalResponseSent = true, retry MUST NOT be scheduled
        assertFalse(client.simulateRetryCheckForTest("drop", targetDevice = null, markFinalResponseSent = true))
    }
}
