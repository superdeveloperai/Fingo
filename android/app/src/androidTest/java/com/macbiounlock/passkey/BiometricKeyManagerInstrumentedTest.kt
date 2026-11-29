package com.macbiounlock.passkey

import androidx.biometric.BiometricManager
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.util.Base64
import java.util.UUID

@RunWith(AndroidJUnit4::class)
class BiometricKeyManagerInstrumentedTest {
    @Test
    fun androidKeyStoreEnforcesBiometricEnrollmentAndHardwareBacking() {
        val context = ApplicationProvider.getApplicationContext<android.content.Context>()
        val canAuth = BiometricManager.from(context)
            .canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)

        val alias = "MacBioTestKey_${UUID.randomUUID().toString().take(8)}"
        val mgr = BiometricKeyManager(keyAlias = alias)
        try {
            val challenge = ByteArray(16) { (it + 10).toByte() }
            if (canAuth == BiometricManager.BIOMETRIC_SUCCESS) {
                val pubB64 = mgr.getPublicKeyX963Base64(attestationChallenge = challenge, forceRegenerate = true)
                val pubBytes = Base64.getDecoder().decode(pubB64)
                assertEquals(65, pubBytes.size)
                assertEquals(0x04.toByte(), pubBytes[0])

                val status = mgr.inspectKeyHardwareStatus(expectedChallenge = challenge)
                android.util.Log.i("MacBio", "Note8 hardware status: $status")
                assertTrue(
                    "Expected TEE or STRONGBOX, got ${status.backing} (${status.summary})",
                    status.backing == "TEE" || status.backing == "STRONGBOX"
                )
                assertTrue("Expected hardware backed (${status.summary})", status.isHardwareBacked)
                assertTrue("Expected invalidatesOnBiometricChange (${status.summary})", status.invalidatesOnBiometricChange)
            } else {
                // Unenrolled emulator must fail closed rather than creating an unauthenticated key!
                var threw = false
                try {
                    mgr.getPublicKeyX963Base64(attestationChallenge = challenge, forceRegenerate = true)
                } catch (_: IllegalStateException) {
                    threw = true
                }
                assertTrue("Expected fail-closed IllegalStateException without enrolled biometric", threw)
            }
        } finally {
            mgr.deleteKeyPair()
        }
    }

    @Test
    fun debugSoftwareKeySignerAllowsDebugAndBlocksRelease() {
        val debugSigner = DebugSoftwareKeySigner(isDebugBuild = true)
        val pubB64 = debugSigner.getPublicKeyX963Base64()
        assertEquals(65, Base64.getDecoder().decode(pubB64).size)
        val sig = debugSigner.signChallenge("MACBIOUNLOCK-V2|n|m|1|-54".toByteArray())
        assertTrue(Base64.getDecoder().decode(sig).isNotEmpty())
        assertEquals("MacBioUnlockP256Key_mac-1", BiometricKeyManager.aliasForMac("mac-1"))

        val releaseSigner = DebugSoftwareKeySigner(isDebugBuild = false)
        var threw = false
        try {
            releaseSigner.getPublicKeyX963Base64()
        } catch (_: SecurityException) {
            threw = true
        }
        assertTrue(threw)
        assertFalse(BuildConfig.BUILD_TYPE == "release")
    }
}
