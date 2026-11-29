package com.macbiounlock.passkey

import android.Manifest
import android.os.Build
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.rule.GrantPermissionRule
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.RuleChain
import org.junit.runner.RunWith
import java.nio.charset.StandardCharsets
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

@RunWith(AndroidJUnit4::class)
class MainActivityTest {
    private fun openAdvanced() {
        if (composeRule.onAllNodesWithTag("pinnedMacText").fetchSemanticsNodes().isEmpty()) {
            composeRule.onNodeWithTag("advancedToggle").performClick()
        }
    }

    private val permissionRule: GrantPermissionRule = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        GrantPermissionRule.grant(
            Manifest.permission.BLUETOOTH_SCAN,
            Manifest.permission.BLUETOOTH_CONNECT
        )
    } else {
        GrantPermissionRule.grant(Manifest.permission.ACCESS_FINE_LOCATION)
    }

    private val composeRule = createAndroidComposeRule<MainActivity>()

    @get:Rule
    val ruleChain: RuleChain = RuleChain.outerRule(permissionRule).around(composeRule)

    @Test
    fun unpairedScreenShowsSetupFlowAndSecurityStatusInSettings() {
        composeRule.onNodeWithText("Fingo").assertIsDisplayed()
        composeRule.onNodeWithText("Pair with your Mac").assertIsDisplayed()
        composeRule.onNodeWithTag("statusText")
            .assertTextContains("Ready. Find your Mac to get started.")
        // Pair is disabled until a Mac is chosen and a 6-digit code is typed; no Unlock button before pairing.
        composeRule.onNodeWithTag("pairButton").assertIsNotEnabled()
        composeRule.onAllNodesWithTag("unlockButton").assertCountEquals(0)

        // Security details live in Settings now.
        composeRule.onNodeWithTag("settingsButton").performClick()
        openAdvanced()
        composeRule.onNodeWithTag("keySecurityText").assertIsDisplayed()
        openAdvanced()
        composeRule.onNodeWithTag("pinnedMacText").assertTextContains("Pinned Mac ID: none")
        composeRule.onNodeWithText("Done").performClick()
    }

    @Test
    fun scanClickWithoutBluetoothDoesNotCrash() {
        composeRule.onNodeWithTag("scanButton").performScrollTo().performClick()
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("statusCard").assertIsDisplayed()
    }

    @Test
    fun protocolCodecAndEcdsaWorkOnAndroidRuntime() {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        val kp = kpg.generateKeyPair()
        val x963 = ProtocolCodec.encodePublicKeyX963(kp.public as ECPublicKey)
        assertEquals(65, x963.size)
        assertEquals(0x04.toByte(), x963[0])

        val payload = ProtocolCodec.buildSignedPayload("nonce123", "mac-1", 1732885000L, -52)
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(kp.private)
        sig.update(payload)
        val der = sig.sign()

        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(kp.public)
        verifier.update(payload)
        assertTrue(verifier.verify(der))
        assertEquals("MACBIOUNLOCK-V2|nonce123|mac-1|1732885000|-52", String(payload, StandardCharsets.UTF_8))
    }
}
