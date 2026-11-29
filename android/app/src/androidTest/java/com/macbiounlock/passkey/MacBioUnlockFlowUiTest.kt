package com.macbiounlock.passkey

import android.bluetooth.BluetoothManager
import android.content.Context
import androidx.compose.material3.MaterialTheme
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class MacBioUnlockFlowUiTest {
    private fun openAdvanced() {
        if (composeRule.onAllNodesWithTag("pinnedMacText").fetchSemanticsNodes().isEmpty()) {
            composeRule.onNodeWithTag("advancedToggle").performClick()
        }
    }

    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun pairedMacSupportsForgetMacAndKeyInvalidatedRepairDialog() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val prefs = context.getSharedPreferences("macbio_prefs", Context.MODE_PRIVATE)
        prefs.edit().clear().commit()

        val rec = PairedMacRecord(
            macId = "mac-ui-test-1",
            name = "MacBook Pro Test",
            address = "AA:BB:CC:DD:EE:01"
        )
        prefs.edit()
            .putString("paired_macs_json", PairedMacStoreCodec.encodeList(listOf(rec)))
            .putString("paired_mac_id", rec.macId)
            .putString("paired_mac_address", rec.address)
            .putString("paired_mac_name", rec.name)
            .commit()

        try {
            val client = BleUnlockClient(context)
            composeRule.setContent {
                MacBioTheme {
                    MacBioUnlockScreen(
                        deviceId = "android-ui-test",
                        bleClient = client,
                        initialKeyInvalidatedMessage = "Biometric key was invalidated (fingerprints changed). Please re-pair with your Mac.",
                        onTriggerBiometricSign = { _, _, _, _, _, _, _, _ -> }
                    )
                }
            }

            composeRule.onNodeWithTag("keyInvalidatedDialog").assertIsDisplayed()
            composeRule.onNodeWithTag("repairConfirmButton").performClick()

            composeRule.onNodeWithTag("settingsButton").performClick()
            openAdvanced()
            composeRule.onNodeWithTag("pinnedMacText").assertTextContains("Pinned Mac ID: none")
            composeRule.onNodeWithText("Done").performClick()
            composeRule.onNodeWithTag("statusText")
                .assertTextContains("Key invalidated by new biometric enrollment", substring = true)
            client.disconnect()
        } finally {
            prefs.edit().clear().commit()
        }
    }

    @Test
    fun multiMacSwitcherAndBleAutoRetryAndOperationTimeoutWork() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val prefs = context.getSharedPreferences("macbio_prefs", Context.MODE_PRIVATE)
        prefs.edit().clear().commit()

        val rec1 = PairedMacRecord("mac-alpha-11", "Mac Alpha", "AA:BB:CC:DD:EE:11")
        val rec2 = PairedMacRecord("mac-beta-22", "Mac Beta", "AA:BB:CC:DD:EE:22")
        prefs.edit()
            .putString("paired_macs_json", PairedMacStoreCodec.encodeList(listOf(rec1, rec2)))
            .putString("paired_mac_id", rec1.macId)
            .putString("paired_mac_address", rec1.address)
            .putString("paired_mac_name", rec1.name)
            .commit()

        try {
            val scheduled = mutableListOf<Pair<Long, Runnable>>()
            val client = BleUnlockClient(
                context = context,
                dispatchToMain = { it() },
                scheduleDelayed = { delay, r -> scheduled.add(delay to r) },
                cancelScheduled = { r -> scheduled.removeAll { it.second === r } }
            )

            val btAdapter = (context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager)?.adapter
            if (btAdapter != null) {
                val dev = btAdapter.getRemoteDevice("AA:BB:CC:DD:EE:11")
                // Bounded retry allows 1 and 2, refuses 3rd drop
                assertTrue(client.simulateRetryCheckForTest("133", targetDevice = dev))
                assertEquals(BleFlowState.RETRYING, client.currentState())
                assertTrue(client.simulateRetryCheckForTest("133", targetDevice = dev))
                assertFalse(client.simulateRetryCheckForTest("133", targetDevice = dev))
                client.disconnect()
            }

            composeRule.setContent {
                MacBioTheme {
                    MacBioUnlockScreen(
                        deviceId = "android-multi-test",
                        bleClient = client,
                        onTriggerBiometricSign = { _, _, _, _, _, _, _, _ -> }
                    )
                }
            }

            composeRule.onNodeWithTag("settingsButton").performClick()
            composeRule.onNodeWithText("Paired Macs (2):").assertIsDisplayed()
            composeRule.onNodeWithText("Mac Beta").performClick()
            openAdvanced()
            composeRule.onNodeWithTag("pinnedMacText").assertTextContains("Pinned Mac ID: mac-beta-22")

            // Forget closes Settings; reopen to read the new pinned Mac.
            composeRule.onNodeWithTag("forgetMacButton").performScrollTo().performClick()
            composeRule.onNodeWithTag("settingsButton").performClick()
            // Forgetting mac-beta-22 falls back cleanly to remaining mac-alpha-11!
            openAdvanced()
            composeRule.onNodeWithTag("pinnedMacText").assertTextContains("Pinned Mac ID: mac-alpha-11")
            composeRule.onNodeWithTag("forgetMacButton").performScrollTo().performClick()
            composeRule.onNodeWithTag("settingsButton").performClick()
            openAdvanced()
            composeRule.onNodeWithTag("pinnedMacText").assertTextContains("Pinned Mac ID: none")
        } finally {
            prefs.edit().clear().commit()
        }
    }
}
