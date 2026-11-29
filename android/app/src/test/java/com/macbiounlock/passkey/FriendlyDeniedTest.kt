package com.macbiounlock.passkey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class FriendlyDeniedTest {
    @Test fun knownReasonsBecomePlainSentences() {
        assertTrue(friendlyDenied("accessibility_missing").contains("Accessibility"))
        assertTrue(friendlyDenied("password_not_set").contains("password"))
        assertTrue(friendlyDenied("rssi_too_low").contains("closer"))
        assertEquals(friendlyDenied("unpaired_device"), friendlyDenied("device_revoked"))
    }

    @Test fun unknownReasonStillGivesARetryHint() {
        val text = friendlyDenied("something_new")
        assertTrue(text.contains("something_new") && text.contains("Try again"))
        assertTrue(friendlyDenied(null).contains("Try again"))
    }
}
