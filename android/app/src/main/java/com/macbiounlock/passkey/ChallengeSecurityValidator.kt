package com.macbiounlock.passkey

import java.util.Base64
import kotlin.math.abs

sealed class ChallengeValidationResult {
    data object Valid : ChallengeValidationResult()
    data class Rejected(val reason: String) : ChallengeValidationResult()
}

object ChallengeSecurityValidator {
    fun validateBeforeSigning(
        challenge: ChallengeMessage,
        pinnedMacId: String?,
        measuredRssi: Int?,
        minRssiThreshold: Int = ProtocolCodec.DEFAULT_MIN_RSSI,
        requireRssi: Boolean = false,
        nowEpochSeconds: Long = System.currentTimeMillis() / 1000L,
        maxClockSkewSeconds: Long = ProtocolCodec.MAX_CLOCK_SKEW_SECONDS
    ): ChallengeValidationResult {
        val expectedMacId = pinnedMacId?.trim()
        if (expectedMacId.isNullOrEmpty()) {
            return ChallengeValidationResult.Rejected("No paired Mac pinned. Pair with your Mac first.")
        }
        if (challenge.macId.trim() != expectedMacId) {
            return ChallengeValidationResult.Rejected(
                "Security error: refused challenge from unrecognized Mac (${challenge.macId} != $expectedMacId)."
            )
        }

        val nonceBytes = runCatching { Base64.getDecoder().decode(challenge.nonceB64) }.getOrNull()
        if (nonceBytes == null || nonceBytes.size != 32) {
            return ChallengeValidationResult.Rejected("Security error: invalid challenge nonce.")
        }

        val delta = nowEpochSeconds - challenge.timestamp
        val skew = abs(delta)
        if (skew > maxClockSkewSeconds) {
            val dir = if (delta < 0) "Mac ahead by" else "Phone ahead by"
            return ChallengeValidationResult.Rejected(
                "Security error: clock skew too large ($dir ${skew}s > ${maxClockSkewSeconds}s). Enable automatic date & time on both devices."
            )
        }

        if (requireRssi && measuredRssi == null) {
            return ChallengeValidationResult.Rejected("Proximity check failed: RSSI unavailable.")
        }
        if (measuredRssi != null && measuredRssi < minRssiThreshold) {
            return ChallengeValidationResult.Rejected(
                "Too far from Mac: RSSI $measuredRssi dBm < $minRssiThreshold dBm."
            )
        }

        return ChallengeValidationResult.Valid
    }
}
