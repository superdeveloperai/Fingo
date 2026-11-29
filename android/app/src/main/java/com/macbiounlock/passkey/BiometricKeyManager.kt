package com.macbiounlock.passkey

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Log
import androidx.biometric.BiometricPrompt
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.ProviderException
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64

class BiometricKeyInvalidatedException(message: String, cause: Throwable? = null) :
    IllegalStateException(message, cause)

data class KeyHardwareStatus(
    val backing: String,
    val isHardwareBacked: Boolean,
    val isAttested: Boolean,
    val invalidatesOnBiometricChange: Boolean,
    val summary: String
)

/**
 * Debug-only in-memory P-256 software signer for automated instrumentation/E2E tests where a
 * physical human fingerprint touch is unavailable. Hard-blocked in non-debug/release builds.
 */
class DebugSoftwareKeySigner(
    private val isDebugBuild: Boolean = BuildConfig.DEBUG
) {
    private var keyPair: KeyPair? = null

    private fun requireDebug() {
        if (!isDebugBuild) {
            throw SecurityException("Software key mode is strictly forbidden in release builds.")
        }
    }

    fun getPublicKeyX963Base64(): String {
        requireDebug()
        val kp = keyPair ?: run {
            val kpg = KeyPairGenerator.getInstance("EC")
            kpg.initialize(ECGenParameterSpec("secp256r1"))
            kpg.generateKeyPair().also { keyPair = it }
        }
        return ProtocolCodec.encodePublicKeyX963Base64(kp.public as ECPublicKey)
    }

    fun signChallenge(payload: ByteArray): String {
        requireDebug()
        val kp = keyPair ?: throw IllegalStateException("Debug software keypair not initialized")
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(kp.private)
        sig.update(payload)
        return Base64.getEncoder().encodeToString(sig.sign())
    }
}

class BiometricKeyManager(
    private val keyAlias: String = DEFAULT_KEY_ALIAS,
    private val signatureFactory: () -> Signature = { Signature.getInstance("SHA256withECDSA") },
    private val keyLoader: ((String) -> PrivateKey)? = null,
    private val keyDeleter: ((String) -> Unit)? = null
) {
    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val DEFAULT_KEY_ALIAS = "MacBioUnlockP256Key"

        fun aliasForMac(macId: String?): String {
            if (macId.isNullOrBlank()) return DEFAULT_KEY_ALIAS
            val clean = macId.trim().replace(Regex("[^a-zA-Z0-9_-]"), "").take(24)
            return if (clean.isEmpty()) DEFAULT_KEY_ALIAS else "MacBioUnlockP256Key_$clean"
        }
    }

    private fun loadKeyStore(): KeyStore {
        return KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
    }

    fun ensureKeyPair(attestationChallenge: ByteArray? = null, forceRegenerate: Boolean = false) {
        val keyStore = loadKeyStore()
        if (!forceRegenerate && keyStore.containsAlias(keyAlias)) {
            return
        }
        if (forceRegenerate && keyStore.containsAlias(keyAlias)) {
            runCatching { keyStore.deleteEntry(keyAlias) }
        }

        // Try StrongBox + Attestation -> TEE + Attestation -> TEE without attestation if OEM lacks factory key
        val attempts: List<Pair<Boolean, ByteArray?>> = buildList {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                add(true to attestationChallenge)
                if (attestationChallenge != null) add(true to null)
            }
            add(false to attestationChallenge)
            if (attestationChallenge != null) add(false to null)
        }

        var lastError: Throwable? = null
        for ((useStrongBox, challenge) in attempts) {
            try {
                generateAndroidKeyStoreKeyPair(useStrongBox = useStrongBox, attestationChallenge = challenge)
                Log.i("MacBio", "Generated AndroidKeyStore key alias=$keyAlias (strongBox=$useStrongBox, attested=${challenge != null})")
                return
            } catch (e: StrongBoxUnavailableException) {
                lastError = e
                Log.w("MacBio", "StrongBox unavailable; falling back to TEE")
            } catch (e: ProviderException) {
                lastError = e
                Log.w("MacBio", "Keystore provider rejected strongBox=$useStrongBox/attest=${challenge != null}: ${e.message}")
            } catch (e: Exception) {
                lastError = e
                Log.w("MacBio", "Keygen attempt failed: ${e.message}")
            }
        }
        throw IllegalStateException("Failed to generate AndroidKeyStore P-256 keypair: ${lastError?.message}", lastError)
    }

    private fun generateAndroidKeyStoreKeyPair(useStrongBox: Boolean, attestationChallenge: ByteArray?) {
        val builder = KeyGenParameterSpec.Builder(
            keyAlias,
            KeyProperties.PURPOSE_SIGN
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
        } else {
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && useStrongBox) {
            builder.setIsStrongBoxBacked(true)
        }

        if (attestationChallenge != null && attestationChallenge.isNotEmpty()) {
            builder.setAttestationChallenge(attestationChallenge)
        }

        val generator = KeyPairGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_EC,
            ANDROID_KEYSTORE
        )
        generator.initialize(builder.build())
        generator.generateKeyPair()
    }

    fun deleteKeyPair() {
        val deleter = keyDeleter
        if (deleter != null) {
            deleter(keyAlias)
            return
        }
        val keyStore = loadKeyStore()
        if (keyStore.containsAlias(keyAlias)) {
            keyStore.deleteEntry(keyAlias)
        }
    }

    fun getPublicKeyX963Base64(attestationChallenge: ByteArray? = null, forceRegenerate: Boolean = false): String {
        ensureKeyPair(attestationChallenge = attestationChallenge, forceRegenerate = forceRegenerate)
        val keyStore = loadKeyStore()
        val cert = keyStore.getCertificate(keyAlias)
            ?: throw IllegalStateException("Missing certificate for alias $keyAlias")
        val ecPubKey = cert.publicKey as? ECPublicKey
            ?: throw IllegalStateException("Key $keyAlias is not an ECPublicKey")
        return ProtocolCodec.encodePublicKeyX963Base64(ecPubKey)
    }

    fun inspectKeyHardwareStatus(expectedChallenge: ByteArray? = null): KeyHardwareStatus {
        return try {
            val keyStore = loadKeyStore()
            if (!keyStore.containsAlias(keyAlias)) {
                return KeyHardwareStatus(
                    backing = "UNINITIALIZED",
                    isHardwareBacked = false,
                    isAttested = false,
                    invalidatesOnBiometricChange = true,
                    summary = "Key not generated yet"
                )
            }
            val priv = keyStore.getKey(keyAlias, null) as? PrivateKey
                ?: return KeyHardwareStatus("UNKNOWN", false, false, false, "Missing private key")
            val kf = KeyFactory.getInstance(priv.algorithm, ANDROID_KEYSTORE)
            val info = kf.getKeySpec(priv, KeyInfo::class.java)

            val backing: String
            val hardwareBacked: Boolean
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                when (info.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> {
                        backing = "STRONGBOX"
                        hardwareBacked = true
                    }
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> {
                        backing = "TEE"
                        hardwareBacked = true
                    }
                    else -> {
                        backing = "SOFTWARE"
                        hardwareBacked = false
                    }
                }
            } else {
                @Suppress("DEPRECATION")
                hardwareBacked = info.isInsideSecureHardware
                backing = if (hardwareBacked) "TEE" else "SOFTWARE"
            }

            val chain = keyStore.getCertificateChain(keyAlias)
            val leaf = chain?.firstOrNull() as? java.security.cert.X509Certificate
            val ext = leaf?.getExtensionValue(KeyAttestationVerifier.KEY_ATTESTATION_OID)
            val chainOk = if (chain != null) KeyAttestationVerifier.verifyCertificateChain(chain) else false
            val report = if (ext != null) {
                runCatching {
                    KeyAttestationVerifier.parseFromExtensionValue(ext, expectedChallenge, chainOk)
                }.onFailure {
                    Log.w("MacBio", "Attestation parse failure: ${it.message}")
                }.getOrNull()
            } else null
            Log.i(
                "MacBio",
                "KeyInfo: alias=$keyAlias hw=$hardwareBacked authReq=${info.isUserAuthenticationRequired} " +
                    "authHw=${info.isUserAuthenticationRequirementEnforcedBySecureHardware} " +
                    "validity=${info.userAuthenticationValidityDurationSeconds} " +
                    "invBio=${info.isInvalidatedByBiometricEnrollment} " +
                    "chainLen=${chain?.size ?: 0} hasExt=${ext != null} chainOk=$chainOk report=$report"
            )
            val attested = report != null && report.chainVerified &&
                (report.attestationSecurityLevel >= 1 || report.keymasterSecurityLevel >= 1)
            val finalBacking = report?.securityLevelLabel ?: backing
            @Suppress("DEPRECATION")
            val invalidates = info.isInvalidatedByBiometricEnrollment ||
                (info.isUserAuthenticationRequired && info.userAuthenticationValidityDurationSeconds == -1)
            val attestMeta = report?.let { "(km=${it.keymasterSecurityLevel},att=${it.attestationSecurityLevel})" } ?: ""
            val summary = "HARDWARE_${finalBacking}|ATTESTED=$attested$attestMeta|INVALIDATE_ON_ENROLL=$invalidates"

            KeyHardwareStatus(
                backing = finalBacking,
                isHardwareBacked = hardwareBacked || (report?.attestationSecurityLevel ?: 0) >= 1,
                isAttested = attested,
                invalidatesOnBiometricChange = invalidates,
                summary = summary
            )
        } catch (e: Exception) {
            Log.w("MacBio", "KeyInfo inspection error: ${e.message}")
            KeyHardwareStatus("UNKNOWN", false, false, false, "Inspect error: ${e.message}")
        }
    }

    fun createCryptoObject(): BiometricPrompt.CryptoObject {
        val loader = keyLoader
        val privateKey: PrivateKey
        if (loader != null) {
            privateKey = loader(keyAlias)
        } else {
            ensureKeyPair()
            val keyStore = loadKeyStore()
            privateKey = keyStore.getKey(keyAlias, null) as? PrivateKey
                ?: throw IllegalStateException("Missing private key for alias $keyAlias")
        }
        val signature = signatureFactory()
        try {
            signature.initSign(privateKey)
        } catch (e: KeyPermanentlyInvalidatedException) {
            runCatching { deleteKeyPair() }
            throw BiometricKeyInvalidatedException(
                "Biometric key was invalidated (fingerprints changed). Please re-pair with your Mac.",
                e
            )
        }
        return BiometricPrompt.CryptoObject(signature)
    }
}
