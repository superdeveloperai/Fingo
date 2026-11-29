package com.macbiounlock.passkey

import java.security.cert.X509Certificate

data class KeyAttestationReport(
    val attestationVersion: Int,
    val attestationSecurityLevel: Int,
    val keymasterSecurityLevel: Int,
    val attestationChallenge: ByteArray,
    val chainVerified: Boolean
) {
    val securityLevelLabel: String
        get() = when (maxOf(attestationSecurityLevel, keymasterSecurityLevel)) {
            2 -> "STRONGBOX"
            1 -> "TEE"
            else -> "SOFTWARE"
        }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is KeyAttestationReport) return false
        return attestationVersion == other.attestationVersion &&
            attestationSecurityLevel == other.attestationSecurityLevel &&
            keymasterSecurityLevel == other.keymasterSecurityLevel &&
            attestationChallenge.contentEquals(other.attestationChallenge) &&
            chainVerified == other.chainVerified
    }

    override fun hashCode(): Int {
        var result = attestationVersion
        result = 31 * result + attestationSecurityLevel
        result = 31 * result + keymasterSecurityLevel
        result = 31 * result + attestationChallenge.contentHashCode()
        result = 31 * result + chainVerified.hashCode()
        return result
    }
}

object KeyAttestationVerifier {
    const val KEY_ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17"

    fun verifyCertificateChain(chain: Array<out java.security.cert.Certificate>): Boolean {
        if (chain.isEmpty()) return false
        return try {
            for (i in 0 until chain.size - 1) {
                chain[i].verify(chain[i + 1].publicKey)
            }
            true
        } catch (_: Exception) {
            false
        }
    }

    fun parseFromExtensionValue(
        extensionValue: ByteArray,
        expectedChallenge: ByteArray? = null,
        chainVerified: Boolean = true
    ): KeyAttestationReport {
        // X509Certificate.getExtensionValue wraps the DER extension payload inside an outer OCTET STRING.
        val outer = readTlv(extensionValue, 0)
        require(outer.tag == 0x04) { "Expected outer OCTET STRING (0x04)" }
        val payload = outer.value

        val seq = readTlv(payload, 0)
        require(seq.tag == 0x30) { "Expected KeyDescription SEQUENCE (0x30)" }

        val elements = readSequenceElements(seq.value)
        require(elements.size >= 5) { "KeyDescription sequence too short (${elements.size})" }

        val attestVersion = readSmallInt(elements[0], expectedTag = 0x02)
        val attestSecLevel = readSmallInt(elements[1], expectedTag = 0x0A)
        val keymasterSecLevel = readSmallInt(elements[3], expectedTag = 0x0A)
        require(elements[4].tag == 0x04) { "Expected OCTET STRING for attestationChallenge" }
        val challenge = elements[4].value

        if (expectedChallenge != null) {
            require(challenge.contentEquals(expectedChallenge)) {
                "Attestation challenge mismatch"
            }
        }

        return KeyAttestationReport(
            attestationVersion = attestVersion,
            attestationSecurityLevel = attestSecLevel,
            keymasterSecurityLevel = keymasterSecLevel,
            attestationChallenge = challenge,
            chainVerified = chainVerified
        )
    }

    fun inspectCertificates(
        chain: Array<out java.security.cert.Certificate>,
        expectedChallenge: ByteArray? = null
    ): KeyAttestationReport? {
        if (chain.isEmpty()) return null
        val leaf = chain[0] as? X509Certificate ?: return null
        val ext = leaf.getExtensionValue(KEY_ATTESTATION_OID) ?: return null
        val chainOk = verifyCertificateChain(chain)
        return runCatching {
            parseFromExtensionValue(ext, expectedChallenge, chainOk)
        }.getOrNull()
    }

    private data class DerTlv(val tag: Int, val value: ByteArray, val nextOffset: Int)

    private fun readTlv(data: ByteArray, offset: Int): DerTlv {
        require(offset + 2 <= data.size) { "Truncated DER TLV at $offset" }
        val tag = data[offset].toInt() and 0xFF
        var pos = offset + 1
        val firstLen = data[pos++].toInt() and 0xFF
        val len: Int = if ((firstLen and 0x80) == 0) {
            firstLen
        } else {
            val numLenBytes = firstLen and 0x7F
            require(numLenBytes in 1..3 && pos + numLenBytes <= data.size) {
                "Invalid DER length octets at $offset"
            }
            var acc = 0
            for (i in 0 until numLenBytes) {
                acc = (acc shl 8) or (data[pos++].toInt() and 0xFF)
            }
            acc
        }
        require(len >= 0 && pos + len <= data.size) { "DER value exceeds buffer" }
        return DerTlv(tag, data.copyOfRange(pos, pos + len), pos + len)
    }

    private fun readSequenceElements(seqBytes: ByteArray): List<DerTlv> {
        val out = mutableListOf<DerTlv>()
        var offset = 0
        while (offset < seqBytes.size) {
            val item = readTlv(seqBytes, offset)
            out.add(item)
            offset = item.nextOffset
        }
        return out
    }

    private fun readSmallInt(tlv: DerTlv, expectedTag: Int): Int {
        require(tlv.tag == expectedTag && tlv.value.isNotEmpty() && tlv.value.size <= 4) {
            "Unexpected DER integer/enum tag 0x${tlv.tag.toString(16)}"
        }
        var acc = 0
        for (b in tlv.value) {
            acc = (acc shl 8) or (b.toInt() and 0xFF)
        }
        return acc
    }
}
