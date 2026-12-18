package org.yzchat.security

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test

class IdentityFingerprintTest {
    @Test
    fun fingerprintMatchesVersionOneGoldenVectorAndCanonicalFormatting() {
        val key = canonicalKey()

        assertEquals(
            "38A7 7B01 AF46 6C46 5F67 B25C 9B03 BF9A F7AE 8DC5 435C C5A2 58EE 380D BD3C 0B7E",
            fingerprintIdentityKey(key)
        )
    }

    @Test
    fun fingerprintIsDeterministicAndDependsOnRawKeyBytes() {
        val key = canonicalKey()
        val changedKey = key.copyOf().also { it[it.lastIndex] = (it.last() + 1).toByte() }

        assertEquals(fingerprintIdentityKey(key), fingerprintIdentityKey(key.copyOf()))
        assertNotEquals(fingerprintIdentityKey(key), fingerprintIdentityKey(changedKey))
    }

    @Test
    fun fingerprintRejectsKeysBelowAndAboveCanonicalLength() {
        listOf(ByteArray(1_983), ByteArray(1_985)).forEach { malformed ->
            try {
                fingerprintIdentityKey(malformed)
                throw AssertionError("Expected key length ${malformed.size} to be rejected")
            } catch (_: IllegalArgumentException) {
                // Expected: only the canonical hybrid signing key length is accepted.
            }
        }
    }

    @Test
    fun hexParserAcceptsCaseButFingerprintFormatIsCanonical() {
        val key = canonicalKey()
        val upperHex = encodeHex(key)
        val lowerHex = upperHex.lowercase()
        val upper = parseIdentityPublicKeyHex(upperHex)
        val lower = parseIdentityPublicKeyHex(lowerHex)

        assertArrayEquals(key, upper)
        assertArrayEquals(upper, lower)
        assertEquals(fingerprintIdentityKey(upper), fingerprintIdentityKey(lower))
    }

    @Test
    fun hexParserRejectsWrongLengthsAndMalformedCharacters() {
        val validHex = encodeHex(canonicalKey())
        val malformed = listOf(
            "",
            "A",
            validHex.dropLast(1),
            validHex + "0",
            "G" + validHex.drop(1),
            " " + validHex.drop(1),
            validHex.dropLast(1) + " "
        )

        malformed.forEach { input ->
            try {
                parseIdentityPublicKeyHex(input)
                throw AssertionError("Expected malformed identity key hex to be rejected")
            } catch (_: IllegalArgumentException) {
                // Expected: wrong-length and non-hex stored encodings fail closed.
            }
        }
    }

    private fun canonicalKey(): ByteArray =
        ByteArray(1_984) { (it and 0xff).toByte() }

    private fun encodeHex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02X".format(it.toInt() and 0xff) }
}
