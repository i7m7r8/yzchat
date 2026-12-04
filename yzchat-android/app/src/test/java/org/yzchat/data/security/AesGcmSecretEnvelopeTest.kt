package org.yzchat.data.security

import java.security.GeneralSecurityException
import javax.crypto.KeyGenerator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AesGcmSecretEnvelopeTest {
    private val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()

    @Test
    fun roundTripStoresOnlyVersionedCiphertext() {
        val plaintext = "{\"privateKey\":\"never-store-this-in-room\"}"
        val encrypted = AesGcmSecretEnvelope.encrypt(key, "identity:1", plaintext)

        assertTrue(encrypted.startsWith(AesGcmSecretEnvelope.PREFIX))
        assertNotEquals(plaintext, encrypted)
        assertTrue(!encrypted.contains("never-store-this-in-room"))
        assertEquals(plaintext, AesGcmSecretEnvelope.decrypt(key, "identity:1", encrypted))
    }

    @Test(expected = GeneralSecurityException::class)
    fun ciphertextCannotBeMovedToAnotherSecretScope() {
        val encrypted = AesGcmSecretEnvelope.encrypt(key, "identity:1", "secret")
        AesGcmSecretEnvelope.decrypt(key, "encryption-key-pair:1", encrypted)
    }

    @Test(expected = GeneralSecurityException::class)
    fun tamperedCiphertextFailsAuthentication() {
        val encrypted = AesGcmSecretEnvelope.encrypt(key, "identity:1", "secret")
        val last = if (encrypted.last() == '0') '1' else '0'
        AesGcmSecretEnvelope.decrypt(key, "identity:1", encrypted.dropLast(1) + last)
    }

    @Test(expected = IllegalArgumentException::class)
    fun plaintextAndUnsupportedEnvelopeAreNotAcceptedAsCiphertext() {
        AesGcmSecretEnvelope.decrypt(key, "identity:1", "{\"privateKey\":\"legacy\"}")
    }

    @Test(expected = IllegalArgumentException::class)
    fun unknownEnvelopeVersionFailsClosedDuringMigration() {
        AesGcmSecretEnvelope.protectLegacyValue(
            key,
            "identity:1",
            "yzchat:keystore:aes-gcm:v2:00"
        )
    }

    @Test
    fun migrationEncryptsLegacyJsonAndValidatesExistingCiphertext() {
        val legacy = "{\"privateKey\":\"legacy-value\"}"
        val migrated = AesGcmSecretEnvelope.protectLegacyValue(key, "identity:1", legacy)

        assertNotEquals(legacy, migrated)
        assertEquals(legacy, AesGcmSecretEnvelope.decrypt(key, "identity:1", migrated))
        assertEquals(migrated, AesGcmSecretEnvelope.protectLegacyValue(key, "identity:1", migrated))
    }
}
