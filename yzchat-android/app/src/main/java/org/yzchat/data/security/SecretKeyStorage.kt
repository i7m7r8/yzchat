package org.yzchat.data.security

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.inject.Inject
import javax.inject.Singleton

/** A Room value that is already protected; its constructor is intentionally not public. */
class EncryptedSecret internal constructor(internal val encoded: String) {
    override fun toString(): String = "EncryptedSecret(<redacted>)"
}

interface SecretStringCipher {
    fun encrypt(scope: String, plaintext: String): EncryptedSecret
    fun decrypt(scope: String, ciphertext: EncryptedSecret): String

    /** Used only by the v1->v2 migration. Unknown or invalid envelopes fail closed. */
    fun protectLegacyValue(scope: String, storedValue: String): String
}

@Singleton
class AndroidKeystoreSecretStringCipher @Inject constructor() : SecretStringCipher {
    override fun encrypt(scope: String, plaintext: String): EncryptedSecret =
        EncryptedSecret(AesGcmSecretEnvelope.encrypt(getOrCreateKey(), scope, plaintext))

    override fun decrypt(scope: String, ciphertext: EncryptedSecret): String =
        AesGcmSecretEnvelope.decrypt(getExistingKey(), scope, ciphertext.encoded)

    override fun protectLegacyValue(scope: String, storedValue: String): String {
        val key = if (AesGcmSecretEnvelope.hasEnvelopeMarker(storedValue)) getExistingKey() else getOrCreateKey()
        return AesGcmSecretEnvelope.protectLegacyValue(key, scope, storedValue)
    }

    private fun getExistingKey(): SecretKey = synchronized(KEY_LOCK) {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        keyStore.getKey(KEY_ALIAS, null) as? SecretKey
            ?: throw java.security.GeneralSecurityException("Required Android Keystore key is unavailable")
    }

    private fun getOrCreateKey(): SecretKey = synchronized(KEY_LOCK) {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        (keyStore.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return@synchronized it }

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        generator.init(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .build()
        )
        generator.generateKey()
    }

    private companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val KEY_ALIAS = "org.yzchat.room-secret-key.v1"
        val KEY_LOCK = Any()
    }
}

/** JCA-only envelope logic so format, AAD, and failure behavior can be unit-tested. */
internal object AesGcmSecretEnvelope {
    const val PREFIX = "yzchat:keystore:aes-gcm:v1:"
    private const val ENVELOPE_FAMILY_PREFIX = "yzchat:keystore:aes-gcm:"
    private const val AAD_PREFIX = "org.yzchat.private-storage:v1:"
    private const val NONCE_BYTES = 12
    private const val TAG_BITS = 128

    fun encrypt(key: SecretKey, scope: String, plaintext: String): String {
        require(scope.isNotBlank()) { "Secret scope must not be blank" }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        cipher.updateAAD(aad(scope))
        val nonce = cipher.iv
        require(nonce.size == NONCE_BYTES) { "Unexpected AES-GCM nonce size" }
        val encrypted = cipher.doFinal(plaintext.toByteArray(StandardCharsets.UTF_8))
        return PREFIX + (nonce + encrypted).toHex()
    }

    fun decrypt(key: SecretKey, scope: String, envelope: String): String {
        require(scope.isNotBlank()) { "Secret scope must not be blank" }
        require(envelope.startsWith(PREFIX)) { "Secret value is not a supported ciphertext envelope" }
        val payload = envelope.removePrefix(PREFIX).fromHex()
        require(payload.size >= NONCE_BYTES + TAG_BITS / 8) { "Ciphertext envelope is truncated" }
        val nonce = payload.copyOfRange(0, NONCE_BYTES)
        val encrypted = payload.copyOfRange(NONCE_BYTES, payload.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, nonce))
        cipher.updateAAD(aad(scope))
        return String(cipher.doFinal(encrypted), StandardCharsets.UTF_8)
    }

    fun hasEnvelopeMarker(storedValue: String): Boolean = storedValue.startsWith(ENVELOPE_FAMILY_PREFIX)

    fun protectLegacyValue(key: SecretKey, scope: String, storedValue: String): String {
        if (hasEnvelopeMarker(storedValue)) {
            // Validate existing ciphertext and AAD rather than re-encrypting or trusting it.
            decrypt(key, scope, storedValue)
            return storedValue
        }
        return encrypt(key, scope, storedValue)
    }

    private fun aad(scope: String): ByteArray = "$AAD_PREFIX$scope".toByteArray(StandardCharsets.UTF_8)

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it.toInt() and 0xff) }

    private fun String.fromHex(): ByteArray {
        require(length % 2 == 0) { "Ciphertext envelope has invalid hex length" }
        return ByteArray(length / 2) { index ->
            val high = this[index * 2].digitToIntOrNull(16)
                ?: throw IllegalArgumentException("Ciphertext envelope has invalid hex")
            val low = this[index * 2 + 1].digitToIntOrNull(16)
                ?: throw IllegalArgumentException("Ciphertext envelope has invalid hex")
            ((high shl 4) or low).toByte()
        }
    }
}
