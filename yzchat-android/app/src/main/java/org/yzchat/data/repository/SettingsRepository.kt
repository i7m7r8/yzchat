package org.yzchat.data.repository

import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import kotlinx.datetime.toLocalDateTime
import kotlinx.serialization.encodeToString
import kotlinx.serialization.decodeFromString
import org.yzchat.data.dao.SettingsDao
import org.yzchat.data.entity.EncryptionKeyPairEntity
import org.yzchat.data.entity.IdentityEntity
import org.yzchat.data.entity.KeyBundleEntity
import org.yzchat.data.entity.PreKeyEntity
import org.yzchat.data.entity.SettingsEntity
import org.yzchat.model.IdentityPublicKey
import org.yzchat.model.IdentitySecretKey
import org.yzchat.model.KeyBundle
import org.yzchat.data.security.SecretStringCipher
import org.yzchat.data.security.SecretStorageScopes
import org.yzchat.model.PreKey
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class SettingsRepository @Inject constructor(
    private val settingsDao: SettingsDao,
    private val secretCipher: SecretStringCipher
) {

    suspend fun setSetting(key: String, value: String) {
        settingsDao.setSetting(SettingsEntity(key = key, value = value))
    }

    suspend fun getSetting(key: String): String? {
        return settingsDao.getSetting(key)?.value
    }

    fun getAllSettings(): Flow<List<SettingsEntity>> = settingsDao.getAllSettings()

    suspend fun deleteSetting(key: String) {
        settingsDao.deleteSetting(key)
    }

    // Identity
    suspend fun saveIdentity(key: IdentitySecretKey) {
        val json = kotlinx.serialization.json.Json.encodeToString(key)
        val encrypted = secretCipher.encrypt(SecretStorageScopes.identity(1), json)
        settingsDao.setIdentity(IdentityEntity(secretKeyJson = encrypted))
    }

    suspend fun loadIdentity(): IdentitySecretKey? {
        return settingsDao.getIdentity()?.let { entity ->
            val json = secretCipher.decrypt(SecretStorageScopes.identity(entity.id), entity.secretKeyJson)
            kotlinx.serialization.json.Json.decodeFromString(json)
        }
    }

    suspend fun deleteIdentity() {
        settingsDao.deleteIdentity()
    }

    // Encryption Key Pair
    suspend fun saveEncryptionKeyPair(keyPairJson: String) {
        val encrypted = secretCipher.encrypt(SecretStorageScopes.encryptionKeyPair(1), keyPairJson)
        settingsDao.setEncryptionKeyPair(EncryptionKeyPairEntity(keypairJson = encrypted))
    }

    suspend fun loadEncryptionKeyPair(): String? {
        return settingsDao.getEncryptionKeyPair()?.let { entity ->
            secretCipher.decrypt(SecretStorageScopes.encryptionKeyPair(entity.id), entity.keypairJson)
        }
    }

    suspend fun deleteEncryptionKeyPair() {
        settingsDao.deleteEncryptionKeyPair()
    }

    // Key Bundles
    suspend fun saveKeyBundle(identity: IdentityPublicKey, bundle: KeyBundle) {
        val identityHex = identity.toHexString()
        val json = kotlinx.serialization.json.Json.encodeToString(bundle)
        val encrypted = secretCipher.encrypt(SecretStorageScopes.keyBundle(identityHex), json)
        settingsDao.insertKeyBundle(KeyBundleEntity(
            identityKey = identityHex,
            bundleJson = encrypted
        ))
    }

    suspend fun loadKeyBundle(identity: IdentityPublicKey): KeyBundle? {
        val identityHex = identity.toHexString()
        return settingsDao.getKeyBundle(identityHex)?.let { entity ->
            val json = secretCipher.decrypt(SecretStorageScopes.keyBundle(identityHex), entity.bundleJson)
            kotlinx.serialization.json.Json.decodeFromString(json)
        }
    }

    suspend fun deleteKeyBundle(identity: IdentityPublicKey) {
        settingsDao.deleteKeyBundle(identity.toHexString())
    }

    suspend fun cleanupExpiredKeyBundles() {
        val now = kotlinx.datetime.Clock.System.now().toLocalDateTime(kotlinx.datetime.TimeZone.UTC).toString()
        settingsDao.deleteExpiredKeyBundles(now)
    }

    // Pre-Keys
    suspend fun savePreKeys(keys: List<PreKey>) {
        val entities = keys.map { key ->
            val keyId = key.keyId.toLong()
            val json = kotlinx.serialization.json.Json.encodeToString(key)
            val encrypted = secretCipher.encrypt(SecretStorageScopes.preKey(keyId), json)
            PreKeyEntity(keyId = keyId, keyJson = encrypted)
        }
        settingsDao.insertPreKeys(entities)
    }

    suspend fun getUnusedPreKeys(count: Int): List<PreKey> {
        return settingsDao.getUnusedPreKeys(count).map { entity ->
            val json = secretCipher.decrypt(SecretStorageScopes.preKey(entity.keyId), entity.keyJson)
            kotlinx.serialization.json.Json.decodeFromString(json)
        }
    }

    suspend fun consumePreKey(keyId: Int): PreKey? {
        return settingsDao.getPreKey(keyId.toLong())?.let { entity ->
            val json = secretCipher.decrypt(SecretStorageScopes.preKey(entity.keyId), entity.keyJson)
            val preKey = kotlinx.serialization.json.Json.decodeFromString<PreKey>(json)
            settingsDao.markPreKeyUsed(entity.keyId)
            preKey
        }
    }

    suspend fun deleteUsedPreKeys() {
        settingsDao.deleteUsedPreKeys()
    }

    fun countUnusedPreKeys(): Flow<Int> = settingsDao.countUnusedPreKeys().map { it }
}

private fun IdentityPublicKey.toHexString(): String {
    return bytes.joinToString("") { "%02X".format(it) }
}