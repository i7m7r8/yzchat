package org.yzchat.data.dao

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Transaction
import kotlinx.coroutines.flow.Flow
import org.yzchat.data.entity.KeyBundleEntity
import org.yzchat.data.entity.PreKeyEntity
import org.yzchat.data.entity.IdentityEntity
import org.yzchat.data.entity.EncryptionKeyPairEntity
import org.yzchat.data.entity.SettingsEntity

@Dao
interface SettingsDao {

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun setSetting(setting: SettingsEntity)

    @Query("SELECT * FROM settings WHERE key = :key")
    suspend fun getSetting(key: String): SettingsEntity?

    @Query("SELECT * FROM settings")
    fun getAllSettings(): Flow<List<SettingsEntity>>

    @Query("DELETE FROM settings WHERE key = :key")
    suspend fun deleteSetting(key: String)

    // Key Bundles
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insertKeyBundle(bundle: KeyBundleEntity)

    @Query("SELECT * FROM key_bundles WHERE identityKey = :identityKey")
    suspend fun getKeyBundle(identityKey: String): KeyBundleEntity?

    @Query("DELETE FROM key_bundles WHERE identityKey = :identityKey")
    suspend fun deleteKeyBundle(identityKey: String)

    @Query("DELETE FROM key_bundles WHERE expiresAt IS NOT NULL AND expiresAt <= :now")
    suspend fun deleteExpiredKeyBundles(now: Long)

    @Query("DELETE FROM key_bundles WHERE identityKey = :identityKey AND expiresAt IS NOT NULL AND expiresAt <= :now")
    suspend fun deleteExpiredKeyBundle(identityKey: String, now: Long)

    // Pre-Keys
    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertPreKey(key: PreKeyEntity)

    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertPreKeys(keys: List<PreKeyEntity>)

    @Query("SELECT * FROM pre_keys WHERE keyId = :keyId")
    suspend fun getPreKey(keyId: Long): PreKeyEntity?

    @Query("SELECT * FROM pre_keys WHERE isUsed = 0 ORDER BY keyId ASC LIMIT :count")
    suspend fun getUnusedPreKeys(count: Int): List<PreKeyEntity>

    @Query("UPDATE pre_keys SET isUsed = 1 WHERE keyId = :keyId AND isUsed = 0")
    suspend fun markPreKeyUsed(keyId: Long): Int

    @Transaction
    suspend fun consumeUnusedPreKey(keyId: Long): PreKeyEntity? = consumeIfClaimed(
        keyId = keyId,
        claim = { markPreKeyUsed(it) },
        load = { getPreKey(it) }
    )

    @Query("DELETE FROM pre_keys WHERE isUsed = 1")
    suspend fun deleteUsedPreKeys()

    @Query("SELECT COUNT(*) FROM pre_keys WHERE isUsed = 0")
    fun countUnusedPreKeys(): Flow<Int>

    // Identity
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun setIdentity(identity: IdentityEntity)

    @Query("SELECT * FROM identity WHERE id = 1")
    suspend fun getIdentity(): IdentityEntity?

    @Query("DELETE FROM identity WHERE id = 1")
    suspend fun deleteIdentity()

    // Encryption Key Pair
    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun setEncryptionKeyPair(keyPair: EncryptionKeyPairEntity)

    @Query("SELECT * FROM encryption_key_pair WHERE id = 1")
    suspend fun getEncryptionKeyPair(): EncryptionKeyPairEntity?

    @Query("DELETE FROM encryption_key_pair WHERE id = 1")
    suspend fun deleteEncryptionKeyPair()
}
/** Return a row only when its unused-key claim succeeded exactly once. */
internal suspend fun <T> consumeIfClaimed(
    keyId: Long,
    claim: suspend (Long) -> Int,
    load: suspend (Long) -> T?
): T? {
    if (claim(keyId) != 1) return null
    return load(keyId)
}
