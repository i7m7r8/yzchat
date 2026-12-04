package org.yzchat.data.entity

import androidx.room.Entity
import androidx.room.PrimaryKey
import kotlinx.datetime.toLocalDateTime
import kotlinx.datetime.LocalDateTime
import org.yzchat.data.security.EncryptedSecret

@Entity(tableName = "settings")
data class SettingsEntity(
    @PrimaryKey
    val key: String,
    val value: String,
    val updatedAt: LocalDateTime = kotlinx.datetime.Clock.System.now().toLocalDateTime(kotlinx.datetime.TimeZone.UTC)
)

@Entity(tableName = "key_bundles")
data class KeyBundleEntity(
    @PrimaryKey
    val identityKey: String, // Hex-encoded IdentityPublicKey bytes
    val bundleJson: EncryptedSecret, // May contain PreKey secret bytes; keep the full bundle encrypted
    val fetchedAt: LocalDateTime = kotlinx.datetime.Clock.System.now().toLocalDateTime(kotlinx.datetime.TimeZone.UTC),
    // Unix epoch milliseconds, matching the INTEGER stored by Room's former LocalDateTime converter.
    val expiresAt: Long? = null
)

@Entity(tableName = "pre_keys")
data class PreKeyEntity(
    @PrimaryKey(autoGenerate = false)
    val keyId: Long,
    val keyJson: EncryptedSecret, // JSON-serialized PreKey includes its private secret bytes
    val isUsed: Boolean = false,
    val createdAt: LocalDateTime = kotlinx.datetime.Clock.System.now().toLocalDateTime(kotlinx.datetime.TimeZone.UTC)
)

@Entity(tableName = "identity")
data class IdentityEntity(
    @PrimaryKey
    val id: Int = 1, // Singleton
    val secretKeyJson: EncryptedSecret, // Encrypted JSON; never store raw private-key material
    val createdAt: LocalDateTime = kotlinx.datetime.Clock.System.now().toLocalDateTime(kotlinx.datetime.TimeZone.UTC)
)

@Entity(tableName = "encryption_key_pair")
data class EncryptionKeyPairEntity(
    @PrimaryKey
    val id: Int = 1, // Singleton
    val keypairJson: EncryptedSecret, // Encrypted JSON; never store raw private-key material
    val createdAt: LocalDateTime = kotlinx.datetime.Clock.System.now().toLocalDateTime(kotlinx.datetime.TimeZone.UTC)
)