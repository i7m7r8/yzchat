package org.yzchat.data.entity

import androidx.room.Entity
import androidx.room.PrimaryKey
import kotlinx.datetime.toLocalDateTime
import kotlinx.datetime.LocalDateTime
import org.yzchat.model.IdentityPublicKey
import org.yzchat.model.PeerCapabilities

@Entity(tableName = "contacts", primaryKeys = ["identityKey"])
data class ContactEntity(
    @PrimaryKey
    val identityKey: String, // Hex-encoded IdentityPublicKey bytes
    val alias: String = "",
    val isOnline: Boolean = false,
    val lastSeen: LocalDateTime? = null,
    val capabilities: String? = null, // JSON-serialized PeerCapabilities
    val createdAt: LocalDateTime = kotlinx.datetime.Clock.System.now().toLocalDateTime(kotlinx.datetime.TimeZone.UTC),
    val updatedAt: LocalDateTime = kotlinx.datetime.Clock.System.now().toLocalDateTime(kotlinx.datetime.TimeZone.UTC)
)