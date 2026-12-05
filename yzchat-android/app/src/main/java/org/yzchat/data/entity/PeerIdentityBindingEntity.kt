package org.yzchat.data.entity

import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.PrimaryKey

/**
 * An explicitly supplied identity key pinned to one existing direct conversation.
 * This row deliberately carries no verification or trust state.
 */
@Entity(
    tableName = "peer_identity_bindings",
    foreignKeys = [
        ForeignKey(
            entity = ConversationEntity::class,
            parentColumns = ["id"],
            childColumns = ["conversationId"],
            onDelete = ForeignKey.RESTRICT
        )
    ]
)
data class PeerIdentityBindingEntity(
    @PrimaryKey
    val conversationId: String,
    val identityKey: ByteArray
)
