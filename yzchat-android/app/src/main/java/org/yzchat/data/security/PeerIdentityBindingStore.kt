package org.yzchat.data.security

import androidx.room.withTransaction
import org.yzchat.data.YzchatDatabase
import org.yzchat.data.entity.PeerIdentityBindingEntity

/** Result of an explicit peer-key binding attempt. None of these outcomes means authenticated. */
enum class PeerIdentityBindingOutcome {
    BOUND,
    ALREADY_BOUND,
    CONFLICT,
    CONVERSATION_NOT_FOUND,
    NOT_DIRECT_CONVERSATION
}

/**
 * Minimal persistence primitive for an explicit key supplied by a future enrollment flow.
 * It never consults participant keys, contact aliases, message senders, or any other inferred key.
 */
class PeerIdentityBindingStore(private val database: YzchatDatabase) {
    /**
     * Bind exactly one full canonical-format identity public key to an existing direct conversation.
     * Length is checked, but this does not validate cryptographic key semantics or authenticate its
     * provenance. Repeating the exact key is idempotent; a different key is never substituted.
     */
    suspend fun bindExplicitly(conversationId: String, identityKey: ByteArray): PeerIdentityBindingOutcome {
        requireCanonicalIdentityKey(identityKey)
        val requestedKey = identityKey.copyOf()

        return database.withTransaction {
            val conversation = database.conversationDao().get(conversationId)
            val isDirectConversation = conversation != null &&
                !conversation.isGroup && conversation.groupId == null
            val bindings = database.peerIdentityBindingDao()
            val existing = if (isDirectConversation) bindings.getKey(conversationId) else null
            val initialDecision = decidePeerIdentityBinding(
                conversationExists = conversation != null,
                isDirectConversation = isDirectConversation,
                existingKey = existing,
                requestedKey = requestedKey
            )
            if (initialDecision != PeerIdentityBindingOutcome.BOUND) {
                return@withTransaction initialDecision
            }

            val insertedRowId = bindings.insertIfAbsent(
                PeerIdentityBindingEntity(conversationId, requestedKey)
            )
            // Re-read the winning row even after INSERT OR IGNORE so a concurrent attempt can
            // never be reported as a successful replacement.
            val stored = bindings.getKey(conversationId)
                ?: error("Peer identity binding insert was ignored without an existing row")
            val afterInsert = decidePeerIdentityBinding(
                conversationExists = true,
                isDirectConversation = true,
                existingKey = stored,
                requestedKey = requestedKey
            )
            if (afterInsert != PeerIdentityBindingOutcome.ALREADY_BOUND) {
                afterInsert
            } else if (insertedRowId >= 0L) {
                PeerIdentityBindingOutcome.BOUND
            } else {
                PeerIdentityBindingOutcome.ALREADY_BOUND
            }
        }
    }
}

internal const val CANONICAL_IDENTITY_KEY_BYTES = 1_984

internal fun requireCanonicalIdentityKey(identityKey: ByteArray) {
    require(identityKey.size == CANONICAL_IDENTITY_KEY_BYTES) {
        "Identity public key must be exactly $CANONICAL_IDENTITY_KEY_BYTES bytes"
    }
}

/** Pure policy decision kept separate so fail-closed cases can be tested without a database. */
internal fun decidePeerIdentityBinding(
    conversationExists: Boolean,
    isDirectConversation: Boolean,
    existingKey: ByteArray?,
    requestedKey: ByteArray
): PeerIdentityBindingOutcome {
    requireCanonicalIdentityKey(requestedKey)
    if (!conversationExists) return PeerIdentityBindingOutcome.CONVERSATION_NOT_FOUND
    if (!isDirectConversation) return PeerIdentityBindingOutcome.NOT_DIRECT_CONVERSATION
    if (existingKey == null) return PeerIdentityBindingOutcome.BOUND
    return if (existingKey.contentEquals(requestedKey)) {
        PeerIdentityBindingOutcome.ALREADY_BOUND
    } else {
        PeerIdentityBindingOutcome.CONFLICT
    }
}
