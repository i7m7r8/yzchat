package org.yzchat.data.repository

import javax.inject.Inject
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.map
import kotlinx.serialization.decodeFromString
import kotlinx.serialization.json.Json
import org.yzchat.data.dao.ContactDao
import org.yzchat.data.dao.ConversationDao
import org.yzchat.data.dao.GroupDao
import org.yzchat.data.entity.ConversationEntity

/** Looks up a conversation and its display label only from this app's Room records. */
interface ConversationLookup {
    fun observeTitle(conversationId: String): Flow<String?>
}

@OptIn(ExperimentalCoroutinesApi::class)
class RoomConversationLookup @Inject constructor(
    private val conversations: ConversationDao,
    private val contacts: ContactDao,
    private val groups: GroupDao
) : ConversationLookup {
    override fun observeTitle(conversationId: String): Flow<String?> {
        if (conversationId.isBlank()) return flowOf(null)
        return conversations.observeById(conversationId).flatMapLatest { conversation ->
            conversation?.let(::observeTitleFor)
                ?: flowOf(null)
        }
    }

    private fun observeTitleFor(conversation: ConversationEntity): Flow<String> {
        val groupId = conversation.groupId
        if (conversation.isGroup || groupId != null) {
            return groupId?.let { id ->
                groups.observeById(id).map { group ->
                    group?.name?.trim()?.takeIf(String::isNotEmpty) ?: GENERIC_TITLE
                }
            } ?: flowOf(GENERIC_TITLE)
        }

        val participantKeys = runCatching {
            Json.decodeFromString<List<String>>(conversation.participantKeys)
        }.getOrNull() ?: return flowOf(GENERIC_TITLE)

        if (participantKeys.size != 1) return flowOf(GENERIC_TITLE)
        return contacts.observeByIdentity(participantKeys.single()).map { contact ->
            contact?.alias?.trim()?.takeIf(String::isNotEmpty) ?: GENERIC_TITLE
        }
    }

    private companion object {
        const val GENERIC_TITLE = "Conversation"
    }
}
