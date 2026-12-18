package org.yzchat.data.repository

import javax.inject.Inject
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flowOf
import org.yzchat.data.dao.ConversationDao

/** A locally persisted conversation row and its locally stored display title. */
data class SavedConversation(
    val conversationId: String,
    val localTitle: String
)

interface SavedConversationInbox {
    fun observeSavedConversations(): Flow<List<SavedConversation>>
}

/** Observes active Room rows and their local titles; it never reads message history. */
@OptIn(ExperimentalCoroutinesApi::class)
class RoomSavedConversationInbox @Inject constructor(
    private val conversations: ConversationDao,
    private val conversationLookup: ConversationLookup
) : SavedConversationInbox {
    override fun observeSavedConversations(): Flow<List<SavedConversation>> =
        conversations.getAllActive().flatMapLatest { savedRows ->
            if (savedRows.isEmpty()) {
                flowOf(emptyList())
            } else {
                val titles = savedRows.map { row -> conversationLookup.observeTitle(row.id) }
                combine(titles) { observedTitles ->
                    savedRows.mapIndexedNotNull { index, row ->
                        observedTitles[index]?.let { title ->
                            SavedConversation(conversationId = row.id, localTitle = title)
                        }
                    }
                }
            }
        }
}
