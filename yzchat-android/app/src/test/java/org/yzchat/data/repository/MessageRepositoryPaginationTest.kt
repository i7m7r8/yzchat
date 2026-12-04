package org.yzchat.data.repository

import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.runBlocking
import kotlinx.datetime.Instant
import kotlinx.datetime.TimeZone
import kotlinx.datetime.toLocalDateTime
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.yzchat.data.dao.MessageDao
import org.yzchat.data.entity.MessageEntity

class MessageRepositoryPaginationTest {
    @Test
    fun loadsOlderPageUsingAnchorTimestampAndId() = runBlocking {
        val anchor = message(id = "anchor", conversationId = "conversation", timestamp = 2_000)
        val older = message(id = "older", conversationId = "conversation", timestamp = 1_000)
        val dao = RecordingMessageDao(anchor = anchor, page = listOf(older))

        val result = MessageRepository(dao).loadMoreMessages("conversation", "anchor", 25)

        assertEquals(listOf("older"), result.map { it.id })
        assertEquals("conversation", dao.pageConversationId)
        assertEquals(2_000L, dao.pageBeforeTimestamp)
        assertEquals("anchor", dao.pageBeforeId)
        assertEquals(25, dao.pageLimit)
    }

    @Test
    fun refusesInvalidCursorWithoutQueryingPage() = runBlocking {
        val anchor = message(id = "anchor", conversationId = "another-conversation", timestamp = 2_000)
        val dao = RecordingMessageDao(anchor = anchor)
        val repository = MessageRepository(dao)

        assertTrue(repository.loadMoreMessages("conversation", "missing", 25).isEmpty())
        assertTrue(repository.loadMoreMessages("conversation", "anchor", 25).isEmpty())
        assertTrue(repository.loadMoreMessages("conversation", "anchor", 0).isEmpty())
        assertFalse(dao.pageWasQueried)
    }

    private fun message(id: String, conversationId: String, timestamp: Long) = MessageEntity(
        id = id,
        conversationId = conversationId,
        senderKey = "01",
        content = id,
        timestamp = Instant.fromEpochMilliseconds(timestamp).toLocalDateTime(TimeZone.UTC)
    )

    private class RecordingMessageDao(
        private val anchor: MessageEntity?,
        private val page: List<MessageEntity> = emptyList()
    ) : MessageDao {
        var pageWasQueried = false
        var pageConversationId: String? = null
        var pageBeforeTimestamp: Long? = null
        var pageBeforeId: String? = null
        var pageLimit: Int? = null

        override suspend fun insert(message: MessageEntity) = Unit
        override suspend fun insertAll(messages: List<MessageEntity>) = Unit
        override suspend fun update(message: MessageEntity) = Unit
        override suspend fun delete(id: String) = Unit
        override suspend fun get(id: String): MessageEntity? = anchor?.takeIf { it.id == id }
        override suspend fun getByConversation(conversationId: String, limit: Int, offset: Int) = emptyList<MessageEntity>()
        override fun getByConversationFlow(conversationId: String, limit: Int): Flow<List<MessageEntity>> = emptyFlow()
        override suspend fun getOlderThan(
            conversationId: String,
            beforeTimestamp: Long,
            beforeId: String,
            limit: Int
        ): List<MessageEntity> {
            pageWasQueried = true
            pageConversationId = conversationId
            pageBeforeTimestamp = beforeTimestamp
            pageBeforeId = beforeId
            pageLimit = limit
            return page
        }
        override suspend fun getNewerThan(conversationId: String, after: String) = emptyList<MessageEntity>()
        override suspend fun getUnread(conversationId: String) = emptyList<MessageEntity>()
        override suspend fun markAllRead(conversationId: String) = Unit
        override suspend fun updateStatus(id: String, status: String) = Unit
        override suspend fun countUnread(conversationId: String) = 0
        override suspend fun getPendingMessages() = emptyList<MessageEntity>()
    }
}
