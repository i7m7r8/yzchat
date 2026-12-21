package org.yzchat.data.dao

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.coroutines.runBlocking
import kotlinx.datetime.Instant
import kotlinx.datetime.TimeZone
import kotlinx.datetime.toInstant
import kotlinx.datetime.toLocalDateTime
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.yzchat.data.YzchatDatabase
import org.yzchat.data.entity.ConversationEntity
import org.yzchat.data.entity.MessageEntity

@RunWith(AndroidJUnit4::class)
class MessageDaoPaginationTest {
    private lateinit var database: YzchatDatabase
    private lateinit var dao: MessageDao

    @Before
    fun createDatabase() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        database = Room.inMemoryDatabaseBuilder(context, YzchatDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        dao = database.messageDao()
        runBlocking {
            database.conversationDao().insertAll(
                listOf(conversation("conversation-a"), conversation("conversation-b"))
            )
        }
    }

    @After
    fun closeDatabase() {
        database.close()
    }

    @Test
    fun keysetCursorKeepsTimestampTiesStrictAndConversationScoped() = runBlocking {
        dao.insertAll(
            listOf(
                message("tie-m", "conversation-a", 2_000),
                message("tie-a", "conversation-a", 2_000),
                message("tie-z", "conversation-a", 2_000),
                message("older-a", "conversation-a", 1_000),
                message("newer", "conversation-a", 3_000),
                message("tie-b-conversation", "conversation-b", 2_000),
                message("older-b-conversation", "conversation-b", 500)
            )
        )

        val page = dao.getOlderThan(
            conversationId = "conversation-a",
            beforeTimestamp = 2_000,
            beforeId = "tie-m",
            limit = 10
        )

        // At the cursor timestamp, only IDs strictly below the cursor belong to the page.
        assertEquals(listOf("tie-a", "older-a"), page.map { it.id })
    }

    @Test
    fun insertsOlderThanLastCursorAppearOnNextPageWithoutRepeatingBoundary() = runBlocking {
        dao.insertAll(
            listOf(
                message("anchor", "conversation-a", 4_000),
                message("first-page", "conversation-a", 3_000),
                message("last-page-cursor", "conversation-a", 2_000),
                message("oldest-existing", "conversation-a", 1_000)
            )
        )

        val firstPage = dao.getOlderThan("conversation-a", 4_000, "anchor", 2)
        assertEquals(listOf("first-page", "last-page-cursor"), firstPage.map { it.id })

        // A newly inserted older row is eligible below the last delivered keyset cursor.
        dao.insert(message("inserted-older", "conversation-a", 1_500))
        val cursor = firstPage.last()
        val nextPage = dao.getOlderThan(
            conversationId = "conversation-a",
            beforeTimestamp = cursor.timestamp.toInstant(TimeZone.UTC).toEpochMilliseconds(),
            beforeId = cursor.id,
            limit = 10
        )

        assertEquals(listOf("inserted-older", "oldest-existing"), nextPage.map { it.id })
    }

    private fun conversation(id: String) = ConversationEntity(
        id = id,
        participantKeys = "[]"
    )

    private fun message(id: String, conversationId: String, timestamp: Long) = MessageEntity(
        id = id,
        conversationId = conversationId,
        senderKey = "01",
        content = id,
        timestamp = Instant.fromEpochMilliseconds(timestamp).toLocalDateTime(TimeZone.UTC)
    )
}
