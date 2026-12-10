package org.yzchat.data.repository

import androidx.room.Room
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.yzchat.data.YzchatDatabase
import org.yzchat.data.entity.ContactEntity
import org.yzchat.data.entity.ConversationEntity

@RunWith(AndroidJUnit4::class)
class RoomSavedConversationInboxTest {
    private lateinit var database: YzchatDatabase
    private lateinit var inbox: RoomSavedConversationInbox

    @Before fun createDatabase() {
        database = Room.inMemoryDatabaseBuilder(
            InstrumentationRegistry.getInstrumentation().targetContext,
            YzchatDatabase::class.java
        ).allowMainThreadQueries().build()
        inbox = RoomSavedConversationInbox(
            database.conversationDao(),
            RoomConversationLookup(database.conversationDao(), database.contactDao(), database.groupDao())
        )
    }

    @After fun closeDatabase() { database.close() }

    @Test fun duplicateTitlesKeepLocalIdsAndRenameOrDeletionUpdatesObservedInbox() = runBlocking {
        database.contactDao().insert(ContactEntity(identityKey = "peer-key", alias = "Local title"))
        database.conversationDao().insertAll(listOf(
            ConversationEntity(id = "local-a", participantKeys = "[\"peer-key\"]"),
            ConversationEntity(id = "local-b", participantKeys = "[\"peer-key\"]")
        ))

        val initial = inbox.observeSavedConversations().first()
        assertEquals(setOf("local-a", "local-b"), initial.map { it.conversationId }.toSet())
        assertEquals(listOf("Local title", "Local title"), initial.map { it.localTitle })

        database.contactDao().insert(ContactEntity(identityKey = "peer-key", alias = "Renamed locally"))
        val renamed = inbox.observeSavedConversations().first { rows ->
            rows.size == 2 && rows.all { it.localTitle == "Renamed locally" }
        }
        assertEquals(setOf("local-a", "local-b"), renamed.map { it.conversationId }.toSet())

        database.conversationDao().delete("local-a")
        val afterDeletion = inbox.observeSavedConversations().first { it.size == 1 }
        assertEquals(listOf("local-b"), afterDeletion.map { it.conversationId })
    }
}
