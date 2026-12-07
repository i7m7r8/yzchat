package org.yzchat.data.repository

import androidx.room.Room
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.yzchat.data.YzchatDatabase
import org.yzchat.data.entity.ContactEntity
import org.yzchat.data.entity.ConversationEntity
import org.yzchat.data.entity.GroupEntity

@RunWith(AndroidJUnit4::class)
class RoomConversationLookupTest {
    private lateinit var firstDatabase: YzchatDatabase
    private lateinit var secondDatabase: YzchatDatabase

    @Before
    fun createIsolatedDatabases() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        firstDatabase = Room.inMemoryDatabaseBuilder(context, YzchatDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        secondDatabase = Room.inMemoryDatabaseBuilder(context, YzchatDatabase::class.java)
            .allowMainThreadQueries()
            .build()
    }

    @After
    fun closeDatabases() {
        firstDatabase.close()
        secondDatabase.close()
    }

    @Test
    fun readsTitleOnlyFromMatchingLocalRoomDatabaseAndFailsClosedForMissingIds() = runBlocking {
        firstDatabase.conversationDao().insert(
            ConversationEntity(id = "local-42", participantKeys = "[\"peer-key\"]")
        )
        firstDatabase.contactDao().insert(
            ContactEntity(identityKey = "peer-key", alias = "Persisted local alias")
        )

        val firstLookup = RoomConversationLookup(
            firstDatabase.conversationDao(), firstDatabase.contactDao(), firstDatabase.groupDao()
        )
        val secondLookup = RoomConversationLookup(
            secondDatabase.conversationDao(), secondDatabase.contactDao(), secondDatabase.groupDao()
        )

        assertEquals("Persisted local alias", firstLookup.observeTitle("local-42").first())
        assertNull(secondLookup.observeTitle("local-42").first())
        assertNull(firstLookup.observeTitle("deleted-id").first())
        assertNull(firstLookup.observeTitle("").first())
    }

    @Test
    fun emitsUnavailableWhenObservedConversationIsDeleted() = runBlocking {
        firstDatabase.conversationDao().insert(
            ConversationEntity(id = "local-delete", participantKeys = "[\"peer-key\"]")
        )
        firstDatabase.contactDao().insert(
            ContactEntity(identityKey = "peer-key", alias = "Local alias")
        )
        val lookup = RoomConversationLookup(
            firstDatabase.conversationDao(), firstDatabase.contactDao(), firstDatabase.groupDao()
        )

        val emissions = lookup.observeTitle("local-delete")
            .onEach { title ->
                if (title != null) firstDatabase.conversationDao().delete("local-delete")
            }
            .take(2)
            .toList()

        assertEquals(listOf("Local alias", null), emissions)
    }

    @Test
    fun observesContactAliasRenameAndRemoval() = runBlocking {
        firstDatabase.conversationDao().insert(
            ConversationEntity(id = "local-alias", participantKeys = "[\"peer-key\"]")
        )
        firstDatabase.contactDao().insert(
            ContactEntity(identityKey = "peer-key", alias = "Original alias")
        )
        val lookup = RoomConversationLookup(
            firstDatabase.conversationDao(), firstDatabase.contactDao(), firstDatabase.groupDao()
        )

        val emissions = lookup.observeTitle("local-alias")
            .onEach { title ->
                when (title) {
                    "Original alias" -> firstDatabase.contactDao().insert(
                        ContactEntity(identityKey = "peer-key", alias = "Renamed alias")
                    )
                    "Renamed alias" -> firstDatabase.contactDao().delete("peer-key")
                }
            }
            .take(3)
            .toList()

        assertEquals(listOf("Original alias", "Renamed alias", "Conversation"), emissions)
    }

    @Test
    fun observesGroupRenameAndRemoval() = runBlocking {
        firstDatabase.conversationDao().insert(
            ConversationEntity(
                id = "local-group",
                participantKeys = "[]",
                isGroup = true,
                groupId = "group-local"
            )
        )
        firstDatabase.groupDao().insert(
            GroupEntity(id = "group-local", name = "Original group", creatorKey = "owner-key")
        )
        val lookup = RoomConversationLookup(
            firstDatabase.conversationDao(), firstDatabase.contactDao(), firstDatabase.groupDao()
        )

        val emissions = lookup.observeTitle("local-group")
            .onEach { title ->
                when (title) {
                    "Original group" -> firstDatabase.groupDao().insert(
                        GroupEntity(id = "group-local", name = "Renamed group", creatorKey = "owner-key")
                    )
                    "Renamed group" -> firstDatabase.groupDao().delete("group-local")
                }
            }
            .take(3)
            .toList()

        assertEquals(listOf("Original group", "Renamed group", "Conversation"), emissions)
    }
}
