package org.yzchat.data.security

import android.database.sqlite.SQLiteConstraintException
import androidx.room.Room
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertTrue
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.yzchat.data.YzchatDatabase
import org.yzchat.data.entity.ConversationEntity

@RunWith(AndroidJUnit4::class)
class PeerIdentityBindingStoreTest {
    private lateinit var database: YzchatDatabase
    private lateinit var store: PeerIdentityBindingStore
    private val key = ByteArray(1_984) { (it and 0xff).toByte() }

    @Before
    fun setUp() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        database = Room.inMemoryDatabaseBuilder(context, YzchatDatabase::class.java)
            .allowMainThreadQueries()
            .addCallback(PeerIdentityBindingGuard)
            .build()
        store = PeerIdentityBindingStore(database)
    }

    @After
    fun tearDown() {
        database.close()
    }

    @Test
    fun onlyExistingDirectConversationCanBeBoundAndSameKeyIsIdempotent() = runBlocking {
        assertEquals(
            PeerIdentityBindingOutcome.CONVERSATION_NOT_FOUND,
            store.bindExplicitly("missing", key)
        )

        database.conversationDao().insert(ConversationEntity("direct", "[]"))
        database.conversationDao().insert(ConversationEntity("group", "[]", isGroup = true))
        database.conversationDao().insert(ConversationEntity("group-id", "[]", groupId = "g1"))

        assertEquals(
            PeerIdentityBindingOutcome.NOT_DIRECT_CONVERSATION,
            store.bindExplicitly("group", key)
        )
        assertEquals(
            PeerIdentityBindingOutcome.NOT_DIRECT_CONVERSATION,
            store.bindExplicitly("group-id", key)
        )
        assertEquals(PeerIdentityBindingOutcome.BOUND, store.bindExplicitly("direct", key))
        assertEquals(PeerIdentityBindingOutcome.ALREADY_BOUND, store.bindExplicitly("direct", key.copyOf()))
        assertArrayEquals(key, database.peerIdentityBindingDao().getKey("direct"))
    }

    @Test
    fun differentKeyCannotReplaceTheExistingBinding() = runBlocking {
        database.conversationDao().insert(ConversationEntity("direct", "[]"))
        assertEquals(PeerIdentityBindingOutcome.BOUND, store.bindExplicitly("direct", key))

        val replacement = key.copyOf().also { it[0] = (it[0] + 1).toByte() }
        assertEquals(PeerIdentityBindingOutcome.CONFLICT, store.bindExplicitly("direct", replacement))
        assertArrayEquals(key, database.peerIdentityBindingDao().getKey("direct"))
    }

    @Test
    fun malformedKeyIsRejectedBeforeWriting() {
        runBlocking { database.conversationDao().insert(ConversationEntity("direct", "[]")) }
        assertThrows(IllegalArgumentException::class.java) {
            runBlocking { store.bindExplicitly("direct", ByteArray(1_983)) }
        }
        assertEquals(null, runBlocking { database.peerIdentityBindingDao().getKey("direct") })
    }

    @Test
    fun concurrentDifferentKeysCannotReplaceTheWinner() = runBlocking {
        database.conversationDao().insert(ConversationEntity("direct", "[]"))
        val alternative = key.copyOf().also { it[0] = (it[0] + 1).toByte() }
        val results = coroutineScope {
            listOf(
                async(Dispatchers.IO) { store.bindExplicitly("direct", key) },
                async(Dispatchers.IO) { store.bindExplicitly("direct", alternative) }
            ).map { it.await() }
        }

        assertEquals(1, results.count { it == PeerIdentityBindingOutcome.BOUND })
        assertEquals(1, results.count { it == PeerIdentityBindingOutcome.CONFLICT })
        val stored = database.peerIdentityBindingDao().getKey("direct")
        assertTrue(stored!!.contentEquals(key) || stored.contentEquals(alternative))
    }

    @Test
    fun identityFieldsCannotChangeAfterBindingButMetadataCan() = runBlocking {
        val original = ConversationEntity("direct", "[]")
        database.conversationDao().insert(original)
        assertEquals(PeerIdentityBindingOutcome.BOUND, store.bindExplicitly("direct", key))
        listOf(original.copy(participantKeys = "[\"new\"]"), original.copy(isGroup = true),
            original.copy(groupId = "group")).forEach { changed ->
            assertThrows(SQLiteConstraintException::class.java) {
                runBlocking { database.conversationDao().update(changed) }
            }
        }
        database.conversationDao().update(original.copy(isMuted = true))
        assertEquals(true, database.conversationDao().get("direct")!!.isMuted)
        assertArrayEquals(key, database.peerIdentityBindingDao().getKey("direct"))
    }

    @Test
    fun replacingConversationCannotCascadeDeletePinnedKey() = runBlocking {
        database.conversationDao().insert(ConversationEntity("direct", "[]"))
        assertEquals(PeerIdentityBindingOutcome.BOUND, store.bindExplicitly("direct", key))

        assertThrows(SQLiteConstraintException::class.java) {
            runBlocking { database.conversationDao().insert(ConversationEntity("direct", "[\"changed\"]")) }
        }
        assertArrayEquals(key, database.peerIdentityBindingDao().getKey("direct"))
    }
}
