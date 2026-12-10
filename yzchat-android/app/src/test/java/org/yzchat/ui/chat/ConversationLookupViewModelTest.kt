package org.yzchat.ui.chat

import androidx.lifecycle.SavedStateHandle
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test
import org.yzchat.data.repository.ConversationLookup
import org.yzchat.navigation.ChatDestination

@OptIn(ExperimentalCoroutinesApi::class)
class ConversationLookupViewModelTest {
    @Before
    fun useTestMainDispatcher() {
        Dispatchers.setMain(UnconfinedTestDispatcher())
    }

    @After
    fun resetMainDispatcher() {
        Dispatchers.resetMain()
    }

    @Test
    fun invalidIdImmediatelyBecomesUnavailable() {
        val viewModel = ConversationLookupViewModel(
            lookup { error("blank IDs must not query Room") },
            SavedStateHandle(mapOf(ChatDestination.ARGUMENT to " "))
        )

        assertEquals(ConversationLookupState.Unavailable, viewModel.state.value)
    }

    @Test
    fun deletedConversationEmitsUnavailableAfterPreviouslyAvailable() {
        val title = MutableStateFlow<String?>("Saved local title")
        val viewModel = ConversationLookupViewModel(
            lookup { title },
            SavedStateHandle(mapOf(ChatDestination.ARGUMENT to "deleted-local-id"))
        )

        assertEquals(ConversationLookupState.Available("Saved local title"), viewModel.state.value)
        title.value = null
        assertEquals(ConversationLookupState.Unavailable, viewModel.state.value)
    }

    @Test
    fun lookupExceptionFailsClosedAsUnavailable() {
        val viewModel = ConversationLookupViewModel(
            lookup { flow {
                emit("Previously saved title")
                throw IllegalStateException("Room unavailable")
            } },
            SavedStateHandle(mapOf(ChatDestination.ARGUMENT to "local-id"))
        )

        assertEquals(ConversationLookupState.Unavailable, viewModel.state.value)
    }

    @Test
    fun staleAsyncLookupCannotReplaceNewerRouteResult() {
        val stale = CompletableDeferred<String?>()
        val current = CompletableDeferred<String?>()
        val viewModel = ConversationLookupViewModel(
            lookup { id -> flow { emit(if (id == "old") stale.await() else current.await()) } },
            SavedStateHandle(mapOf(ChatDestination.ARGUMENT to "old"))
        )

        viewModel.load("new")
        current.complete("Local new title")
        stale.complete("Local old title")

        assertEquals(ConversationLookupState.Available("Local new title"), viewModel.state.value)
    }

    private fun lookup(block: (String) -> Flow<String?>): ConversationLookup =
        object : ConversationLookup {
            override fun observeTitle(conversationId: String): Flow<String?> = block(conversationId)
        }
}
