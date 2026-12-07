package org.yzchat.ui.main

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
import org.yzchat.data.repository.SavedConversation
import org.yzchat.data.repository.SavedConversationInbox

@OptIn(ExperimentalCoroutinesApi::class)
class SavedConversationInboxViewModelTest {
    @Before fun setMainDispatcher() { Dispatchers.setMain(UnconfinedTestDispatcher()) }
    @After fun resetMainDispatcher() { Dispatchers.resetMain() }

    @Test fun emptyRoomResultIsDistinctFromLoading() {
        val viewModel = SavedConversationInboxViewModel(FakeInbox(MutableStateFlow(emptyList())))
        assertEquals(SavedConversationInboxState.Empty, viewModel.state.value)
    }

    @Test fun duplicateLocalTitlesKeepDistinctConversationIds() {
        val entries = listOf(
            SavedConversation("local-one", "Same saved title"),
            SavedConversation("local-two", "Same saved title")
        )
        val viewModel = SavedConversationInboxViewModel(FakeInbox(MutableStateFlow(entries)))
        val state = viewModel.state.value as SavedConversationInboxState.Content
        assertEquals(listOf("local-one", "local-two"), state.conversations.map { it.conversationId })
        assertEquals(listOf("Same saved title", "Same saved title"), state.conversations.map { it.localTitle })
    }

    @Test fun observedUpdatesAndDeletionReplaceInboxContent() {
        val rows = MutableStateFlow(listOf(SavedConversation("one", "Before rename")))
        val viewModel = SavedConversationInboxViewModel(FakeInbox(rows))
        rows.value = listOf(
            SavedConversation("one", "After rename"),
            SavedConversation("two", "Another local title")
        )
        assertEquals(listOf("After rename", "Another local title"),
            (viewModel.state.value as SavedConversationInboxState.Content).conversations.map { it.localTitle })
        rows.value = listOf(SavedConversation("two", "Another local title"))
        assertEquals(listOf("two"),
            (viewModel.state.value as SavedConversationInboxState.Content).conversations.map { it.conversationId })
        rows.value = emptyList()
        assertEquals(SavedConversationInboxState.Empty, viewModel.state.value)
    }

    @Test fun observationFailureIsNotRenderedAsEmptyAndCanRetry() {
        val fails = MutableStateFlow(true)
        val inbox = object : SavedConversationInbox {
            override fun observeSavedConversations(): Flow<List<SavedConversation>> =
                if (fails.value) flow { throw IllegalStateException("private database detail") }
                else flow { emit(listOf(SavedConversation("id", "Local title"))) }
        }
        val viewModel = SavedConversationInboxViewModel(inbox)
        assertEquals(SavedConversationInboxState.Error, viewModel.state.value)
        fails.value = false
        viewModel.refresh()
        assertEquals(SavedConversationInboxState.Content(listOf(SavedConversation("id", "Local title"))), viewModel.state.value)
    }

    private class FakeInbox(private val rows: Flow<List<SavedConversation>>) : SavedConversationInbox {
        override fun observeSavedConversations(): Flow<List<SavedConversation>> = rows
    }
}
