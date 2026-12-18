package org.yzchat.ui.main

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dagger.hilt.android.lifecycle.HiltViewModel
import javax.inject.Inject
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.launch
import org.yzchat.data.repository.SavedConversation
import org.yzchat.data.repository.SavedConversationInbox

sealed interface SavedConversationInboxState {
    object Loading : SavedConversationInboxState
    object Empty : SavedConversationInboxState
    data class Content(val conversations: List<SavedConversation>) : SavedConversationInboxState
    object Error : SavedConversationInboxState
}

@HiltViewModel
class SavedConversationInboxViewModel @Inject constructor(
    private val inbox: SavedConversationInbox
) : ViewModel() {
    private val _state = MutableStateFlow<SavedConversationInboxState>(SavedConversationInboxState.Loading)
    val state: StateFlow<SavedConversationInboxState> = _state.asStateFlow()
    private var observation: Job? = null

    init { refresh() }

    /** Restarts observation after a Room failure; errors are never shown as an empty inbox. */
    fun refresh() {
        observation?.cancel()
        _state.value = SavedConversationInboxState.Loading
        observation = viewModelScope.launch {
            inbox.observeSavedConversations()
                .catch { error ->
                    if (error is CancellationException) throw error
                    _state.value = SavedConversationInboxState.Error
                }
                .collect { conversations ->
                    _state.value = if (conversations.isEmpty()) SavedConversationInboxState.Empty
                    else SavedConversationInboxState.Content(conversations)
                }
        }
    }
}
