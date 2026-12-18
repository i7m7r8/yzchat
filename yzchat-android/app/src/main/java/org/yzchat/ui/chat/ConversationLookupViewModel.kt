package org.yzchat.ui.chat

import androidx.lifecycle.SavedStateHandle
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
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import org.yzchat.data.repository.ConversationLookup
import org.yzchat.navigation.ChatDestination

sealed interface ConversationLookupState {
    object Loading : ConversationLookupState
    data class Available(val title: String) : ConversationLookupState
    object Unavailable : ConversationLookupState
}

@HiltViewModel
class ConversationLookupViewModel @Inject constructor(
    private val conversationLookup: ConversationLookup,
    savedStateHandle: SavedStateHandle
) : ViewModel() {
    private val _state = MutableStateFlow<ConversationLookupState>(ConversationLookupState.Loading)
    val state: StateFlow<ConversationLookupState> = _state.asStateFlow()

    private var lookupJob: Job? = null
    private var generation = 0L

    init {
        load(savedStateHandle.get<String>(ChatDestination.ARGUMENT))
    }

    /** Replaces any active observation; only the current route can update this state. */
    internal fun load(conversationId: String?) {
        val requestGeneration = ++generation
        lookupJob?.cancel()
        if (conversationId.isNullOrBlank()) {
            _state.value = ConversationLookupState.Unavailable
            return
        }

        _state.value = ConversationLookupState.Loading
        lookupJob = viewModelScope.launch {
            conversationLookup.observeTitle(conversationId)
                .map { title ->
                    if (title == null) ConversationLookupState.Unavailable
                    else ConversationLookupState.Available(title)
                }
                .catch { error ->
                    if (error is CancellationException) throw error
                    emit(ConversationLookupState.Unavailable)
                }
                .collect { state ->
                    if (requestGeneration == generation) _state.value = state
                }
        }
    }
}
