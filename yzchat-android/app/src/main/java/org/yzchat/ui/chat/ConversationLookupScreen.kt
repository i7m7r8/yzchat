package org.yzchat.ui.chat

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle

@Composable
fun ConversationLookupScreen(
    conversationId: String,
    onBackClick: () -> Unit,
    viewModel: ConversationLookupViewModel = hiltViewModel()
) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    when (val current = state) {
        ConversationLookupState.Loading -> LookupStatus(
            title = "Loading conversation",
            message = "Checking saved conversations…",
            loading = true,
            onBackClick = onBackClick
        )
        ConversationLookupState.Unavailable -> LookupStatus(
            title = "Conversation unavailable",
            message = "This saved conversation is unavailable.",
            loading = false,
            onBackClick = onBackClick
        )
        is ConversationLookupState.Available -> ChatScreen(
            conversationId = conversationId,
            conversationTitle = current.title,
            messages = emptyList(),
            onBackClick = onBackClick,
            onSendMessage = { false },
            canSendMessage = false
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun LookupStatus(
    title: String,
    message: String,
    loading: Boolean,
    onBackClick: () -> Unit
) {
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(title) },
                navigationIcon = {
                    IconButton(onClick = onBackClick) {
                        Icon(Icons.Default.ArrowBack, contentDescription = "Back")
                    }
                }
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier.fillMaxSize().padding(padding).padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center
        ) {
            if (loading) CircularProgressIndicator()
            Text(
                text = message,
                modifier = Modifier.padding(top = if (loading) 16.dp else 0.dp),
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}
