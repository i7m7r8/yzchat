package org.yzchat.ui.main

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Chat
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.yzchat.data.repository.SavedConversation

@Composable
fun ChatsTab(
    state: SavedConversationInboxState,
    searchVisible: Boolean = true,
    onChatClick: (conversationId: String) -> Unit,
    onRetry: () -> Unit,
    modifier: Modifier = Modifier
) {
    var query by rememberSaveable { mutableStateOf("") }
    val activeQuery = if (searchVisible) query.trim() else ""
    Column(modifier = modifier.fillMaxSize()) {
        if (searchVisible) {
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 12.dp),
                singleLine = true,
                label = { Text("Search saved conversations") },
                leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) }
            )
        }
        when (val current = state) {
            SavedConversationInboxState.Loading -> StatusContent("Loading saved conversations…") {
                CircularProgressIndicator()
            }
            SavedConversationInboxState.Empty -> StatusContent("No saved conversations yet.") { Icon(Icons.Default.Chat, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant) }
            SavedConversationInboxState.Error -> StatusContent(
                "Saved conversations couldn't be loaded."
            ) { OutlinedButton(onClick = onRetry) { Text("Try again") } }
            is SavedConversationInboxState.Content -> {
                val filtered = current.conversations.filter {
                    activeQuery.isBlank() || it.localTitle.contains(activeQuery, ignoreCase = true)
                }
                if (filtered.isEmpty()) {
                    StatusContent("No saved conversations match your search.") { }
                } else {
                    LazyColumn(
                        modifier = Modifier.fillMaxSize(),
                        contentPadding = PaddingValues(bottom = 24.dp)
                    ) {
                        items(filtered, key = SavedConversation::conversationId) { conversation ->
                            SavedConversationRow(conversation, onClick = { onChatClick(conversation.conversationId) })
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ColumnScope.StatusContent(message: String, adornment: @Composable () -> Unit) {
    Column(
        modifier = Modifier.fillMaxWidth().weight(1f).padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        adornment()
        Text(message, modifier = Modifier.padding(top = 12.dp), color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun SavedConversationRow(conversation: SavedConversation, onClick: () -> Unit) {
    Row(
        modifier = Modifier.fillMaxWidth().clickable(role = Role.Button, onClick = onClick)
            .padding(horizontal = 20.dp, vertical = 18.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(Icons.Default.Chat, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
        Text(
            text = conversation.localTitle.ifBlank { "Conversation" },
            modifier = Modifier.padding(start = 16.dp),
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Medium
        )
    }
}
