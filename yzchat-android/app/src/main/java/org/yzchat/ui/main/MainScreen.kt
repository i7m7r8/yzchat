package org.yzchat.ui.main

import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.Chat
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContactPhone
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Badge
import androidx.compose.material3.Divider
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/** A conversation summary from the local inbox state; this UI never invents sample chats. */
data class ChatItem(
    val id: String,
    val name: String,
    val preview: String,
    val timeLabel: String,
    val unreadCount: Int = 0,
    val isMuted: Boolean = false
)

private data class MainTab(
    val index: Int,
    val label: String,
    val icon: ImageVector
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MainScreen(
    onChatClick: (String) -> Unit,
    onNewChatClick: () -> Unit,
    onCallClick: () -> Unit,
    onSettingsClick: () -> Unit,
    chats: List<ChatItem> = emptyList(),
    newChatAvailable: Boolean = false
) {
    var selectedTab by rememberSaveable { mutableStateOf(0) }
    var searchVisible by rememberSaveable { mutableStateOf(false) }
    val tabs = remember {
        listOf(
            MainTab(0, "Chats", Icons.Default.Chat),
            MainTab(1, "Calls", Icons.Default.Call),
            MainTab(2, "Contacts", Icons.Default.ContactPhone),
            MainTab(3, "Settings", Icons.Default.Settings)
        )
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        text = tabs.getOrNull(selectedTab)?.label ?: "Chats",
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.SemiBold
                    )
                },
                actions = {
                    if (selectedTab == 0) {
                        IconButton(
                            onClick = { searchVisible = !searchVisible },
                            modifier = Modifier.semantics {
                                stateDescription = if (searchVisible) "Close chat search" else "Search chats"
                            }
                        ) {
                            Icon(
                                imageVector = if (searchVisible) Icons.Default.Close else Icons.Default.Search,
                                contentDescription = if (searchVisible) "Close search" else "Search chats"
                            )
                        }
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.background
                )
            )
        },
        bottomBar = {
            NavigationBar(containerColor = MaterialTheme.colorScheme.surface) {
                tabs.forEach { tab ->
                    NavigationBarItem(
                        selected = selectedTab == tab.index,
                        onClick = {
                            selectedTab = tab.index
                            if (tab.index != 0) searchVisible = false
                        },
                        icon = { Icon(tab.icon, contentDescription = null) },
                        label = { Text(tab.label) }
                    )
                }
            }
        },
        floatingActionButton = {
            if (selectedTab == 0 && newChatAvailable) {
                ExtendedFloatingActionButton(
                    onClick = onNewChatClick,
                    icon = { Icon(Icons.Default.Add, contentDescription = null) },
                    text = { Text("New chat") }
                )
            }
        },
        containerColor = MaterialTheme.colorScheme.background
    ) { innerPadding ->
        when (selectedTab) {
            0 -> ChatsTab(
                chats = chats,
                searchVisible = searchVisible,
                onChatClick = onChatClick,
                modifier = Modifier.padding(innerPadding)
            )
            1 -> EmptySection(
                title = "Calls not connected yet",
                message = "Call history will appear here once it is connected.",
                icon = Icons.Default.Call,
                modifier = Modifier.padding(innerPadding)
            )
            2 -> EmptySection(
                title = "Contacts not connected yet",
                message = "Contacts will appear here once the address book is connected.",
                icon = Icons.Default.ContactPhone,
                modifier = Modifier.padding(innerPadding)
            )
            else -> EmptySection(
                title = "Settings",
                message = "Manage your app preferences.",
                icon = Icons.Default.Settings,
                actionLabel = "Open settings",
                onAction = onSettingsClick,
                modifier = Modifier.padding(innerPadding)
            )
        }
    }
}

