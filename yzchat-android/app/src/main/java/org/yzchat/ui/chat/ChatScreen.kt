package org.yzchat.ui.chat

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.DoneAll
import androidx.compose.material3.Divider
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TextField
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material.icons.filled.AttachFile
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.Videocam
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Mic
import androidx.compose.material.icons.filled.Send
import androidx.compose.material.icons.filled.Image
import androidx.compose.material.icons.filled.Info
import org.yzchat.security.fingerprintIdentityKey
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.graphics.BlendMode
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import kotlin.math.absoluteValue
import androidx.compose.ui.unit.sp
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.wrapContentSize
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.graphics.Paint
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.style.TextOverflow

@OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)
@Composable
fun ChatScreen(
    contactName: String,
    contactAvatar: String? = null,
    messages: List<MessageItem> = emptyList(),
    onBackClick: () -> Unit,
    onSendMessage: (String) -> Boolean,
    canSendMessage: Boolean = false,
    identityKeyBytes: ByteArray? = null
) {
    var messageText by remember { mutableStateOf("") }
    var sendStatus by remember { mutableStateOf<String?>(null) }
    var showIdentityFingerprint by remember { mutableStateOf(false) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Box(
                            modifier = Modifier.size(40.dp).clip(CircleShape)
                                .background(getAvatarColor(contactName))
                        ) {
                            Text(
                                text = contactName.firstOrNull()?.uppercase() ?: "?",
                                fontSize = 18.sp,
                                fontWeight = FontWeight.Bold,
                                color = Color.White,
                                textAlign = TextAlign.Center,
                                modifier = Modifier.fillMaxSize().wrapContentSize(Alignment.Center)
                            )
                        }
                        androidx.compose.foundation.layout.Spacer(modifier = Modifier.width(12.dp))
                        Column {
                            Text(
                                text = contactName,
                                fontSize = 17.sp,
                                fontWeight = FontWeight.Medium
                            )
                            Text(
                                text = "Presence unavailable",
                                fontSize = 12.sp,
                                color = androidx.compose.material3.MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                },
                navigationIcon = {
                    IconButton(onClick = onBackClick) {
                        Icon(Icons.Default.ArrowBack, contentDescription = "Back")
                    }
                },
                actions = {
                    IconButton(onClick = { showIdentityFingerprint = true }) {
                        Icon(Icons.Default.Info, contentDescription = "Identity fingerprint")
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = androidx.compose.material3.MaterialTheme.colorScheme.surface
                )
            )
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
        ) {
            LazyColumn(
                modifier = Modifier
                    .fillMaxSize()
                    .weight(1f)
                    .padding(bottom = 8.dp),
                reverseLayout = true,
                verticalArrangement = Arrangement.spacedBy(4.dp),
                contentPadding = androidx.compose.foundation.layout.PaddingValues(horizontal = 12.dp, vertical = 8.dp)
            ) {
                if (messages.isEmpty()) {
                    item {
                        Text(
                            text = "Messaging isn't connected yet; no chat history is loaded.",
                            modifier = Modifier.fillMaxWidth().padding(24.dp),
                            color = androidx.compose.material3.MaterialTheme.colorScheme.onSurfaceVariant,
                            textAlign = TextAlign.Center
                        )
                    }
                } else {
                    items(items = messages, key = { it.id }) { message ->
                        MessageBubble(message)
                    }
                }
            }

            if (!canSendMessage) {
                Text(
                    text = "Sending isn't connected yet. Your text will not be sent.",
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp),
                    color = androidx.compose.material3.MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            sendStatus?.let { status ->
                Text(
                    text = status,
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp),
                    color = androidx.compose.material3.MaterialTheme.colorScheme.error
                )
            }

            Divider(
                color = androidx.compose.material3.MaterialTheme.colorScheme.outlineVariant.copy(alpha = 0.3f)
            )

            MessageInput(
                messageText = messageText,
                onMessageTextChange = {
                    messageText = it
                    sendStatus = null
                },
                onSendClick = {
                    val state = attemptMessageSend(messageText, canSendMessage, onSendMessage)
                    messageText = state.draft
                    sendStatus = state.status
                },
                canSendMessage = canSendMessage
            )
        }
    }

    if (showIdentityFingerprint) {
        val fingerprint = identityKeyBytes?.let { key ->
            runCatching { fingerprintIdentityKey(key) }.getOrNull()
        }
        AlertDialog(
            onDismissRequest = { showIdentityFingerprint = false },
            title = { Text("Identity fingerprint") },
            text = {
                Column {
                    if (fingerprint == null) {
                        Text("Fingerprint unavailable")
                        Text(
                            "This chat currently has no provisioned peer identity public key. A contact name alone cannot be used to calculate or compare one. This contact is not verified."
                        )
                    } else {
                        Text("SHA-256 identity fingerprint (v1)")
                        Text(fingerprint)
                        Text(
                            "Ask your contact for their own identity fingerprint through a separate trusted channel, such as in person. Compare every group. If any group differs, do not trust this identity."
                        )
                        Text("Showing this fingerprint does not verify the contact.")
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showIdentityFingerprint = false }) {
                    Text("Close")
                }
            }
        )
    }
}

@OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)
@Composable
fun MessageInput(
    messageText: String,
    onMessageTextChange: (String) -> Unit,
    onSendClick: () -> Unit,
    canSendMessage: Boolean = false
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        androidx.compose.material3.TextField(
            value = messageText,
            onValueChange = onMessageTextChange,
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f)
                .height(48.dp)
                .padding(start = 8.dp, end = 8.dp),
            placeholder = { Text("Message", color = androidx.compose.material3.MaterialTheme.colorScheme.onSurfaceVariant) },
            singleLine = false,
            maxLines = 5,
            colors = androidx.compose.material3.TextFieldDefaults.textFieldColors(
                containerColor = androidx.compose.material3.MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.5f)
            ),
            shape = RoundedCornerShape(24.dp)
        )

        if (messageText.isNotBlank()) {
            IconButton(onClick = onSendClick, enabled = canSendMessage) {
                Icon(
                    Icons.Default.Send,
                    contentDescription = if (canSendMessage) "Send" else "Sending unavailable",
                    tint = if (canSendMessage) {
                        androidx.compose.material3.MaterialTheme.colorScheme.primary
                    } else {
                        androidx.compose.material3.MaterialTheme.colorScheme.onSurfaceVariant
                    }
                )
            }
        }
    }
}

// Data classes
data class MessageItem(
    val id: String,
    val senderName: String,
    val text: String,
    val time: String,
    val isOutgoing: Boolean,
    val type: MessageType = MessageType.Text,
    val status: MessageStatus = MessageStatus.Sent,
    val showSenderName: Boolean = false,
    val fileInfo: String? = null,
    val voiceDuration: String? = null
)

enum class MessageType { Text, Image, Video, File, Voice, Call }
enum class MessageStatus { Sending, Sent, Delivered, Read, Failed }

internal data class MessageDraftState(val draft: String, val status: String?)

internal fun attemptMessageSend(
    draft: String,
    canSendMessage: Boolean,
    onSendMessage: (String) -> Boolean
): MessageDraftState {
    if (draft.isBlank()) return MessageDraftState(draft, null)
    if (!canSendMessage) {
        return MessageDraftState(draft, "Sending isn't connected yet. Your draft is still here.")
    }

    val accepted = try {
        onSendMessage(draft)
    } catch (_: Exception) {
        false
    }

    return if (accepted) {
        MessageDraftState("", null)
    } else {
        MessageDraftState(draft, "Message not sent. Your draft is still here.")
    }
}


// Helper function
fun getAvatarColor(name: String): Color {
    val colors = listOf(
        Color(0xFF0088CC), Color(0xFF50E3C2), Color(0xFFFF6B6B),
        Color(0xFF4ECDC4), Color(0xFF45B7D1), Color(0xFF96CEB4),
        Color(0xFFFFEAA7), Color(0xFFDDA0DD), Color(0xFF98D8C8),
    )
    return colors[(name.hashCode() and Int.MAX_VALUE) % colors.size]
}