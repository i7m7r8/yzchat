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
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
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

@Composable
fun MessageBubble(message: MessageItem) {
    val isOutgoing = message.isOutgoing
    val bubbleColor = if (isOutgoing) {
        androidx.compose.material3.MaterialTheme.colorScheme.primary
    } else {
        androidx.compose.material3.MaterialTheme.colorScheme.surfaceVariant
    }
    val textColor = if (isOutgoing) {
        androidx.compose.material3.MaterialTheme.colorScheme.onPrimary
    } else {
        androidx.compose.material3.MaterialTheme.colorScheme.onSurface
    }
    val timeColor = if (isOutgoing) {
        androidx.compose.material3.MaterialTheme.colorScheme.onPrimary.copy(alpha = 0.6f)
    } else {
        androidx.compose.material3.MaterialTheme.colorScheme.onSurfaceVariant
    }

    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = if (isOutgoing) Arrangement.End else Arrangement.Start,
        verticalAlignment = Alignment.Bottom
    ) {
        if (!isOutgoing) {
            // Avatar for incoming
            Box(
                modifier = Modifier
                    .size(32.dp)
                    .clip(CircleShape)
                    .background(getAvatarColor(message.senderName))
                    .padding(bottom = 2.dp)
            ) {
                Text(
                    text = message.senderName.first().uppercase(),
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Bold,
                    color = Color.White,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxSize().wrapContentSize(Alignment.Center)
                )
            }
            androidx.compose.foundation.layout.Spacer(modifier = Modifier.width(4.dp))
        }

        Column(
            horizontalAlignment = if (isOutgoing) Alignment.End else Alignment.Start
        ) {
            Surface(
                shape = RoundedCornerShape(
                    topStart = 16.dp,
                    topEnd = 16.dp,
                    bottomStart = if (isOutgoing) 16.dp else 0.dp,
                    bottomEnd = if (isOutgoing) 0.dp else 16.dp
                ),
                color = bubbleColor,
                modifier = Modifier
                    .wrapContentSize()
                    .padding(vertical = 2.dp)
                    .widthIn(max = 280.dp)
            ) {
                Column(
                    modifier = Modifier.padding(12.dp)
                ) {
                    // Sender name for incoming in groups
                    if (!isOutgoing && message.showSenderName) {
                        Text(
                            text = message.senderName,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Medium,
                            color = textColor.copy(alpha = 0.8f)
                        )
                        androidx.compose.foundation.layout.Spacer(modifier = Modifier.height(2.dp))
                    }

                    // Message content
                    when (message.type) {
                        MessageType.Text -> {
                            Text(
                                text = message.text,
                                fontSize = 15.sp,
                                color = textColor,
                                lineHeight = 22.sp
                            )
                        }
                        MessageType.Image -> {
                            // Image placeholder
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .aspectRatio(16f / 9f)
                                    .background(Color.Gray.copy(alpha = 0.3f))
                                    .clip(RoundedCornerShape(8.dp))
                            ) {
                                Icon(Icons.Default.Image, contentDescription = "Image", tint = textColor.copy(alpha = 0.5f), modifier = Modifier.fillMaxSize().wrapContentSize(Alignment.Center))
                            }
                        }
                        MessageType.Video -> {
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .aspectRatio(16f / 9f)
                                    .background(Color.Gray.copy(alpha = 0.3f))
                                    .clip(RoundedCornerShape(8.dp))
                            ) {
                                Icon(Icons.Default.Videocam, contentDescription = "Video", tint = textColor.copy(alpha = 0.5f), modifier = Modifier.fillMaxSize().wrapContentSize(Alignment.Center))
                            }
                        }
                        MessageType.File -> {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Icon(Icons.Default.AttachFile, contentDescription = "File", tint = textColor, modifier = Modifier.padding(end = 8.dp))
                                Column {
                                    Text(text = message.text, fontSize = 14.sp, color = textColor)
                                    Text(text = message.fileInfo ?: "", fontSize = 12.sp, color = textColor.copy(alpha = 0.7f))
                                }
                            }
                        }
                        MessageType.Voice -> {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Icon(Icons.Default.Mic, contentDescription = "Voice", tint = textColor, modifier = Modifier.padding(end = 8.dp))
                                // Waveform placeholder
                                Box(
                                    modifier = Modifier
                                        .width(120.dp)
                                        .height(32.dp)
                                        .background(textColor.copy(alpha = 0.2f))
                                        .clip(RoundedCornerShape(16.dp))
                                )
                                Text(text = message.voiceDuration ?: "0:00", fontSize = 14.sp, color = textColor, modifier = Modifier.padding(start = 8.dp))
                            }
                        }
                        MessageType.Call -> {
                            Text(
                                text = message.text,
                                fontSize = 13.sp,
                                fontWeight = FontWeight.Medium,
                                color = textColor
                            )
                        }
                    }

                    // Time and status
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.End,
                        verticalAlignment = Alignment.Bottom
                    ) {
                        Text(
                            text = message.time,
                            fontSize = 11.sp,
                            color = timeColor
                        )
                        if (isOutgoing) {
                            androidx.compose.foundation.layout.Spacer(modifier = Modifier.width(4.dp))
                            Icon(
                                imageVector = when (message.status) {
                                    MessageStatus.Sent -> Icons.Default.Check
                                    MessageStatus.Delivered -> Icons.Default.DoneAll
                                    MessageStatus.Read -> Icons.Default.DoneAll
                                    else -> Icons.Default.Check
                                },
                                contentDescription = null,
                                tint = if (message.status == MessageStatus.Read) {
                                    androidx.compose.material3.MaterialTheme.colorScheme.tertiary
                                } else {
                                    timeColor
                                },
                                modifier = Modifier.size(14.dp)
                            )
                        }
                    }
                }
            }
        }

        if (isOutgoing) {
            androidx.compose.foundation.layout.Spacer(modifier = Modifier.width(4.dp))
            // Avatar for outgoing (optional, usually not shown)
        }
    }
}

