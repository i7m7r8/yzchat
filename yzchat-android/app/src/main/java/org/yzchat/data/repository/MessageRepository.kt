package org.yzchat.data.repository

import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import kotlinx.serialization.encodeToString
import kotlinx.serialization.decodeFromString
import kotlinx.datetime.Instant
import kotlinx.datetime.TimeZone
import kotlinx.datetime.toInstant
import kotlinx.datetime.toLocalDateTime
import org.yzchat.data.dao.MessageDao
import org.yzchat.data.entity.MessageEntity
import org.yzchat.data.entity.MessageStatus
import org.yzchat.model.Message
import org.yzchat.model.MessageType
import org.yzchat.data.entity.MessageType as StoredMessageType
import org.yzchat.model.IdentityPublicKey
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class MessageRepository @Inject constructor(
    private val messageDao: MessageDao
) {

    suspend fun saveMessage(message: Message) {
        val entity = message.toEntity()
        messageDao.insert(entity)
    }

    suspend fun saveMessages(messages: List<Message>) {
        val entities = messages.map { it.toEntity() }
        messageDao.insertAll(entities)
    }

    fun getMessages(conversationId: String, limit: Int = 50): Flow<List<Message>> =
        messageDao.getByConversationFlow(conversationId, limit).map { entities ->
            entities.map { it.toMessage() }
        }

    suspend fun loadMoreMessages(conversationId: String, beforeId: String, limit: Int): List<Message> {
        if (conversationId.isBlank() || beforeId.isBlank() || limit <= 0) return emptyList()

        val anchor = messageDao.get(beforeId) ?: return emptyList()
        if (anchor.conversationId != conversationId) return emptyList()

        val beforeTimestamp = anchor.timestamp.toInstant(TimeZone.UTC).toEpochMilliseconds()
        return messageDao.getOlderThan(conversationId, beforeTimestamp, beforeId, limit)
            .map { it.toMessage() }
    }

    suspend fun markAsRead(conversationId: String) {
        messageDao.markAllRead(conversationId)
    }

    suspend fun updateMessageStatus(messageId: String, status: String) {
        messageDao.updateStatus(messageId, status)
    }

    suspend fun getPendingMessages(): List<Message> {
        return messageDao.getPendingMessages().map { it.toMessage() }
    }
}

private fun Message.toEntity(): MessageEntity {
    return MessageEntity(
        id = id,
        conversationId = conversationId,
        senderKey = sender.toHexString(),
        content = content,
        messageType = when (messageType) {
            MessageType.Text -> StoredMessageType.Text
            MessageType.Image -> StoredMessageType.Image
            MessageType.Video -> StoredMessageType.Video
            MessageType.File -> StoredMessageType.File
            MessageType.Voice -> StoredMessageType.Voice
            MessageType.Call -> StoredMessageType.Call
            MessageType.GroupMessage -> StoredMessageType.Text
        },
        timestamp = Instant.fromEpochMilliseconds(timestamp).toLocalDateTime(TimeZone.UTC),
        isRead = isRead,
        isDelivered = isDelivered,
        isOutgoing = sender.toHexString() == getCurrentIdentity(), // Simplified
        status = when {
            isRead -> MessageStatus.Read
            isDelivered -> MessageStatus.Delivered
            else -> MessageStatus.Sent
        },
        attachments = attachments?.let { kotlinx.serialization.json.Json.encodeToString(it) },
        replyToId = null,
        forwardFromId = null
    )
}

private fun MessageEntity.toMessage(): Message {
    return Message(
        id = id,
        conversationId = conversationId,
        sender = identityPublicKeyFromHexString(senderKey),
        content = content,
        messageType = when (messageType) {
            StoredMessageType.Text -> MessageType.Text
            StoredMessageType.Image -> MessageType.Image
            StoredMessageType.Video -> MessageType.Video
            StoredMessageType.File -> MessageType.File
            StoredMessageType.Voice -> MessageType.Voice
            StoredMessageType.Call -> MessageType.Call
            else -> MessageType.Text
        },
        timestamp = timestamp.toInstant(TimeZone.UTC).toEpochMilliseconds(),
        isRead = isRead,
        isDelivered = isDelivered,
        attachments = attachments?.let { kotlinx.serialization.json.Json.decodeFromString(it) } ?: emptyList()
    )
}

private fun IdentityPublicKey.toHexString(): String {
    return bytes.joinToString("") { "%02X".format(it) }
}

private fun identityPublicKeyFromHexString(hex: String): IdentityPublicKey {
    require(hex.length % 2 == 0) { "Identity public key hex must have an even length" }
    return IdentityPublicKey(hex.chunked(2).map { it.toInt(16).toByte() }.toByteArray())
}

private fun getCurrentIdentity(): String {
    // TODO: Get from storage
    return ""
}