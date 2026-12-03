package org.yzchat.model

import kotlinx.serialization.Serializable
import org.yzchat.data.entity.GroupRole as StoredGroupRole

/** Android persistence/domain records. These are not Rust FFI exports. */
@Serializable
data class IdentityPublicKey(val bytes: ByteArray)

@Serializable
data class IdentitySecretKey(val bytes: ByteArray)

@Serializable
data class EncryptionPublicKey(val bytes: ByteArray)

@Serializable
data class PreKey(val keyId: Int, val publicKey: EncryptionPublicKey, val secretKey: ByteArray)

@Serializable
data class SignedPreKey(val keyId: Int, val publicKey: EncryptionPublicKey, val signature: ByteArray)

@Serializable
data class KeyBundle(
    val identityKey: IdentityPublicKey,
    val signedPreKey: SignedPreKey,
    val preKeys: List<PreKey> = emptyList()
)

@Serializable
data class PeerCapabilities(
    val supportsVoice: Boolean = false,
    val supportsVideo: Boolean = false,
    val supportsScreenShare: Boolean = false,
    val supportsFileTransfer: Boolean = false,
    val supportsGroups: Boolean = false,
    val maxVideoResolution: String = "",
    val supportedCodecs: List<String> = emptyList()
)

@Serializable
data class Contact(
    val identity: IdentityPublicKey,
    val alias: String,
    val isOnline: Boolean,
    val lastSeen: Long? = null,
    val capabilities: PeerCapabilities
)

@Serializable
enum class MessageType { Text, Image, Video, File, Voice, Call, GroupMessage }

@Serializable
data class Message(
    val id: String,
    val conversationId: String,
    val sender: IdentityPublicKey,
    val content: String,
    val messageType: MessageType = MessageType.Text,
    val timestamp: Long,
    val isRead: Boolean = false,
    val isDelivered: Boolean = false,
    val attachments: List<String>? = null
)

typealias GroupRole = StoredGroupRole

@Serializable
data class GroupMember(
    val identity: IdentityPublicKey,
    val alias: String,
    val role: GroupRole,
    val joinedAt: Long
)

@Serializable
data class Group(
    val id: String,
    val name: String,
    val creator: IdentityPublicKey,
    val members: List<GroupMember> = emptyList(),
    val createdAt: Long,
    val updatedAt: Long
)
