//! Message, conversation, group and receipt types (wire + stored).

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A message id (UUID v7, time-ordered).
pub type MessageId = Uuid;

/// A conversation id (UUID v7).
pub type ConversationId = Uuid;

/// Kind of a message.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MessageKind {
    /// Plain text.
    Text {
        /// Message text.
        text: String,
    },
    /// Image, with caption and media reference.
    Image {
        /// Caption, if any.
        caption: Option<String>,
        /// Media record id / BLAKE3 hash.
        media_id: String,
        /// MIME type.
        mime_type: String,
    },
    /// Video, with caption and media reference.
    Video {
        /// Caption, if any.
        caption: Option<String>,
        /// Media record id / BLAKE3 hash.
        media_id: String,
        /// Duration in seconds, if known.
        duration_secs: Option<u64>,
    },
    /// Voice note (Opus audio).
    Voice {
        /// Media record id / BLAKE3 hash.
        media_id: String,
        /// Duration in seconds.
        duration_secs: u64,
    },
    /// File attachment.
    File {
        /// Original file name.
        file_name: String,
        /// Media record id / BLAKE3 hash.
        media_id: String,
        /// Size in bytes.
        size_bytes: u64,
    },
    /// GIF (an animated image; stored as a media reference).
    Gif {
        /// Media record id / BLAKE3 hash.
        media_id: String,
    },
    /// Sticker (a small image; stored as a media reference).
    Sticker {
        /// Sticker pack id, if any.
        pack_id: Option<String>,
        /// Media record id / BLAKE3 hash.
        media_id: String,
    },
}

/// Delivery status of an outgoing message.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryStatus {
    /// Queued locally, peer not yet reachable.
    Queued,
    /// Sent over P2P.
    Sent,
    /// Peer confirmed receipt.
    Delivered,
    /// Peer confirmed reading.
    Read,
    /// Sending failed (will be retried from the queue).
    Failed,
}

/// A message.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Message {
    /// Message id.
    pub id: MessageId,
    /// Conversation this belongs to.
    pub conversation_id: ConversationId,
    /// Sender peer id (fingerprint hex).
    pub sender_id: String,
    /// Message content.
    pub kind: MessageKind,
    /// Id of the message this replies to, if any.
    pub reply_to: Option<MessageId>,
    /// Reactions: list of (peer id, emoji).
    pub reactions: Vec<(String, String)>,
    /// Unix millis when sent.
    pub sent_millis: u64,
    /// Delivery status (for outgoing messages).
    pub status: DeliveryStatus,
}

impl Message {
    /// Create a text message.
    #[must_use]
    pub fn text(conversation_id: ConversationId, sender_id: String, text: String) -> Self {
        Self {
            id: Uuid::now_v7(),
            conversation_id,
            sender_id,
            kind: MessageKind::Text { text },
            reply_to: None,
            reactions: Vec::new(),
            sent_millis: crate::now_millis(),
            status: DeliveryStatus::Queued,
        }
    }

    /// Plain-text body, if this is a text message.
    #[must_use]
    pub fn text_body(&self) -> Option<&str> {
        match &self.kind {
            MessageKind::Text { text } => Some(text),
            _ => None,
        }
    }
}

/// Kind of conversation.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConversationKind {
    /// 1:1 direct message.
    Direct,
    /// Group chat.
    Group,
    /// Broadcast channel (only admins post).
    Channel,
}

/// A conversation.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Conversation {
    /// Conversation id.
    pub id: ConversationId,
    /// Kind.
    pub kind: ConversationKind,
    /// Display title.
    pub title: String,
    /// Member peer ids.
    pub members: Vec<String>,
    /// Unread count.
    pub unread_count: u32,
}

/// A group / channel.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Group {
    /// Group id.
    pub id: Uuid,
    /// Group name.
    pub name: String,
    /// Member peer ids.
    pub members: Vec<String>,
    /// Admin peer ids.
    pub admins: Vec<String>,
    /// Whether this is a broadcast channel.
    pub is_channel: bool,
}

/// A delivery / read receipt.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Receipt {
    /// Message id this receipt is for.
    pub message_id: MessageId,
    /// Peer that sent the receipt.
    pub peer_id: String,
    /// New status.
    pub status: DeliveryStatus,
    /// Unix millis when the receipt was created.
    pub created_millis: u64,
}

/// A typing indicator.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TypingIndicator {
    /// Conversation id.
    pub conversation_id: ConversationId,
    /// Peer that is typing.
    pub peer_id: String,
    /// Whether the peer is currently typing.
    pub typing: bool,
}
