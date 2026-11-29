//! Record types stored in the local database.
//!
//! These are the *stored* shapes. The messaging layer defines its own
//! wire types and converts to/from these records, so storage can evolve
//! without changing the protocol.

use serde::{Deserialize, Serialize};

/// A reaction to a message.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReactionRecord {
    /// Message id (UUID string) the reaction is on.
    pub message_id: String,
    /// Peer id that reacted.
    pub peer_id: String,
    /// Emoji (one grapheme cluster in practice; stored as given).
    pub emoji: String,
    /// Unix millis when the reaction was added.
    pub created_millis: u64,
}

/// A contact (a peer we know).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContactRecord {
    /// Peer fingerprint / endpoint id hex.
    pub peer_id: String,
    /// Display name (user-editable, unverified).
    pub display_name: String,
    /// Safety number, if verified out of band.
    pub safety_number: Option<String>,
    /// Whether the safety number has been verified.
    pub verified: bool,
    /// Unix millis of first contact.
    pub created_millis: u64,
}

/// A conversation (1:1, group or channel).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConversationRecord {
    /// Conversation id (UUID string).
    pub id: String,
    /// Kind: "direct", "group" or "channel".
    pub kind: String,
    /// Display title.
    pub title: String,
    /// Peer ids / member ids.
    pub members: Vec<String>,
    /// Unix millis of the last message.
    pub last_message_millis: u64,
    /// Number of unread messages.
    pub unread_count: u32,
    /// Whether the conversation is muted.
    pub muted: bool,
}

/// A stored message.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MessageRecord {
    /// Message id (UUID string).
    pub id: String,
    /// Conversation id.
    pub conversation_id: String,
    /// Sender peer id.
    pub sender_id: String,
    /// Message kind: "text", "image", "video", "voice", "file",
    /// "gif", "sticker", "reply", "system".
    pub kind: String,
    /// Plaintext body (for text / caption). Media messages store the
    /// caption here and the media reference in `media_id`.
    pub body: String,
    /// Id of the message this replies to, if any.
    pub reply_to: Option<String>,
    /// Media record id, if any.
    pub media_id: Option<String>,
    /// Unix millis when the message was sent.
    pub sent_millis: u64,
    /// Delivery status: "queued", "sent", "delivered", "read", "failed".
    pub status: String,
}

/// A group / channel.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GroupRecord {
    /// Group id (UUID string).
    pub id: String,
    /// Group name.
    pub name: String,
    /// Member peer ids.
    pub members: Vec<String>,
    /// Admin peer ids.
    pub admins: Vec<String>,
    /// Whether this is a broadcast channel (only admins post).
    pub is_channel: bool,
    /// Unix millis of creation.
    pub created_millis: u64,
}

/// A media item (file, image, video, voice note, GIF, sticker).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MediaRecord {
    /// Media id (UUID string, also the blob content hash in v1).
    pub id: String,
    /// Media kind: "image", "video", "voice", "file", "gif", "sticker".
    pub kind: String,
    /// Original file name, if any.
    pub file_name: Option<String>,
    /// MIME type, if known.
    pub mime_type: Option<String>,
    /// Size in bytes.
    pub size_bytes: u64,
    /// BLAKE3 hash of the (decrypted) bytes, hex.
    pub blake3_hex: String,
    /// Local path where the encrypted blob is stored, if downloaded.
    pub local_path: Option<String>,
}

/// App settings.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SettingsRecord {
    /// Display name for this identity.
    pub display_name: String,
    /// Whether to use the opt-in n0 relay for NAT traversal.
    pub use_n0_relay: bool,
    /// Whether to enable read receipts.
    pub read_receipts: bool,
    /// Whether to enable typing indicators.
    pub typing_indicators: bool,
    /// Maximum video quality: "720p", "1080p", "4k".
    pub max_video_quality: String,
}

impl Default for SettingsRecord {
    fn default() -> Self {
        Self {
            display_name: String::new(),
            use_n0_relay: false,
            read_receipts: true,
            typing_indicators: true,
            max_video_quality: "1080p".to_string(),
        }
    }
}
