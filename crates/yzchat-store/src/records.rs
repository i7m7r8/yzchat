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

/// A reaction we applied locally but have not yet confirmed the
/// peer received: the retry queue for reaction delivery. One row
/// per (message, emoji) — toggling the same reaction again
/// supersedes the pending row (the `added` flag flips) instead of
/// queueing a second delivery. `attempts` counts failed sends;
/// `next_retry_millis` is when the retry driver may try again
/// (0 = due now); `last_error` is the most recent failure, for
/// honest surfacing. A row whose `attempts` reached the app's
/// retry budget is failed, never retried again, and surfaced in
/// the UI as "reaction not delivered" instead of silently
/// pretending the peer saw it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingReactionRecord {
    /// Message id (UUID string) the reaction is on.
    pub message_id: String,
    /// Conversation id (UUID string) the message belongs to.
    pub conversation_id: String,
    /// Peer id the reaction must be delivered to.
    pub peer_id: String,
    /// Emoji reaction.
    pub emoji: String,
    /// `true` = add the reaction, `false` = remove it.
    pub added: bool,
    /// Failed send attempts so far.
    pub attempts: u32,
    /// Unix millis of the next retry (0 = due immediately).
    pub next_retry_millis: u64,
    /// Unix millis when the row was created.
    pub created_millis: u64,
    /// Most recent send failure, if any.
    pub last_error: Option<String>,
}

/// One member's undelivered copy of a group text message: the
/// fan-out queue that makes group messaging solid for members who
/// had no dialable address, or whose dial failed, when the message
/// was sent. The plaintext is stored (encrypted, like every other
/// value in the store) and re-encrypted under the group's current
/// key at retry time, so a key rotation between send and retry
/// cannot deliver a message the member cannot decrypt. A row is
/// dropped when the group no longer exists, the member left, or
/// the retry budget is spent.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingGroupDeliveryRecord {
    /// Group id (UUID string).
    pub group_id: String,
    /// Message id (UUID string) of the sender's stored copy.
    pub message_id: String,
    /// Member peer id the copy must be delivered to.
    pub member_id: String,
    /// Plaintext of the group text message.
    pub text: String,
    /// Failed send attempts so far.
    pub attempts: u32,
    /// Unix millis of the next retry (0 = due immediately).
    pub next_retry_millis: u64,
    /// Unix millis when the row was created.
    pub created_millis: u64,
    /// Most recent send failure, if any.
    pub last_error: Option<String>,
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
    /// Whether the peer is blocked: incoming frames from a blocked
    /// peer are dropped and the contact is shown as blocked.
    /// `#[serde(default)]` so contacts stored before blocking
    /// existed still deserialize (as unblocked).
    #[serde(default)]
    pub blocked: bool,
    /// The peer's push endpoint, compact encoding
    /// (`yzpush1;up=…` / `yzpush1;fcm=…`, see `yzchat-push`),
    /// learned from their invite or DHT record. `None` means the
    /// peer published no push endpoint, so they can only be
    /// reached over P2P directly. `#[serde(default)]` so contacts
    /// stored before push existed still deserialize (as no
    /// endpoint).
    #[serde(default)]
    pub push_endpoint: Option<String>,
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
#[allow(clippy::struct_excessive_bools)]
// The booleans are independent user settings, not a state machine;
// an enum per toggle would be noise.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SettingsRecord {
    /// Display name for this identity.
    pub display_name: String,
    /// Whether to use the opt-in n0 relay for NAT traversal.
    pub use_n0_relay: bool,
    /// TURN server URL for WebRTC relay (empty = none configured).
    /// TURN credentials live here, in the encrypted store — never
    /// in the plaintext `app-settings.json`.
    #[serde(default)]
    pub turn_url: String,
    /// TURN username (empty = none configured).
    #[serde(default)]
    pub turn_username: String,
    /// TURN credential / password (empty = none configured).
    #[serde(default)]
    pub turn_credential: String,
    /// Force relay-only ICE candidates when a TURN server is set.
    #[serde(default)]
    pub turn_relay_only: bool,
    /// Whether to enable read receipts.
    pub read_receipts: bool,
    /// Whether to enable typing indicators.
    pub typing_indicators: bool,
    /// Maximum video quality: "720p", "1080p", "4k", "4k60".
    pub max_video_quality: String,
}

impl Default for SettingsRecord {
    fn default() -> Self {
        Self {
            display_name: String::new(),
            use_n0_relay: false,
            turn_url: String::new(),
            turn_username: String::new(),
            turn_credential: String::new(),
            turn_relay_only: false,
            read_receipts: true,
            typing_indicators: true,
            max_video_quality: "1080p".to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_record_parses_without_turn_fields() {
        // Records written before TURN settings existed have no
        // turn_* fields; they must still parse, with TURN off.
        let old = serde_json::json!({
            "display_name": "Ada",
            "use_n0_relay": false,
            "read_receipts": true,
            "typing_indicators": true,
            "max_video_quality": "1080p",
        });
        let settings: SettingsRecord = serde_json::from_value(old).unwrap();
        assert_eq!(settings.display_name, "Ada");
        assert_eq!(settings.turn_url, "");
        assert_eq!(settings.turn_username, "");
        assert_eq!(settings.turn_credential, "");
        assert!(!settings.turn_relay_only);
        // And a record with TURN configured round-trips.
        let settings = SettingsRecord {
            turn_url: "turn:turn.example.org:3478".to_string(),
            turn_username: "ada".to_string(),
            turn_credential: "secret".to_string(),
            turn_relay_only: true,
            ..SettingsRecord::default()
        };
        let back: SettingsRecord =
            serde_json::from_value(serde_json::to_value(&settings).unwrap()).unwrap();
        assert_eq!(back, settings);
    }
}
