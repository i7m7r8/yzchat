#![allow(clippy::result_large_err)]
// MessagingError wraps StoreError, which wraps redb::TransactionError
// (~160 bytes); boxing it would churn every messaging API for no benefit.
//! Messaging for yzchat.
//!
//! A message is a JSON envelope, encrypted with the Double Ratchet
//! session for its conversation (see `yzchat-crypto`), then sent as a
//! single P2P frame (see `yzchat-p2p`). There is no message server:
//! if the peer is offline, the message stays in the local offline
//! queue (persisted in `yzchat-store`) and is retried when the peer
//! is reachable again.
//!
//! Feature scope in v1:
//! - Text, replies, reactions, images/video, voice notes, files,
//!   GIFs and stickers — all as message kinds, with media referenced
//!   by BLAKE3 content hash and transferred peer-to-peer.
//! - 1:1 conversations, groups and broadcast channels. Groups in v1
//!   are small (fan-out to each member directly, with a shared group
//!   key distributed over each member's 1:1 ratchet — see
//!   `group.rs`); large Telegram-scale groups (thousands of members,
//!   with a server fan-out) are a known limitation — see README.md.
//! - Delivery / read receipts, typing indicators, offline queue.
//!
//! Message editing / deletion propagation and disappearing messages
//! are future work.

pub mod envelope;
pub mod group;
pub mod media;
pub mod queue;
pub mod session;
pub mod transfer;
pub mod types;

pub use envelope::{decrypt_envelope, encrypt_envelope, envelope_aad, Envelope, ReactionFrame};
pub use group::GroupSession;
pub use media::{
    decrypt_media_frame, derive_group_media_key, derive_media_key, encrypt_media_frame,
    media_frame_aad, MediaFrame, MediaKind, MediaReceiver, REPLAY_WINDOW,
};
pub use queue::OfflineQueue;
pub use session::{HandledFrame, MessagingSession};
pub use transfer::{chunk_media, reassemble_media, Chunk, FileTransfer, Reassembler, CHUNK_SIZE};
pub use types::{
    Conversation, ConversationKind, DeliveryStatus, Group, Message, MessageKind, Receipt,
    TypingIndicator,
};
pub use yzchat_crypto::noise::{
    EstablishedSession, InitiatorSessionHandshake, SessionHandshakeMessage1,
    SessionHandshakeMessage2, SESSION_PROLOGUE,
};
pub use yzchat_p2p::HandshakeFrame;

/// Errors returned by this crate.
#[derive(Debug, thiserror::Error)]
pub enum MessagingError {
    /// The envelope or message was malformed.
    #[error("invalid message: {0}")]
    Invalid(String),
    /// Crypto failed (decryption / verification).
    #[error("crypto error: {0}")]
    Crypto(#[from] yzchat_crypto::CryptoError),
    /// Storage failed.
    #[error("store error: {0}")]
    Store(#[from] yzchat_store::StoreError),
    /// Transport failed.
    #[error("transport error: {0}")]
    Transport(#[from] yzchat_p2p::P2pError),
    /// JSON failed.
    #[error("serialisation error: {0}")]
    Serde(#[from] serde_json::Error),
}

/// Result type for this crate.
pub type Result<T> = std::result::Result<T, MessagingError>;

/// Current Unix time in milliseconds.
#[must_use]
pub fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
