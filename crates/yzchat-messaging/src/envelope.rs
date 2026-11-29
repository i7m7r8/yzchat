//! Wire envelopes: a message, encrypted with a session key.
//!
//! Envelope layout (JSON, then AEAD-encrypted):
//! ```json
//! {
//!   "version": 1,
//!   "sender": "<fingerprint hex>",
//!   "conversation_id": "<uuid>",
//!   "message": { ... },
//!   "receipt": null,
//!   "typing": null
//! }
//! ```
//! The encrypted bytes are the P2P frame payload. In v1 the session
//! key is the Double Ratchet message key for that conversation;
//! `encrypt_envelope` / `decrypt_envelope` take the key explicitly so
//! the ratchet session management in `session.rs` stays testable.
//!
//! Wire format of `encrypt_envelope` output:
//! ```text
//! conversation_id (16 bytes) || sender_len u32 BE || sender bytes
//!     || AEAD ciphertext (nonce || ciphertext || tag)
//! ```
//! The conversation id and sender travel as a plaintext header so a
//! relay (or a receiver that has not decrypted yet) can route and
//! demultiplex without the key. The same header is bound into the
//! AEAD as associated data, so a header that does not match the
//! encrypted body fails authentication:
//! `AAD = b"yzchat envelope v1" || conversation_id || sender`.

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use yzchat_crypto::aead::{decrypt, derive_key, encrypt};

use crate::types::{Message, Receipt, TypingIndicator};
use crate::{MessagingError, Result};

/// Fixed AAD prefix for envelopes.
const ENVELOPE_AAD_PREFIX: &[u8] = b"yzchat envelope v1";

/// Build the AAD for an envelope: the fixed prefix, then the
/// conversation id bytes, then the sender bytes.
#[must_use]
pub fn envelope_aad(conversation_id: Uuid, sender: &str) -> Vec<u8> {
    let mut aad = ENVELOPE_AAD_PREFIX.to_vec();
    aad.extend_from_slice(conversation_id.as_bytes());
    aad.extend_from_slice(sender.as_bytes());
    aad
}

/// A reaction to a message, sent to the peer so reactions are
/// shared, not local-only. Carried in [`Envelope::reaction`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReactionFrame {
    /// Id of the message being reacted to.
    pub message_id: Uuid,
    /// The emoji reaction.
    pub emoji: String,
    /// `true` = add the reaction, `false` = remove it.
    pub added: bool,
}

/// A wire envelope (before encryption).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Envelope {
    /// Envelope version (currently 1).
    pub version: u32,
    /// Sender fingerprint hex.
    pub sender: String,
    /// Conversation id.
    pub conversation_id: Uuid,
    /// Message, if this envelope carries one.
    pub message: Option<Message>,
    /// Receipt, if this envelope carries one.
    pub receipt: Option<Receipt>,
    /// Typing indicator, if this envelope carries one.
    pub typing: Option<TypingIndicator>,
    /// Reaction, if this envelope carries one. `#[serde(default)]`
    /// so envelopes written before reactions existed still parse.
    #[serde(default)]
    pub reaction: Option<ReactionFrame>,
}

impl Envelope {
    /// Create an envelope carrying a message.
    #[must_use]
    pub fn for_message(sender: String, message: Message) -> Self {
        Self {
            version: 1,
            sender,
            conversation_id: message.conversation_id,
            message: Some(message),
            receipt: None,
            typing: None,
            reaction: None,
        }
    }

    /// Create an envelope carrying a receipt.
    #[must_use]
    pub fn for_receipt(sender: String, conversation_id: Uuid, receipt: Receipt) -> Self {
        Self {
            version: 1,
            sender,
            conversation_id,
            message: None,
            receipt: Some(receipt),
            typing: None,
            reaction: None,
        }
    }

    /// Create an envelope carrying a reaction to a message.
    #[must_use]
    pub fn for_reaction(sender: String, conversation_id: Uuid, reaction: ReactionFrame) -> Self {
        Self {
            version: 1,
            sender,
            conversation_id,
            message: None,
            receipt: None,
            typing: None,
            reaction: Some(reaction),
        }
    }
}

/// Encrypt an envelope with a 32-byte session key.
///
/// The output starts with the plaintext conversation header
/// (conversation id + sender), followed by the AEAD ciphertext.
/// The AAD is `b"yzchat envelope v1" || conversation_id || sender`,
/// so the header is authenticated: changing it breaks decryption.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn encrypt_envelope(session_key: &[u8; 32], envelope: &Envelope) -> Result<Vec<u8>> {
    let json = serde_json::to_vec(envelope)?;
    let aad = envelope_aad(envelope.conversation_id, &envelope.sender);
    let ciphertext = encrypt(session_key, &json, &aad).map_err(MessagingError::Crypto)?;
    let sender_bytes = envelope.sender.as_bytes();
    let mut out = Vec::with_capacity(20 + sender_bytes.len() + ciphertext.len());
    out.extend_from_slice(envelope.conversation_id.as_bytes());
    out.extend_from_slice(
        &u32::try_from(sender_bytes.len())
            .map_err(|_| MessagingError::Invalid("sender id too long".into()))?
            .to_be_bytes(),
    );
    out.extend_from_slice(sender_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt an envelope with a 32-byte session key.
///
/// The plaintext header is read first and used as AAD; the decrypted
/// body must agree with the header, or decryption fails.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn decrypt_envelope(session_key: &[u8; 32], ciphertext: &[u8]) -> Result<Envelope> {
    if ciphertext.len() < 20 {
        return Err(MessagingError::Invalid(
            "envelope too short for conversation header".into(),
        ));
    }
    let conversation_id = Uuid::from_slice(&ciphertext[..16])
        .map_err(|e| MessagingError::Invalid(format!("bad conversation id in header: {e}")))?;
    let sender_len = u32::from_be_bytes(
        ciphertext[16..20]
            .try_into()
            .map_err(|_| MessagingError::Invalid("bad sender length in header".into()))?,
    ) as usize;
    if ciphertext.len() < 20 + sender_len {
        return Err(MessagingError::Invalid(
            "envelope too short for sender in header".into(),
        ));
    }
    let sender = std::str::from_utf8(&ciphertext[20..20 + sender_len])
        .map_err(|e| MessagingError::Invalid(format!("bad sender in header: {e}")))?;
    let aad = envelope_aad(conversation_id, sender);
    let json = decrypt(session_key, &ciphertext[20 + sender_len..], &aad)
        .map_err(MessagingError::Crypto)?;
    let envelope: Envelope = serde_json::from_slice(&json)?;
    if envelope.conversation_id != conversation_id || envelope.sender != sender {
        return Err(MessagingError::Invalid(
            "envelope body does not match its plaintext header".into(),
        ));
    }
    Ok(envelope)
}

/// Derive a per-conversation session key from a shared secret.
/// v1: `HKDF(shared_secret`, info = conversation id). The Double Ratchet
/// in `yzchat-crypto` replaces this once session management lands in
/// `session.rs` — the ratchet path there is now the primary one and
/// this helper remains for tests and migration.
#[must_use]
pub fn session_key_for(shared_secret: &[u8; 32], conversation_id: Uuid) -> [u8; 32] {
    let mut info = b"yzchat envelope session v1".to_vec();
    info.extend_from_slice(conversation_id.as_bytes());
    derive_key(shared_secret, b"", &info)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ConversationId, MessageKind};

    fn test_envelope() -> Envelope {
        let message = Message {
            id: Uuid::now_v7(),
            conversation_id: ConversationId::now_v7(),
            sender_id: "peer-a".into(),
            kind: MessageKind::Text {
                text: "hello".into(),
            },
            reply_to: None,
            reactions: Vec::new(),
            sent_millis: 1,
            status: crate::types::DeliveryStatus::Sent,
        };
        Envelope::for_message("peer-a".into(), message)
    }

    #[test]
    fn envelope_round_trip() {
        let key = [9u8; 32];
        let envelope = test_envelope();
        let ct = encrypt_envelope(&key, &envelope).unwrap();
        let back = decrypt_envelope(&key, &ct).unwrap();
        assert_eq!(back.message.unwrap(), envelope.message.unwrap());
        // The plaintext header carries the conversation id and sender.
        assert_eq!(&ct[..16], envelope.conversation_id.as_bytes());
        assert_eq!(
            envelope_aad(envelope.conversation_id, &envelope.sender).len(),
            18 + 16 + 6
        );
    }

    #[test]
    fn envelope_header_tamper_fails() {
        let key = [9u8; 32];
        let envelope = test_envelope();
        let mut ct = encrypt_envelope(&key, &envelope).unwrap();
        // Flip a byte in the conversation id header: AAD no longer matches.
        ct[0] ^= 1;
        assert!(decrypt_envelope(&key, &ct).is_err());
        // Flip a byte in the sender header: same result.
        let mut ct = encrypt_envelope(&key, &envelope).unwrap();
        ct[20] ^= 1;
        assert!(decrypt_envelope(&key, &ct).is_err());
        // A wrong key fails as well.
        assert!(decrypt_envelope(&[8u8; 32], &encrypt_envelope(&key, &envelope).unwrap()).is_err());
    }

    #[test]
    fn envelope_aad_binds_conversation_and_sender() {
        let a = envelope_aad(Uuid::now_v7(), "peer-a");
        let b = envelope_aad(Uuid::now_v7(), "peer-a");
        assert_ne!(a, b, "different conversations must give different AAD");
        let conv = Uuid::now_v7();
        assert_ne!(
            envelope_aad(conv, "peer-a"),
            envelope_aad(conv, "peer-b"),
            "different senders must give different AAD"
        );
    }

    #[test]
    fn reaction_envelope_round_trip_and_old_envelopes_parse() {
        let key = [9u8; 32];
        let conversation_id = ConversationId::now_v7();
        let message_id = Uuid::now_v7();
        let envelope = Envelope::for_reaction(
            "peer-a".into(),
            conversation_id,
            ReactionFrame {
                message_id,
                emoji: "❤️".to_string(),
                added: true,
            },
        );
        let ct = encrypt_envelope(&key, &envelope).unwrap();
        let back = decrypt_envelope(&key, &ct).unwrap();
        let reaction = back.reaction.unwrap();
        assert_eq!(reaction.message_id, message_id);
        assert_eq!(reaction.emoji, "❤️");
        assert!(reaction.added);
        assert!(back.message.is_none());
        // Envelopes written before reactions existed (no
        // `reaction` field) still parse, with `None`.
        let old = serde_json::json!({
            "version": 1,
            "sender": "peer-a",
            "conversation_id": conversation_id,
            "message": null,
            "receipt": null,
            "typing": null,
        });
        let parsed: Envelope = serde_json::from_value(old).unwrap();
        assert!(parsed.reaction.is_none());
    }
}
