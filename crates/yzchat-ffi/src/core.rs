//! Core domain layer for yzchat: identity, pre-keys, PQXDH
//! sessions, contacts, conversations, messages, groups, outbox and
//! encrypted persistence.
//!
//! This layer is transport-agnostic. Sending produces envelope bytes
//! queued in the outbox; the FFI layer flushes them over the P2P
//! transport when the peer is connected (in FIFO order per peer, so
//! group key distribution always lands before the group messages
//! that need it). Receiving takes envelope bytes from any source
//! (P2P event or manual `receive_message` call).
//!
//! Persistence: the whole store is one JSON document encrypted with
//! ChaCha20-Poly1305 under a 32-byte store key. Secret keys (identity,
//! pre-keys, ratchet states, group sender keys, node key) exist only
//! inside that encrypted document.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use yzchat_crypto::hybrid_kem::HybridKemKeypair;
use yzchat_crypto::hybrid_sign::{HybridSign, HybridSignKeypair, HybridSignature};
use yzchat_crypto::ratchet::{DoubleRatchet, RatchetMessage, RatchetState};
use yzchat_crypto::types::{IdentityPublicKey, KeyBundle};
use yzchat_crypto::{sizes, CryptoError};

use crate::pqxdh;

/// Errors from the core layer. Converted to the UDL `CoreError` at
/// the FFI boundary.
#[derive(Error, Debug)]
pub enum Error {
    #[error("core store is not initialized")]
    NotInitialized,
    #[error("core store is already initialized")]
    AlreadyInitialized,
    #[error("storage error: {0}")]
    Storage(String),
    #[error("identity not found")]
    IdentityNotFound,
    #[error("contact not found")]
    ContactNotFound,
    #[error("conversation not found")]
    ConversationNotFound,
    #[error("group not found")]
    GroupNotFound,
    #[error("no PQXDH session established with this peer")]
    SessionNotEstablished,
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("invalid key bundle: {0}")]
    InvalidBundle(String),
    #[error("invalid message: {0}")]
    InvalidMessage(String),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("transport error: {0}")]
    Transport(String),
}

pub type Result<T> = std::result::Result<T, Error>;

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Message kind, mirroring the UDL `MessageType`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MessageType {
    Text,
    Image,
    Video,
    File,
    Voice,
    Call,
    GroupMessage,
}

/// Delivery status, mirroring the UDL `MessageStatus`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MessageStatus {
    Sending,
    Sent,
    Delivered,
    Read,
    Failed,
}

impl MessageStatus {
    /// Monotonic rank so receipts never regress a status.
    const fn rank(self) -> u8 {
        match self {
            Self::Failed => 0,
            Self::Sending => 1,
            Self::Sent => 2,
            Self::Delivered => 3,
            Self::Read => 4,
        }
    }
}

/// Group role, mirroring the UDL `GroupRole`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupRole {
    Owner,
    Admin,
    Member,
}

/// Peer capabilities, mirroring the UDL record. The bool fields
/// are the UDL record shape, not a state machine.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PeerCapabilities {
    pub supports_voice: bool,
    pub supports_video: bool,
    pub supports_screen_share: bool,
    pub supports_file_transfer: bool,
    pub supports_groups: bool,
    pub max_video_resolution: String,
    pub supported_codecs: Vec<String>,
}

impl Default for PeerCapabilities {
    fn default() -> Self {
        Self {
            supports_voice: true,
            supports_video: true,
            supports_screen_share: true,
            supports_file_transfer: true,
            supports_groups: true,
            max_video_resolution: "1920x1080".into(),
            supported_codecs: vec!["opus".into(), "av1".into()],
        }
    }
}

/// A stored chat message (pairwise or group; group messages use the
/// group id as `conversation_id`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredMessage {
    pub id: String,
    pub conversation_id: String,
    /// Sender identity public key bytes.
    pub sender: Vec<u8>,
    pub content: String,
    pub message_type: MessageType,
    pub timestamp: i64,
    pub is_read: bool,
    pub is_delivered: bool,
    pub status: MessageStatus,
    pub attachments: Option<Vec<String>>,
    pub ratchet_header: Option<yzchat_crypto::ratchet::RatchetHeader>,
}

/// A stored contact.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredContact {
    /// Identity public key bytes.
    pub identity: Vec<u8>,
    pub alias: String,
    /// iroh endpoint id, when known.
    pub node_id: Option<Vec<u8>>,
    pub last_seen: Option<i64>,
    pub capabilities: PeerCapabilities,
}

/// A stored pairwise conversation.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredConversation {
    pub id: String,
    /// Peer identity public key bytes.
    pub peer_identity: Vec<u8>,
    pub unread_count: u32,
    pub updated_at: i64,
}

/// A stored group member.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredGroupMember {
    pub identity: Vec<u8>,
    pub alias: String,
    pub role: GroupRole,
    pub joined_at: i64,
}

/// Sender-key chain state for one group member (ours or theirs).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SenderKeyState {
    pub chain_key: [u8; 32],
    /// Next message counter to send (ours) or expect (theirs).
    pub counter: u32,
    pub epoch: u64,
    /// Skipped message keys for out-of-order group messages
    /// (counter, key). Only populated for other members' keys.
    #[serde(default)]
    pub skipped: Vec<(u32, [u8; 32])>,
}

/// A stored group with sender-key state.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredGroup {
    pub id: String,
    pub name: String,
    pub creator: Vec<u8>,
    pub members: Vec<StoredGroupMember>,
    pub created_at: i64,
    pub updated_at: i64,
    /// Our sender key for this group.
    pub my_sender_key: SenderKeyState,
    /// Received sender keys, keyed by member identity hex.
    pub member_sender_keys: HashMap<String, SenderKeyState>,
    /// Members we still owe a sender-key distribution (no session
    /// yet when the group was created/rotated).
    #[serde(default)]
    pub pending_key_distribution: Vec<Vec<u8>>,
}

/// One queued outgoing envelope.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OutboxEntry {
    pub id: String,
    /// Recipient identity public key bytes.
    pub peer_identity: Vec<u8>,
    /// Message this envelope carries, for status updates on flush.
    pub message_id: Option<String>,
    pub envelope: Vec<u8>,
}

/// Events the FFI layer forwards to the message callback.
#[derive(Clone, Debug)]
pub enum CoreEvent {
    MessageReceived(StoredMessage),
    ConversationUpdated(String),
    MessageStatusChanged {
        conversation_id: String,
        message_id: String,
        status: MessageStatus,
    },
    GroupUpdated(String),
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredSignedPreKey {
    key_id: u32,
    keypair: HybridKemKeypair,
    signature: HybridSignature,
    created_at: i64,
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredOneTimePreKey {
    key_id: u32,
    keypair: HybridKemKeypair,
    signature: HybridSignature,
    published: bool,
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredSession {
    peer_identity: Vec<u8>,
    ratchet: RatchetState,
    /// PQXDH initial message to prepend to the first sent message.
    pending_initial: Option<Vec<u8>>,
}

const STORE_VERSION: u32 = 1;
const STORE_MAGIC: &[u8] = b"YZCHAT-STORE-1\n";
const STORE_AAD: &[u8] = b"yzchat-store-v1";
const SIGNED_PREKEY_ROTATE_MS: i64 = 7 * 24 * 60 * 60 * 1000;
const ONE_TIME_PREKEY_TARGET: usize = 20;
const BUNDLE_ONE_TIME_PREKEYS: usize = 10;
const MAX_PROCESSED_INITIAL_HASHES: usize = 100;
const MAX_GROUP_SKIP: u32 = 1000;

/// The encrypted-at-rest core store. All domain state lives here;
/// mutate through the methods, then persist with [`Store::save`].
#[derive(Serialize, Deserialize)]
pub struct Store {
    version: u32,
    identity: HybridSignKeypair,
    signed_prekey: StoredSignedPreKey,
    previous_signed_prekey: Option<StoredSignedPreKey>,
    one_time_prekeys: Vec<StoredOneTimePreKey>,
    next_prekey_id: u32,
    node_secret_key: [u8; 32],
    contacts: Vec<StoredContact>,
    sessions: Vec<StoredSession>,
    conversations: Vec<StoredConversation>,
    messages: Vec<StoredMessage>,
    groups: Vec<StoredGroup>,
    outbox: Vec<OutboxEntry>,
    /// SHA-256 hex of processed PQXDH initial messages (replay guard).
    #[serde(default)]
    processed_initial_hashes: Vec<String>,
}

impl Store {
    /// Create a fresh store with a new identity, signed pre-key,
    /// one-time pre-keys and the given node secret key.
    ///
    /// # Errors
    /// Returns a crypto error if key generation fails.
    pub fn new_fresh(node_secret_key: [u8; 32]) -> Result<Self> {
        let identity = HybridSign::generate()?;
        let mut store = Self {
            version: STORE_VERSION,
            identity,
            // Placeholder replaced immediately below; key_id 0 is
            // never published because generate_signed_prekey runs
            // before the store is returned.
            signed_prekey: StoredSignedPreKey {
                key_id: 0,
                keypair: yzchat_crypto::hybrid_kem::HybridKem::generate()?,
                signature: HybridSignature {
                    mldsa_sig: Vec::new(),
                    ed25519_sig: Vec::new(),
                },
                created_at: 0,
            },
            previous_signed_prekey: None,
            one_time_prekeys: Vec::new(),
            next_prekey_id: 1,
            node_secret_key,
            contacts: Vec::new(),
            sessions: Vec::new(),
            conversations: Vec::new(),
            messages: Vec::new(),
            groups: Vec::new(),
            outbox: Vec::new(),
            processed_initial_hashes: Vec::new(),
        };
        store.rotate_signed_prekey()?;
        store.top_up_one_time_prekeys()?;
        Ok(store)
    }

    /// Our identity public key bytes.
    #[must_use]
    pub fn identity_public_key(&self) -> Vec<u8> {
        self.identity.verify_key_bytes()
    }

    /// The persisted iroh node secret key.
    #[must_use]
    pub const fn node_secret_key(&self) -> [u8; 32] {
        self.node_secret_key
    }

    /// Replace the node secret key (node identity import).
    pub const fn set_node_secret_key(&mut self, key: [u8; 32]) {
        self.node_secret_key = key;
    }

    fn alloc_prekey_id(&mut self) -> u32 {
        let id = self.next_prekey_id;
        self.next_prekey_id = self.next_prekey_id.wrapping_add(1).max(1);
        id
    }

    fn rotate_signed_prekey(&mut self) -> Result<()> {
        let key_id = self.alloc_prekey_id();
        let keypair = yzchat_crypto::hybrid_kem::HybridKem::generate()?;
        let signed = pqxdh::sign_pre_key(&self.identity, key_id, &keypair, now_millis())?;
        let previous = std::mem::replace(
            &mut self.signed_prekey,
            StoredSignedPreKey {
                key_id,
                keypair,
                signature: signed.signature,
                created_at: now_millis(),
            },
        );
        // Keep the previous signed pre-key so in-flight initial
        // messages still resolve; the placeholder from new_fresh
        // (key_id 0, empty signature) is discarded.
        if previous.key_id != 0 {
            self.previous_signed_prekey = Some(previous);
        }
        Ok(())
    }

    fn top_up_one_time_prekeys(&mut self) -> Result<()> {
        while self.one_time_prekeys.len() < ONE_TIME_PREKEY_TARGET {
            let key_id = self.alloc_prekey_id();
            let keypair = yzchat_crypto::hybrid_kem::HybridKem::generate()?;
            let signed =
                pqxdh::sign_one_time_pre_key(&self.identity, key_id, &keypair, now_millis())?;
            self.one_time_prekeys.push(StoredOneTimePreKey {
                key_id,
                keypair,
                signature: signed.signature,
                published: false,
            });
        }
        Ok(())
    }

    /// Maintenance run on load: rotate the signed pre-key when it is
    /// older than a week and top up one-time pre-keys.
    ///
    /// # Errors
    /// Returns a crypto error if key generation fails.
    pub fn maintain_prekeys(&mut self) -> Result<()> {
        if now_millis() - self.signed_prekey.created_at > SIGNED_PREKEY_ROTATE_MS {
            self.rotate_signed_prekey()?;
        }
        self.top_up_one_time_prekeys()
    }

    /// Build a public key bundle for peers to start sessions with
    /// us. Included one-time pre-keys are marked published so the
    /// next bundle hands out fresh ones.
    ///
    /// # Errors
    /// Returns a crypto error if pre-key top-up fails.
    pub fn create_key_bundle(&mut self) -> Result<KeyBundle> {
        self.top_up_one_time_prekeys()?;
        let mut one_time_pre_keys = Vec::new();
        for opk in &mut self.one_time_prekeys {
            if one_time_pre_keys.len() >= BUNDLE_ONE_TIME_PREKEYS {
                break;
            }
            if !opk.published {
                opk.published = true;
                one_time_pre_keys.push(yzchat_crypto::types::PreKey {
                    key_id: opk.key_id,
                    public_key: yzchat_crypto::types::EncryptionPublicKey(
                        opk.keypair.public_key_bytes(),
                    ),
                    signature: opk.signature.clone(),
                    timestamp: now_millis(),
                });
            }
        }
        Ok(KeyBundle {
            identity_key: IdentityPublicKey(self.identity_public_key()),
            signed_pre_key: yzchat_crypto::types::SignedPreKey {
                key_id: self.signed_prekey.key_id,
                public_key: yzchat_crypto::types::EncryptionPublicKey(
                    self.signed_prekey.keypair.public_key_bytes(),
                ),
                signature: self.signed_prekey.signature.clone(),
                timestamp: self.signed_prekey.created_at,
            },
            one_time_pre_keys,
            timestamp: now_millis(),
        })
    }

    // ----------------------------------------------------------------
    // Persistence
    // ----------------------------------------------------------------

    /// Encrypt and atomically write the store to `path`.
    ///
    /// # Errors
    /// Returns [`Error::Storage`] on serialization, encryption or
    /// I/O failure.
    pub fn save(&self, path: &Path, key: &[u8; 32]) -> Result<()> {
        let plaintext = serde_json::to_vec(self)
            .map_err(|e| Error::Storage(format!("store serialize: {e}")))?;
        let cipher = ChaCha20Poly1305::new_from_slice(key)
            .map_err(|_| Error::Storage("invalid store key".into()))?;
        let mut nonce_bytes = [0u8; sizes::CHACHA20POLY1305_NONCE];
        yzchat_crypto::random_bytes(&mut nonce_bytes);
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &plaintext,
                    aad: STORE_AAD,
                },
            )
            .map_err(|_| Error::Storage("store encryption failed".into()))?;

        let mut file_bytes =
            Vec::with_capacity(STORE_MAGIC.len() + nonce_bytes.len() + ciphertext.len());
        file_bytes.extend_from_slice(STORE_MAGIC);
        file_bytes.extend_from_slice(&nonce_bytes);
        file_bytes.extend_from_slice(&ciphertext);

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| Error::Storage(format!("create data dir: {e}")))?;
        }
        let tmp_path = path.with_extension("tmp");
        std::fs::write(&tmp_path, &file_bytes)
            .map_err(|e| Error::Storage(format!("write store: {e}")))?;
        restrict_permissions(&tmp_path);
        std::fs::rename(&tmp_path, path)
            .map_err(|e| Error::Storage(format!("rename store: {e}")))?;
        restrict_permissions(path);
        Ok(())
    }

    /// Load and decrypt the store at `path`. Returns `Ok(None)` when
    /// no store file exists yet.
    ///
    /// # Errors
    /// Returns [`Error::Storage`] if the file exists but cannot be
    /// read, decrypted (wrong key or corruption) or parsed. Fails
    /// closed: a corrupt store is never silently reset.
    pub fn load(path: &Path, key: &[u8; 32]) -> Result<Option<Self>> {
        let file_bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(Error::Storage(format!("read store: {e}"))),
        };
        let header_len = STORE_MAGIC.len() + sizes::CHACHA20POLY1305_NONCE;
        if file_bytes.len() < header_len || !file_bytes.starts_with(STORE_MAGIC) {
            return Err(Error::Storage("store file has bad header".into()));
        }
        let nonce = Nonce::from_slice(&file_bytes[STORE_MAGIC.len()..header_len]);
        let cipher = ChaCha20Poly1305::new_from_slice(key)
            .map_err(|_| Error::Storage("invalid store key".into()))?;
        let plaintext = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &file_bytes[header_len..],
                    aad: STORE_AAD,
                },
            )
            .map_err(|_| {
                Error::Storage("store decryption failed (wrong key or corrupt file)".into())
            })?;
        let store: Self = serde_json::from_slice(&plaintext)
            .map_err(|e| Error::Storage(format!("store parse: {e}")))?;
        if store.version != STORE_VERSION {
            return Err(Error::Storage(format!(
                "unsupported store version {}",
                store.version
            )));
        }
        Ok(Some(store))
    }
}

/// Restrict a file to owner read/write on Unix; no-op elsewhere
/// (Android app-private storage is already sandboxed).
fn restrict_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Path of the store file inside the app data directory.
#[must_use]
pub fn store_path(data_dir: &Path) -> PathBuf {
    data_dir.join("yzchat-store.bin")
}

/// Path of the store key file inside the app data directory.
#[must_use]
pub fn store_key_path(data_dir: &Path) -> PathBuf {
    data_dir.join("yzchat-store.key")
}

/// Load the store key from its key file, creating it (0600) on
/// first use.
///
/// # Errors
/// Returns [`Error::Storage`] on I/O failure or a malformed key file.
pub fn load_or_create_store_key(data_dir: &Path) -> Result<[u8; 32]> {
    let path = store_key_path(data_dir);
    match std::fs::read(&path) {
        Ok(bytes) => bytes
            .try_into()
            .map_err(|_| Error::Storage("store key file has wrong length".into())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(data_dir)
                .map_err(|e| Error::Storage(format!("create data dir: {e}")))?;
            let mut key = [0u8; 32];
            yzchat_crypto::random_bytes(&mut key);
            std::fs::write(&path, key)
                .map_err(|e| Error::Storage(format!("write store key: {e}")))?;
            restrict_permissions(&path);
            Ok(key)
        }
        Err(e) => Err(Error::Storage(format!("read store key: {e}"))),
    }
}

// --------------------------------------------------------------------
// Wire envelopes and inner payloads
// --------------------------------------------------------------------

const ENVELOPE_VERSION: u32 = 1;

/// Outer envelope carried by the transport. The pairwise variants
/// wrap a ratchet message; group messages use sender keys.
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Envelope {
    PqxdhInit {
        v: u32,
        from: Vec<u8>,
        initial_message: Vec<u8>,
        ratchet_message: RatchetMessage,
    },
    Msg {
        v: u32,
        from: Vec<u8>,
        ratchet_message: RatchetMessage,
    },
    GroupMsg {
        v: u32,
        group_id: String,
        sender: Vec<u8>,
        epoch: u64,
        counter: u32,
        ciphertext: Vec<u8>,
    },
}

/// Plaintext payload inside a pairwise ratchet message.
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum InnerPayload {
    Chat {
        id: String,
        content: String,
        message_type: MessageType,
        timestamp: i64,
        attachments: Option<Vec<String>>,
    },
    Receipt {
        message_id: String,
        status: MessageStatus,
    },
    GroupKey {
        group_id: String,
        group_name: String,
        creator: Vec<u8>,
        members: Vec<StoredGroupMember>,
        sender: Vec<u8>,
        epoch: u64,
        chain_key: [u8; 32],
        created_at: i64,
    },
}

/// Associated data binding a ratchet message to both identities.
fn session_ad(sender_identity: &[u8], recipient_identity: &[u8]) -> Vec<u8> {
    let mut ad = Vec::with_capacity(sender_identity.len() + recipient_identity.len());
    ad.extend_from_slice(sender_identity);
    ad.extend_from_slice(recipient_identity);
    ad
}

impl Store {
    // ----------------------------------------------------------------
    // Contacts and conversations
    // ----------------------------------------------------------------

    fn contact_mut(&mut self, identity: &[u8]) -> Option<&mut StoredContact> {
        self.contacts.iter_mut().find(|c| c.identity == identity)
    }

    /// Add or update a contact. Returns the stored contact.
    pub fn add_contact(
        &mut self,
        identity: Vec<u8>,
        alias: String,
        node_id: Option<Vec<u8>>,
        capabilities: PeerCapabilities,
    ) -> StoredContact {
        if let Some(existing) = self.contact_mut(&identity) {
            existing.alias = alias;
            if node_id.is_some() {
                existing.node_id = node_id;
            }
            existing.capabilities = capabilities;
            return existing.clone();
        }
        let contact = StoredContact {
            identity,
            alias,
            node_id,
            last_seen: None,
            capabilities,
        };
        self.contacts.push(contact.clone());
        contact
    }

    fn ensure_contact(&mut self, identity: &[u8], node_id: Option<&[u8]>) {
        if let Some(contact) = self.contact_mut(identity) {
            if let Some(node) = node_id {
                contact.node_id = Some(node.to_vec());
            }
            contact.last_seen = Some(now_millis());
        } else {
            self.contacts.push(StoredContact {
                identity: identity.to_vec(),
                alias: String::new(),
                node_id: node_id.map(<[u8]>::to_vec),
                last_seen: Some(now_millis()),
                capabilities: PeerCapabilities::default(),
            });
        }
    }

    /// Remove a contact. Sessions and conversations are kept; only
    /// the address-book entry goes.
    ///
    /// # Errors
    /// Returns [`Error::ContactNotFound`] when no such contact exists.
    pub fn remove_contact(&mut self, identity: &[u8]) -> Result<()> {
        let before = self.contacts.len();
        self.contacts.retain(|c| c.identity != identity);
        if self.contacts.len() == before {
            return Err(Error::ContactNotFound);
        }
        Ok(())
    }

    /// Look up a contact by identity key.
    #[must_use]
    pub fn get_contact(&self, identity: &[u8]) -> Option<StoredContact> {
        self.contacts
            .iter()
            .find(|c| c.identity == identity)
            .cloned()
    }

    /// All contacts.
    #[must_use]
    pub fn list_contacts(&self) -> Vec<StoredContact> {
        self.contacts.clone()
    }

    /// Record that a peer was seen (connect / message received),
    /// updating its node id and last-seen time when the contact is
    /// known. Unknown identities are ignored here; they become
    /// contacts when a session or message arrives.
    pub fn touch_contact_by_node(&mut self, node_id: &[u8]) {
        if let Some(contact) = self
            .contacts
            .iter_mut()
            .find(|c| c.node_id.as_deref() == Some(node_id))
        {
            contact.last_seen = Some(now_millis());
        }
    }

    fn ensure_conversation(&mut self, peer_identity: &[u8]) -> String {
        if let Some(conv) = self
            .conversations
            .iter()
            .find(|c| c.peer_identity == peer_identity)
        {
            return conv.id.clone();
        }
        let id = new_id();
        self.conversations.push(StoredConversation {
            id: id.clone(),
            peer_identity: peer_identity.to_vec(),
            unread_count: 0,
            updated_at: now_millis(),
        });
        id
    }

    /// Create (or return the existing) conversation with a peer
    /// identity key.
    ///
    /// # Errors
    /// Returns [`Error::InvalidBundle`] when `peer_identity` is not
    /// a well-formed identity public key.
    pub fn create_conversation(&mut self, peer_identity: &[u8]) -> Result<String> {
        if peer_identity.len() != sizes::HYBRID_SIGN_PUBLIC {
            return Err(Error::InvalidBundle(format!(
                "peer identity has {} bytes, expected {}",
                peer_identity.len(),
                sizes::HYBRID_SIGN_PUBLIC
            )));
        }
        self.ensure_contact(peer_identity, None);
        Ok(self.ensure_conversation(peer_identity))
    }

    /// Look up a conversation by id.
    #[must_use]
    pub fn get_conversation(&self, id: &str) -> Option<StoredConversation> {
        self.conversations.iter().find(|c| c.id == id).cloned()
    }

    /// All conversations, most recently updated first.
    #[must_use]
    pub fn list_conversations(&self) -> Vec<StoredConversation> {
        let mut convs = self.conversations.clone();
        convs.sort_by_key(|c| std::cmp::Reverse(c.updated_at));
        convs
    }

    /// Latest message in a conversation, if any.
    #[must_use]
    pub fn last_message(&self, conversation_id: &str) -> Option<StoredMessage> {
        self.messages
            .iter()
            .filter(|m| m.conversation_id == conversation_id)
            .max_by_key(|m| m.timestamp)
            .cloned()
    }

    /// Messages in a conversation (or group), oldest first, capped
    /// at `limit`, optionally only those before `before_id`.
    #[must_use]
    pub fn get_messages(
        &self,
        conversation_id: &str,
        limit: u32,
        before_id: Option<&str>,
    ) -> Vec<StoredMessage> {
        let mut msgs: Vec<StoredMessage> = self
            .messages
            .iter()
            .filter(|m| m.conversation_id == conversation_id)
            .cloned()
            .collect();
        msgs.sort_by_key(|m| m.timestamp);
        if let Some(before) = before_id {
            if let Some(pos) = msgs.iter().position(|m| m.id == before) {
                msgs.truncate(pos);
            }
        }
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        if msgs.len() > limit {
            msgs.drain(..msgs.len() - limit);
        }
        msgs
    }

    // ----------------------------------------------------------------
    // Sessions
    // ----------------------------------------------------------------

    fn session_mut(&mut self, peer_identity: &[u8]) -> Option<&mut StoredSession> {
        self.sessions
            .iter_mut()
            .find(|s| s.peer_identity == peer_identity)
    }

    /// Whether a PQXDH session exists with this peer.
    #[must_use]
    pub fn has_session(&self, peer_identity: &[u8]) -> bool {
        self.sessions
            .iter()
            .any(|s| s.peer_identity == peer_identity)
    }

    /// Establish a PQXDH session from a peer's key bundle and
    /// return the conversation id. Idempotent: when a session
    /// already exists the existing conversation is returned and the
    /// ratchet is left untouched. The initial message is queued in
    /// the session and prepended to the first sent message.
    ///
    /// # Errors
    /// Returns [`Error::InvalidBundle`] when the bundle identity
    /// does not match `peer_identity` or PQXDH initiation fails.
    pub fn establish_session(
        &mut self,
        peer_identity: &[u8],
        bundle: &KeyBundle,
    ) -> Result<String> {
        if bundle.identity_key.0 != peer_identity {
            return Err(Error::InvalidBundle(
                "bundle identity does not match peer identity".into(),
            ));
        }
        self.ensure_contact(peer_identity, None);
        let conversation_id = self.ensure_conversation(peer_identity);
        if self.has_session(peer_identity) {
            return Ok(conversation_id);
        }
        let (ratchet, initial_message) = pqxdh::initiate(&self.identity, bundle)?;
        self.sessions.push(StoredSession {
            peer_identity: peer_identity.to_vec(),
            ratchet,
            pending_initial: Some(initial_message),
        });
        // A new session unblocks any pending group key distribution
        // to this peer.
        self.flush_pending_group_keys(peer_identity);
        Ok(conversation_id)
    }

    /// Encrypt an inner payload to a peer over their session and
    /// queue the envelope in the outbox. Commits the ratchet state
    /// only on success.
    fn queue_pairwise_payload(
        &mut self,
        peer_identity: &[u8],
        payload: &InnerPayload,
        message_id: Option<String>,
    ) -> Result<()> {
        let our_identity = self.identity_public_key();
        let session = self
            .session_mut(peer_identity)
            .ok_or(Error::SessionNotEstablished)?;
        let plaintext = serde_json::to_vec(payload)
            .map_err(|e| Error::InvalidMessage(format!("payload encode: {e}")))?;
        let mut ratchet = session.ratchet.clone();
        let ratchet_message = DoubleRatchet::encrypt(
            &mut ratchet,
            &plaintext,
            &session_ad(&our_identity, peer_identity),
        )?;
        let envelope = match session.pending_initial.take() {
            Some(initial_message) => Envelope::PqxdhInit {
                v: ENVELOPE_VERSION,
                from: our_identity,
                initial_message,
                ratchet_message,
            },
            None => Envelope::Msg {
                v: ENVELOPE_VERSION,
                from: our_identity,
                ratchet_message,
            },
        };
        session.ratchet = ratchet;
        let envelope_bytes = serde_json::to_vec(&envelope)
            .map_err(|e| Error::InvalidMessage(format!("envelope encode: {e}")))?;
        self.outbox.push(OutboxEntry {
            id: new_id(),
            peer_identity: peer_identity.to_vec(),
            message_id,
            envelope: envelope_bytes,
        });
        Ok(())
    }

    // ----------------------------------------------------------------
    // Sending
    // ----------------------------------------------------------------

    /// Prepare an outgoing pairwise message: encrypt it over the
    /// session, store it as `Sending`, queue the envelope in the
    /// outbox. The FFI layer flushes the outbox over the transport.
    ///
    /// # Errors
    /// Returns [`Error::ConversationNotFound`] for an unknown
    /// conversation, [`Error::SessionNotEstablished`] when no PQXDH
    /// session exists with the peer, or a crypto error.
    pub fn prepare_send(
        &mut self,
        conversation_id: &str,
        message_id: Option<String>,
        content: String,
        message_type: MessageType,
        timestamp: Option<i64>,
        attachments: Option<Vec<String>>,
    ) -> Result<StoredMessage> {
        let peer_identity = self
            .conversations
            .iter()
            .find(|c| c.id == conversation_id)
            .map(|c| c.peer_identity.clone())
            .ok_or(Error::ConversationNotFound)?;
        let id = message_id.filter(|s| !s.is_empty()).unwrap_or_else(new_id);
        let timestamp = timestamp.filter(|t| *t > 0).unwrap_or_else(now_millis);
        let payload = InnerPayload::Chat {
            id: id.clone(),
            content: content.clone(),
            message_type,
            timestamp,
            attachments: attachments.clone(),
        };
        self.queue_pairwise_payload(&peer_identity, &payload, Some(id.clone()))?;
        let message = StoredMessage {
            id,
            conversation_id: conversation_id.to_string(),
            sender: self.identity_public_key(),
            content,
            message_type,
            timestamp,
            is_read: true,
            is_delivered: false,
            status: MessageStatus::Sending,
            attachments,
            ratchet_header: None,
        };
        self.messages.push(message.clone());
        if let Some(conv) = self
            .conversations
            .iter_mut()
            .find(|c| c.id == conversation_id)
        {
            conv.updated_at = timestamp;
        }
        Ok(message)
    }

    /// Mark a conversation read: clears the unread count and queues
    /// read receipts for incoming messages not yet read.
    ///
    /// # Errors
    /// Returns [`Error::ConversationNotFound`] for an unknown
    /// conversation.
    pub fn mark_read(&mut self, conversation_id: &str) -> Result<Vec<CoreEvent>> {
        let peer_identity = self
            .conversations
            .iter()
            .find(|c| c.id == conversation_id)
            .map(|c| c.peer_identity.clone())
            .ok_or(Error::ConversationNotFound)?;
        let mut receipt_ids = Vec::new();
        for message in &mut self.messages {
            if message.conversation_id == conversation_id
                && message.sender == peer_identity
                && !message.is_read
            {
                message.is_read = true;
                receipt_ids.push(message.id.clone());
            }
        }
        if let Some(conv) = self
            .conversations
            .iter_mut()
            .find(|c| c.id == conversation_id)
        {
            conv.unread_count = 0;
        }
        if self.has_session(&peer_identity) {
            for message_id in receipt_ids {
                let payload = InnerPayload::Receipt {
                    message_id,
                    status: MessageStatus::Read,
                };
                // Receipt failure must not fail mark_read; the
                // receipt is best-effort and the local read state
                // is already committed.
                let _ = self.queue_pairwise_payload(&peer_identity, &payload, None);
            }
        }
        Ok(vec![CoreEvent::ConversationUpdated(
            conversation_id.to_string(),
        )])
    }

    // ----------------------------------------------------------------
    // Outbox
    // ----------------------------------------------------------------

    /// All queued envelopes, in FIFO order.
    #[must_use]
    pub fn outbox_all(&self) -> Vec<OutboxEntry> {
        self.outbox.clone()
    }

    /// Confirm an outbox entry was handed to the transport: removes
    /// it and marks its message `Sent` once no entries remain for
    /// that message.
    pub fn confirm_outbox_sent(&mut self, entry_id: &str) -> Vec<CoreEvent> {
        let Some(pos) = self.outbox.iter().position(|e| e.id == entry_id) else {
            return Vec::new();
        };
        let entry = self.outbox.remove(pos);
        let Some(message_id) = entry.message_id else {
            return Vec::new();
        };
        if self
            .outbox
            .iter()
            .any(|e| e.message_id.as_deref() == Some(message_id.as_str()))
        {
            return Vec::new();
        }
        let mut events = Vec::new();
        if let Some(message) = self.messages.iter_mut().find(|m| m.id == message_id) {
            if message.status.rank() < MessageStatus::Sent.rank() {
                message.status = MessageStatus::Sent;
                events.push(CoreEvent::MessageStatusChanged {
                    conversation_id: message.conversation_id.clone(),
                    message_id,
                    status: MessageStatus::Sent,
                });
            }
        }
        events
    }
}

impl Store {
    // ----------------------------------------------------------------
    // Receiving
    // ----------------------------------------------------------------

    /// Process one incoming envelope from any source.
    /// `from_node_id` is the transport endpoint id when known, used
    /// to keep the contact's node id current.
    ///
    /// # Errors
    /// Returns [`Error::InvalidMessage`] for malformed, replayed or
    /// unauthenticated envelopes, [`Error::SessionNotEstablished`]
    /// for a pairwise message from a peer with no session, or a
    /// crypto error when decryption fails. On error the store is
    /// left unmodified for that envelope (ratchet state commits
    /// only after successful decryption).
    pub fn receive_envelope(
        &mut self,
        envelope_bytes: &[u8],
        from_node_id: Option<&[u8]>,
    ) -> Result<Vec<CoreEvent>> {
        let envelope: Envelope = serde_json::from_slice(envelope_bytes)
            .map_err(|e| Error::InvalidMessage(format!("envelope parse: {e}")))?;
        match envelope {
            Envelope::PqxdhInit {
                v,
                from,
                initial_message,
                ratchet_message,
            } => {
                check_envelope_version(v)?;
                self.receive_pqxdh_init(&from, &initial_message, &ratchet_message, from_node_id)
            }
            Envelope::Msg {
                v,
                from,
                ratchet_message,
            } => {
                check_envelope_version(v)?;
                self.receive_pairwise(&from, &ratchet_message, from_node_id)
            }
            Envelope::GroupMsg {
                v,
                group_id,
                sender,
                epoch,
                counter,
                ciphertext,
            } => {
                check_envelope_version(v)?;
                self.receive_group_message(&group_id, &sender, epoch, counter, &ciphertext)
            }
        }
    }

    fn receive_pqxdh_init(
        &mut self,
        from: &[u8],
        initial_message: &[u8],
        ratchet_message: &RatchetMessage,
        from_node_id: Option<&[u8]>,
    ) -> Result<Vec<CoreEvent>> {
        // Replay guard: the same initial message must never reset a
        // session twice.
        let initial_hash = hex::encode(Sha256::digest(initial_message));
        if self.processed_initial_hashes.contains(&initial_hash) {
            return Err(Error::InvalidMessage(
                "PQXDH initial message already processed".into(),
            ));
        }

        // Simultaneous initiation: if we also initiated (pending
        // initial not yet sent) and our identity sorts first, we
        // stay initiator and reject theirs; the peer will accept
        // ours by the same rule. Otherwise we become responder.
        if let Some(existing) = self.sessions.iter().find(|s| s.peer_identity == from) {
            if existing.pending_initial.is_some() && self.identity_public_key().as_slice() < from {
                return Err(Error::InvalidMessage(
                    "simultaneous PQXDH initiation; local session wins tie-break".into(),
                ));
            }
        }

        let mut signed_prekeys = vec![(
            self.signed_prekey.key_id,
            self.signed_prekey.keypair.clone(),
        )];
        if let Some(previous) = &self.previous_signed_prekey {
            signed_prekeys.push((previous.key_id, previous.keypair.clone()));
        }
        let one_time_prekeys: Vec<(u32, HybridKemKeypair)> = self
            .one_time_prekeys
            .iter()
            .map(|opk| (opk.key_id, opk.keypair.clone()))
            .collect();

        let (mut ratchet, initiator_identity, consumed_opk) = pqxdh::respond(
            &self.identity,
            &signed_prekeys,
            &one_time_prekeys,
            initial_message,
        )?;
        if initiator_identity != from {
            return Err(Error::InvalidMessage(
                "envelope sender does not match PQXDH initiator".into(),
            ));
        }

        // Decrypt the first message before committing anything:
        // session replacement, one-time pre-key consumption and the
        // replay hash all happen only on success.
        let our_identity = self.identity_public_key();
        let plaintext = DoubleRatchet::decrypt(
            &mut ratchet,
            ratchet_message,
            &session_ad(from, &our_identity),
        )?;
        let payload: InnerPayload = serde_json::from_slice(&plaintext)
            .map_err(|e| Error::InvalidMessage(format!("payload parse: {e}")))?;

        if let Some(opk_id) = consumed_opk {
            self.one_time_prekeys.retain(|opk| opk.key_id != opk_id);
        }
        self.processed_initial_hashes.push(initial_hash);
        if self.processed_initial_hashes.len() > MAX_PROCESSED_INITIAL_HASHES {
            self.processed_initial_hashes
                .drain(..self.processed_initial_hashes.len() - MAX_PROCESSED_INITIAL_HASHES);
        }
        self.sessions.retain(|s| s.peer_identity != from);
        self.sessions.push(StoredSession {
            peer_identity: from.to_vec(),
            ratchet,
            pending_initial: None,
        });
        self.ensure_contact(from, from_node_id);
        let conversation_id = self.ensure_conversation(from);
        let mut events = vec![CoreEvent::ConversationUpdated(conversation_id.clone())];
        events.extend(self.dispatch_payload(from, &conversation_id, payload)?);
        Ok(events)
    }

    fn receive_pairwise(
        &mut self,
        from: &[u8],
        ratchet_message: &RatchetMessage,
        from_node_id: Option<&[u8]>,
    ) -> Result<Vec<CoreEvent>> {
        let our_identity = self.identity_public_key();
        let session = self.session_mut(from).ok_or(Error::SessionNotEstablished)?;
        let mut ratchet = session.ratchet.clone();
        let plaintext = DoubleRatchet::decrypt(
            &mut ratchet,
            ratchet_message,
            &session_ad(from, &our_identity),
        )?;
        let payload: InnerPayload = serde_json::from_slice(&plaintext)
            .map_err(|e| Error::InvalidMessage(format!("payload parse: {e}")))?;
        if let Some(session) = self.session_mut(from) {
            session.ratchet = ratchet;
        }
        self.ensure_contact(from, from_node_id);
        let conversation_id = self.ensure_conversation(from);
        self.dispatch_payload(from, &conversation_id, payload)
    }

    fn dispatch_payload(
        &mut self,
        from: &[u8],
        conversation_id: &str,
        payload: InnerPayload,
    ) -> Result<Vec<CoreEvent>> {
        match payload {
            InnerPayload::Chat {
                id,
                content,
                message_type,
                timestamp,
                attachments,
            } => {
                if self.messages.iter().any(|m| m.id == id) {
                    // Duplicate delivery; already stored.
                    return Ok(Vec::new());
                }
                let message = StoredMessage {
                    id: id.clone(),
                    conversation_id: conversation_id.to_string(),
                    sender: from.to_vec(),
                    content,
                    message_type,
                    timestamp,
                    is_read: false,
                    is_delivered: true,
                    status: MessageStatus::Delivered,
                    attachments,
                    ratchet_header: None,
                };
                self.messages.push(message.clone());
                if let Some(conv) = self
                    .conversations
                    .iter_mut()
                    .find(|c| c.id == conversation_id)
                {
                    conv.unread_count = conv.unread_count.saturating_add(1);
                    conv.updated_at = timestamp;
                }
                // Delivered receipt back to the sender.
                let receipt = InnerPayload::Receipt {
                    message_id: id,
                    status: MessageStatus::Delivered,
                };
                let _ = self.queue_pairwise_payload(from, &receipt, None);
                Ok(vec![
                    CoreEvent::MessageReceived(message),
                    CoreEvent::ConversationUpdated(conversation_id.to_string()),
                ])
            }
            InnerPayload::Receipt { message_id, status } => {
                let mut events = Vec::new();
                if let Some(message) = self.messages.iter_mut().find(|m| m.id == message_id) {
                    if status.rank() > message.status.rank() {
                        message.status = status;
                        if status.rank() >= MessageStatus::Delivered.rank() {
                            message.is_delivered = true;
                        }
                        events.push(CoreEvent::MessageStatusChanged {
                            conversation_id: message.conversation_id.clone(),
                            message_id,
                            status,
                        });
                    }
                }
                Ok(events)
            }
            InnerPayload::GroupKey {
                group_id,
                group_name,
                creator,
                members,
                sender,
                epoch,
                chain_key,
                created_at,
            } => self.apply_group_key_distribution(
                from,
                &group_id,
                &group_name,
                &creator,
                members,
                &sender,
                epoch,
                chain_key,
                created_at,
            ),
        }
    }

    // ----------------------------------------------------------------
    // Groups
    // ----------------------------------------------------------------

    /// Look up a group by id.
    #[must_use]
    pub fn get_group(&self, id: &str) -> Option<StoredGroup> {
        self.groups.iter().find(|g| g.id == id).cloned()
    }

    /// All groups.
    #[must_use]
    pub fn list_groups(&self) -> Vec<StoredGroup> {
        self.groups.clone()
    }

    /// Create a group we own, generate our sender key and queue key
    /// distribution to every member (members without a session get
    /// it when a session is established).
    pub fn create_group(&mut self, name: String, members: Vec<StoredGroupMember>) -> StoredGroup {
        let our_identity = self.identity_public_key();
        let now = now_millis();
        let mut members: Vec<StoredGroupMember> = members
            .into_iter()
            .filter(|m| m.identity != our_identity)
            .collect();
        members.insert(
            0,
            StoredGroupMember {
                identity: our_identity.clone(),
                alias: String::new(),
                role: GroupRole::Owner,
                joined_at: now,
            },
        );
        let group = StoredGroup {
            id: new_id(),
            name,
            creator: our_identity,
            members,
            created_at: now,
            updated_at: now,
            my_sender_key: fresh_sender_key(1),
            member_sender_keys: HashMap::new(),
            pending_key_distribution: Vec::new(),
        };
        let group_id = group.id.clone();
        self.groups.push(group);
        self.distribute_group_key(&group_id);
        self.get_group(&group_id).expect("group just inserted")
    }

    fn group_mut(&mut self, id: &str) -> Result<&mut StoredGroup> {
        self.groups
            .iter_mut()
            .find(|g| g.id == id)
            .ok_or(Error::GroupNotFound)
    }

    fn my_role(&self, group: &StoredGroup) -> Option<GroupRole> {
        let our_identity = self.identity_public_key();
        group
            .members
            .iter()
            .find(|m| m.identity == our_identity)
            .map(|m| m.role)
    }

    /// Add a member (owner/admin only) and rotate our sender key so
    /// the new member cannot read earlier messages.
    ///
    /// # Errors
    /// Returns [`Error::GroupNotFound`], or
    /// [`Error::PermissionDenied`] when we are not owner/admin or
    /// the member is already in the group.
    pub fn add_group_member(
        &mut self,
        group_id: &str,
        member: StoredGroupMember,
    ) -> Result<StoredGroup> {
        let my_role = self.get_group(group_id).and_then(|g| self.my_role(&g));
        let group = self.group_mut(group_id)?;
        match my_role {
            Some(GroupRole::Owner | GroupRole::Admin) => {}
            _ => {
                return Err(Error::PermissionDenied(
                    "only owner/admin can add members".into(),
                ))
            }
        }
        if group.members.iter().any(|m| m.identity == member.identity) {
            return Err(Error::PermissionDenied("member already in group".into()));
        }
        group.members.push(member);
        group.updated_at = now_millis();
        self.rotate_my_sender_key(group_id);
        self.distribute_group_key(group_id);
        Ok(self.get_group(group_id).expect("group exists"))
    }

    /// Remove a member and rotate our sender key so the removed
    /// member cannot read later messages. Owner cannot be removed;
    /// admins can remove plain members only.
    ///
    /// # Errors
    /// Returns [`Error::GroupNotFound`], [`Error::ContactNotFound`]
    /// when the member is not in the group, or
    /// [`Error::PermissionDenied`] when the removal is not allowed.
    pub fn remove_group_member(
        &mut self,
        group_id: &str,
        member_identity: &[u8],
    ) -> Result<StoredGroup> {
        let my_role = self.get_group(group_id).and_then(|g| self.my_role(&g));
        let group = self.group_mut(group_id)?;
        let target_role = group
            .members
            .iter()
            .find(|m| m.identity == member_identity)
            .map(|m| m.role)
            .ok_or(Error::ContactNotFound)?;
        if target_role == GroupRole::Owner {
            return Err(Error::PermissionDenied(
                "group owner cannot be removed".into(),
            ));
        }
        match (my_role, target_role) {
            (Some(GroupRole::Owner), _) | (Some(GroupRole::Admin), GroupRole::Member) => {}
            _ => {
                return Err(Error::PermissionDenied(
                    "not allowed to remove this member".into(),
                ))
            }
        }
        group.members.retain(|m| m.identity != member_identity);
        group
            .member_sender_keys
            .remove(&hex::encode(member_identity));
        group
            .pending_key_distribution
            .retain(|id| id != member_identity);
        group.updated_at = now_millis();
        self.rotate_my_sender_key(group_id);
        self.distribute_group_key(group_id);
        Ok(self.get_group(group_id).expect("group exists"))
    }

    /// Change a member's role (owner only; owner cannot be demoted).
    ///
    /// # Errors
    /// Returns [`Error::GroupNotFound`], [`Error::ContactNotFound`]
    /// or [`Error::PermissionDenied`].
    pub fn update_group_member_role(
        &mut self,
        group_id: &str,
        member_identity: &[u8],
        role: GroupRole,
    ) -> Result<StoredGroup> {
        let my_role = self.get_group(group_id).and_then(|g| self.my_role(&g));
        let group = self.group_mut(group_id)?;
        if my_role != Some(GroupRole::Owner) {
            return Err(Error::PermissionDenied(
                "only the owner can change roles".into(),
            ));
        }
        let member = group
            .members
            .iter_mut()
            .find(|m| m.identity == member_identity)
            .ok_or(Error::ContactNotFound)?;
        if member.role == GroupRole::Owner {
            return Err(Error::PermissionDenied(
                "group owner cannot be demoted".into(),
            ));
        }
        member.role = role;
        group.updated_at = now_millis();
        // Redistribute group info (same sender key/epoch) so
        // members see the new role list.
        self.distribute_group_key(group_id);
        Ok(self.get_group(group_id).expect("group exists"))
    }

    fn rotate_my_sender_key(&mut self, group_id: &str) {
        if let Some(group) = self.groups.iter_mut().find(|g| g.id == group_id) {
            let next_epoch = group.my_sender_key.epoch + 1;
            group.my_sender_key = fresh_sender_key(next_epoch);
        }
    }

    /// Queue our sender-key distribution to every other member.
    /// Members without a session are remembered in
    /// `pending_key_distribution` and served on session
    /// establishment. Outbox FIFO order guarantees the distribution
    /// lands before later group messages to the same peer.
    fn distribute_group_key(&mut self, group_id: &str) {
        let Some(group) = self.get_group(group_id) else {
            return;
        };
        let our_identity = self.identity_public_key();
        let payload = InnerPayload::GroupKey {
            group_id: group.id.clone(),
            group_name: group.name.clone(),
            creator: group.creator.clone(),
            members: group.members.clone(),
            sender: our_identity.clone(),
            epoch: group.my_sender_key.epoch,
            chain_key: group.my_sender_key.chain_key,
            created_at: group.created_at,
        };
        let mut pending = Vec::new();
        for member in &group.members {
            if member.identity == our_identity {
                continue;
            }
            if self.has_session(&member.identity) {
                if self
                    .queue_pairwise_payload(&member.identity, &payload, None)
                    .is_err()
                {
                    pending.push(member.identity.clone());
                }
            } else {
                pending.push(member.identity.clone());
            }
        }
        if let Some(group) = self.groups.iter_mut().find(|g| g.id == group_id) {
            group.pending_key_distribution = pending;
        }
    }

    /// Serve pending group key distributions to a peer whose
    /// session was just established.
    fn flush_pending_group_keys(&mut self, peer_identity: &[u8]) {
        let group_ids: Vec<String> = self
            .groups
            .iter()
            .filter(|g| {
                g.pending_key_distribution
                    .iter()
                    .any(|id| id == peer_identity)
            })
            .map(|g| g.id.clone())
            .collect();
        for group_id in group_ids {
            self.distribute_group_key(&group_id);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_group_key_distribution(
        &mut self,
        from: &[u8],
        group_id: &str,
        group_name: &str,
        creator: &[u8],
        members: Vec<StoredGroupMember>,
        sender: &[u8],
        epoch: u64,
        chain_key: [u8; 32],
        created_at: i64,
    ) -> Result<Vec<CoreEvent>> {
        // The distribution arrived over the authenticated pairwise
        // session with `from`; the sender key must be theirs.
        if sender != from {
            return Err(Error::InvalidMessage(
                "group key distribution sender mismatch".into(),
            ));
        }
        let our_identity = self.identity_public_key();
        if !members.iter().any(|m| m.identity == our_identity) {
            return Err(Error::InvalidMessage(
                "group key distribution for group we are not in".into(),
            ));
        }

        let existing = self.groups.iter().position(|g| g.id == group_id);
        match existing {
            None => {
                // New group: only the creator may introduce it.
                if creator != from {
                    return Err(Error::InvalidMessage(
                        "only the group creator can introduce a group".into(),
                    ));
                }
                let mut member_sender_keys = HashMap::new();
                member_sender_keys.insert(
                    hex::encode(sender),
                    SenderKeyState {
                        chain_key,
                        counter: 0,
                        epoch,
                        skipped: Vec::new(),
                    },
                );
                self.groups.push(StoredGroup {
                    id: group_id.to_string(),
                    name: group_name.to_string(),
                    creator: creator.to_vec(),
                    members,
                    created_at,
                    updated_at: now_millis(),
                    my_sender_key: fresh_sender_key(1),
                    member_sender_keys,
                    pending_key_distribution: Vec::new(),
                });
                // Distribute our own sender key so members can read
                // our group messages.
                self.distribute_group_key(group_id);
            }
            Some(pos) => {
                let group = &mut self.groups[pos];
                let sender_is_member = group.members.iter().any(|m| m.identity == sender);
                if !sender_is_member {
                    return Err(Error::InvalidMessage(
                        "group key distribution from non-member".into(),
                    ));
                }
                // Membership updates only from owner/admin.
                let sender_role = group
                    .members
                    .iter()
                    .find(|m| m.identity == sender)
                    .map(|m| m.role);
                if matches!(sender_role, Some(GroupRole::Owner | GroupRole::Admin)) {
                    group.members = members;
                    group.name = group_name.to_string();
                    group.updated_at = now_millis();
                }
                // Sender key epochs are monotonic per sender; a
                // stale distribution never rolls a chain back.
                let key = hex::encode(sender);
                let current_epoch = group
                    .member_sender_keys
                    .get(&key)
                    .map_or(0, |state| state.epoch);
                if epoch > current_epoch {
                    group.member_sender_keys.insert(
                        key,
                        SenderKeyState {
                            chain_key,
                            counter: 0,
                            epoch,
                            skipped: Vec::new(),
                        },
                    );
                }
            }
        }
        Ok(vec![CoreEvent::GroupUpdated(group_id.to_string())])
    }

    /// Encrypt and queue a group message to every other member.
    /// Members receive the envelope through the outbox; FIFO order
    /// per peer guarantees key distribution lands first.
    ///
    /// # Errors
    /// Returns [`Error::GroupNotFound`],
    /// [`Error::PermissionDenied`] when we are not a member, or a
    /// crypto error.
    pub fn prepare_group_send(&mut self, group_id: &str, content: String) -> Result<StoredMessage> {
        let our_identity = self.identity_public_key();
        let group = self
            .groups
            .iter_mut()
            .find(|g| g.id == group_id)
            .ok_or(Error::GroupNotFound)?;
        if !group.members.iter().any(|m| m.identity == our_identity) {
            return Err(Error::PermissionDenied("not a member of this group".into()));
        }
        let epoch = group.my_sender_key.epoch;
        let counter = group.my_sender_key.counter;
        let (message_key, next_chain_key) = derive_sender_keys(&group.my_sender_key.chain_key);
        group.my_sender_key.chain_key = next_chain_key;
        group.my_sender_key.counter = counter.wrapping_add(1);
        let member_identities: Vec<Vec<u8>> = group
            .members
            .iter()
            .map(|m| m.identity.clone())
            .filter(|id| *id != our_identity)
            .collect();

        let message_id = new_id();
        let timestamp = now_millis();
        let plaintext = serde_json::to_vec(&InnerPayload::Chat {
            id: message_id.clone(),
            content: content.clone(),
            message_type: MessageType::GroupMessage,
            timestamp,
            attachments: None,
        })
        .map_err(|e| Error::InvalidMessage(format!("payload encode: {e}")))?;
        let ciphertext = sender_key_encrypt(
            &message_key,
            &group_ad(group_id, &our_identity, epoch, counter),
            &plaintext,
        )?;
        let envelope = Envelope::GroupMsg {
            v: ENVELOPE_VERSION,
            group_id: group_id.to_string(),
            sender: our_identity.clone(),
            epoch,
            counter,
            ciphertext,
        };
        let envelope_bytes = serde_json::to_vec(&envelope)
            .map_err(|e| Error::InvalidMessage(format!("envelope encode: {e}")))?;
        for member_identity in member_identities {
            self.outbox.push(OutboxEntry {
                id: new_id(),
                peer_identity: member_identity,
                message_id: Some(message_id.clone()),
                envelope: envelope_bytes.clone(),
            });
        }
        let message = StoredMessage {
            id: message_id,
            conversation_id: group_id.to_string(),
            sender: our_identity,
            content,
            message_type: MessageType::GroupMessage,
            timestamp,
            is_read: true,
            is_delivered: false,
            status: MessageStatus::Sending,
            attachments: None,
            ratchet_header: None,
        };
        self.messages.push(message.clone());
        Ok(message)
    }

    fn receive_group_message(
        &mut self,
        group_id: &str,
        sender: &[u8],
        epoch: u64,
        counter: u32,
        ciphertext: &[u8],
    ) -> Result<Vec<CoreEvent>> {
        let group = self
            .groups
            .iter_mut()
            .find(|g| g.id == group_id)
            .ok_or(Error::GroupNotFound)?;
        if !group.members.iter().any(|m| m.identity == sender) {
            return Err(Error::InvalidMessage(
                "group message from non-member".into(),
            ));
        }
        let state = group
            .member_sender_keys
            .get_mut(&hex::encode(sender))
            .ok_or_else(|| {
                Error::InvalidMessage(
                    "no sender key for group member (distribution not received)".into(),
                )
            })?;
        if epoch != state.epoch {
            return Err(Error::InvalidMessage(format!(
                "group message epoch {epoch} does not match sender key epoch {}",
                state.epoch
            )));
        }
        let message_key = take_sender_message_key(state, counter)?;
        let plaintext = sender_key_decrypt(
            &message_key,
            &group_ad(group_id, sender, epoch, counter),
            ciphertext,
        )?;
        let payload: InnerPayload = serde_json::from_slice(&plaintext)
            .map_err(|e| Error::InvalidMessage(format!("payload parse: {e}")))?;
        let InnerPayload::Chat {
            id,
            content,
            message_type,
            timestamp,
            attachments,
        } = payload
        else {
            return Err(Error::InvalidMessage(
                "group message payload is not chat".into(),
            ));
        };
        if self.messages.iter().any(|m| m.id == id) {
            return Ok(Vec::new());
        }
        let message = StoredMessage {
            id,
            conversation_id: group_id.to_string(),
            sender: sender.to_vec(),
            content,
            message_type,
            timestamp,
            is_read: false,
            is_delivered: true,
            status: MessageStatus::Delivered,
            attachments,
            ratchet_header: None,
        };
        self.messages.push(message.clone());
        Ok(vec![
            CoreEvent::MessageReceived(message),
            CoreEvent::GroupUpdated(group_id.to_string()),
        ])
    }
}

fn check_envelope_version(v: u32) -> Result<()> {
    if v != ENVELOPE_VERSION {
        return Err(Error::InvalidMessage(format!(
            "unsupported envelope version {v}"
        )));
    }
    Ok(())
}

fn fresh_sender_key(epoch: u64) -> SenderKeyState {
    let mut chain_key = [0u8; 32];
    yzchat_crypto::random_bytes(&mut chain_key);
    SenderKeyState {
        chain_key,
        counter: 0,
        epoch,
        skipped: Vec::new(),
    }
}

/// Derive (message key, next chain key) from a sender chain key.
fn derive_sender_keys(chain_key: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let hkdf = Hkdf::<Sha256>::new(None, chain_key);
    let mut message_key = [0u8; 32];
    hkdf.expand(b"yzchat-group-mk", &mut message_key)
        .expect("HKDF expand with fixed output size cannot fail");
    let mut next_chain_key = [0u8; 32];
    hkdf.expand(b"yzchat-group-ck", &mut next_chain_key)
        .expect("HKDF expand with fixed output size cannot fail");
    (message_key, next_chain_key)
}

fn group_ad(group_id: &str, sender: &[u8], epoch: u64, counter: u32) -> Vec<u8> {
    let mut ad = Vec::new();
    ad.extend_from_slice(group_id.as_bytes());
    ad.extend_from_slice(sender);
    ad.extend_from_slice(&epoch.to_be_bytes());
    ad.extend_from_slice(&counter.to_be_bytes());
    ad
}

fn sender_key_encrypt(key: &[u8; 32], ad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| Error::Crypto(CryptoError::EncryptionFailed))?;
    // Zero nonce is safe: the message key is unique per counter.
    cipher
        .encrypt(
            Nonce::from_slice(&[0u8; sizes::CHACHA20POLY1305_NONCE]),
            Payload {
                msg: plaintext,
                aad: ad,
            },
        )
        .map_err(|_| Error::Crypto(CryptoError::EncryptionFailed))
}

fn sender_key_decrypt(key: &[u8; 32], ad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new_from_slice(key)
        .map_err(|_| Error::Crypto(CryptoError::DecryptionFailed))?;
    cipher
        .decrypt(
            Nonce::from_slice(&[0u8; sizes::CHACHA20POLY1305_NONCE]),
            Payload {
                msg: ciphertext,
                aad: ad,
            },
        )
        .map_err(|_| Error::Crypto(CryptoError::DecryptionFailed))
}

/// Take the message key for `counter` from a member's sender chain,
/// deriving forward and caching skipped keys for out-of-order
/// delivery. Replays (already-consumed counters) fail closed.
fn take_sender_message_key(state: &mut SenderKeyState, counter: u32) -> Result<[u8; 32]> {
    if counter < state.counter {
        if let Some(pos) = state.skipped.iter().position(|(c, _)| *c == counter) {
            let (_, key) = state.skipped.remove(pos);
            return Ok(key);
        }
        return Err(Error::InvalidMessage(
            "group message counter already consumed (replay)".into(),
        ));
    }
    if counter - state.counter > MAX_GROUP_SKIP {
        return Err(Error::InvalidMessage(
            "group message counter too far ahead".into(),
        ));
    }
    while state.counter < counter {
        let (message_key, next_chain_key) = derive_sender_keys(&state.chain_key);
        state.skipped.push((state.counter, message_key));
        state.chain_key = next_chain_key;
        state.counter += 1;
    }
    let (message_key, next_chain_key) = derive_sender_keys(&state.chain_key);
    state.chain_key = next_chain_key;
    state.counter += 1;
    Ok(message_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(store: &Store, role: GroupRole) -> StoredGroupMember {
        StoredGroupMember {
            identity: store.identity_public_key(),
            alias: String::new(),
            role,
            joined_at: now_millis(),
        }
    }

    /// Deliver all queued envelopes from `from` to `to`, in order,
    /// confirming each in `from`'s outbox. Returns events `to` saw.
    fn deliver(from: &mut Store, to: &mut Store) -> Vec<CoreEvent> {
        let mut events = Vec::new();
        for entry in from.outbox_all() {
            let received = to
                .receive_envelope(&entry.envelope, None)
                .expect("envelope must decrypt");
            events.extend(received);
            from.confirm_outbox_sent(&entry.id);
        }
        events
    }

    fn established_pair() -> (Store, Store, String) {
        let mut alice = Store::new_fresh([1u8; 32]).unwrap();
        let mut bob = Store::new_fresh([2u8; 32]).unwrap();
        let bob_bundle = bob.create_key_bundle().unwrap();
        let conversation_id = alice
            .establish_session(&bob.identity_public_key(), &bob_bundle)
            .unwrap();
        (alice, bob, conversation_id)
    }

    #[test]
    fn pqxdh_message_roundtrip_and_receipts() {
        let (mut alice, mut bob, conversation_id) = established_pair();

        let sent = alice
            .prepare_send(
                &conversation_id,
                None,
                "hello bob".into(),
                MessageType::Text,
                None,
                None,
            )
            .unwrap();
        assert_eq!(sent.status, MessageStatus::Sending);

        let events = deliver(&mut alice, &mut bob);
        assert!(events
            .iter()
            .any(|e| matches!(e, CoreEvent::MessageReceived(m) if m.content == "hello bob")));
        // Alice's message is now Sent (outbox flushed).
        let alice_messages = alice.get_messages(&conversation_id, 10, None);
        assert_eq!(alice_messages[0].status, MessageStatus::Sent);

        // Bob's delivered receipt flows back to Alice.
        deliver(&mut bob, &mut alice);
        let alice_messages = alice.get_messages(&conversation_id, 10, None);
        assert_eq!(alice_messages[0].status, MessageStatus::Delivered);
        assert!(alice_messages[0].is_delivered);

        // Bob replies; Alice reads it; read receipt returns.
        let bob_conversations = bob.list_conversations();
        assert_eq!(bob_conversations.len(), 1);
        assert_eq!(bob_conversations[0].unread_count, 1);
        bob.prepare_send(
            &bob_conversations[0].id,
            None,
            "hello alice".into(),
            MessageType::Text,
            None,
            None,
        )
        .unwrap();
        deliver(&mut bob, &mut alice);
        let alice_messages = alice.get_messages(&conversation_id, 10, None);
        assert_eq!(alice_messages.len(), 2);
        assert_eq!(alice_messages[1].content, "hello alice");
        assert_eq!(alice.list_conversations()[0].unread_count, 1);

        alice.mark_read(&conversation_id).unwrap();
        assert_eq!(alice.list_conversations()[0].unread_count, 0);
        deliver(&mut alice, &mut bob);
        let bob_messages = bob.get_messages(&bob_conversations[0].id, 10, None);
        let reply = bob_messages
            .iter()
            .find(|m| m.content == "hello alice")
            .unwrap();
        assert_eq!(reply.status, MessageStatus::Read);
    }

    #[test]
    fn session_establishment_is_idempotent_and_replay_rejected() {
        let (mut alice, mut bob, conversation_id) = established_pair();
        let bob_bundle = bob.create_key_bundle().unwrap();
        let again = alice
            .establish_session(&bob.identity_public_key(), &bob_bundle)
            .unwrap();
        assert_eq!(again, conversation_id);

        alice
            .prepare_send(
                &conversation_id,
                None,
                "first".into(),
                MessageType::Text,
                None,
                None,
            )
            .unwrap();
        let envelope = alice.outbox_all()[0].envelope.clone();
        bob.receive_envelope(&envelope, None).unwrap();
        // Replaying the same initial envelope must fail closed.
        assert!(bob.receive_envelope(&envelope, None).is_err());
    }

    #[test]
    fn bundle_identity_mismatch_rejected() {
        let mut alice = Store::new_fresh([1u8; 32]).unwrap();
        let mut bob = Store::new_fresh([2u8; 32]).unwrap();
        let carol = Store::new_fresh([3u8; 32]).unwrap();
        let bob_bundle = bob.create_key_bundle().unwrap();
        assert!(matches!(
            alice.establish_session(&carol.identity_public_key(), &bob_bundle),
            Err(Error::InvalidBundle(_))
        ));
    }

    #[test]
    fn group_message_roundtrip_with_key_distribution() {
        let (mut alice, mut bob, conversation_id) = established_pair();
        // Establish the session on Bob's side with a first message.
        alice
            .prepare_send(
                &conversation_id,
                None,
                "hi".into(),
                MessageType::Text,
                None,
                None,
            )
            .unwrap();
        deliver(&mut alice, &mut bob);
        deliver(&mut bob, &mut alice);

        let group = alice.create_group("team".into(), vec![member(&bob, GroupRole::Member)]);
        // Key distribution queued to Bob.
        deliver(&mut alice, &mut bob);
        let bob_groups = bob.list_groups();
        assert_eq!(bob_groups.len(), 1);
        assert_eq!(bob_groups[0].name, "team");
        // Bob's own sender-key distribution flows back.
        deliver(&mut bob, &mut alice);

        alice
            .prepare_group_send(&group.id, "hello group".into())
            .unwrap();
        let events = deliver(&mut alice, &mut bob);
        assert!(events.iter().any(|e| matches!(
            e,
            CoreEvent::MessageReceived(m) if m.content == "hello group"
        )));

        bob.prepare_group_send(&group.id, "hi from bob".into())
            .unwrap();
        let events = deliver(&mut bob, &mut alice);
        assert!(events.iter().any(|e| matches!(
            e,
            CoreEvent::MessageReceived(m) if m.content == "hi from bob"
        )));

        // Membership rules: Bob (member) cannot add; Alice (owner)
        // can; owner cannot be removed.
        let carol = Store::new_fresh([3u8; 32]).unwrap();
        assert!(matches!(
            bob.add_group_member(&group.id, member(&carol, GroupRole::Member)),
            Err(Error::PermissionDenied(_))
        ));
        alice
            .add_group_member(&group.id, member(&carol, GroupRole::Member))
            .unwrap();
        assert!(matches!(
            alice.remove_group_member(&group.id, &alice.identity_public_key()),
            Err(Error::PermissionDenied(_))
        ));
        alice
            .remove_group_member(&group.id, &carol.identity_public_key())
            .unwrap();
        // After rotation, group messages still flow to Bob.
        deliver(&mut alice, &mut bob);
        alice
            .prepare_group_send(&group.id, "after rotation".into())
            .unwrap();
        let events = deliver(&mut alice, &mut bob);
        assert!(events.iter().any(|e| matches!(
            e,
            CoreEvent::MessageReceived(m) if m.content == "after rotation"
        )));
    }

    #[test]
    fn persistence_roundtrip_and_wrong_key() {
        let dir = std::env::temp_dir().join(format!("yzchat-core-test-{}", new_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = store_path(&dir);
        let key = load_or_create_store_key(&dir).unwrap();

        let (mut alice, _bob, conversation_id) = established_pair();
        alice
            .prepare_send(
                &conversation_id,
                None,
                "persist me".into(),
                MessageType::Text,
                None,
                None,
            )
            .unwrap();
        alice.save(&path, &key).unwrap();

        let loaded = Store::load(&path, &key).unwrap().expect("store exists");
        assert_eq!(loaded.identity_public_key(), alice.identity_public_key());
        assert_eq!(loaded.list_conversations().len(), 1);
        assert_eq!(loaded.outbox_all().len(), 1);
        let messages = loaded.get_messages(&conversation_id, 10, None);
        assert_eq!(messages[0].content, "persist me");

        // Wrong key fails closed.
        assert!(matches!(
            Store::load(&path, &[9u8; 32]),
            Err(Error::Storage(_))
        ));
        // Missing file is a fresh start, not an error.
        let missing = Store::load(&dir.join("nope.bin"), &key).unwrap();
        assert!(missing.is_none());

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
