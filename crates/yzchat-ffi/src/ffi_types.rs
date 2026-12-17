//! Rust definitions matching `src/yzchat.udl`.
//!
//! `UniFFI` 0.28 UDL mode generates FFI converters from the UDL but
//! expects the Rust types themselves to be defined by the crate.
//! Every record, enum, error and object type declared in the UDL is
//! defined here, field for field; `lib.rs` re-exports them at the
//! crate root where the generated scaffolding looks for them.
//! Callback traits are the exception: the scaffolding defines them.

use std::sync::Arc;

use crate::Core;

// ============================================================================
// Errors
// ============================================================================

#[derive(Debug, Clone, thiserror::Error)]
pub enum CryptoError {
    #[error("invalid key size: expected {expected}, got {actual}")]
    InvalidKeySize { expected: u64, actual: u64 },
    #[error("invalid key format")]
    InvalidKeyFormat,
    #[error("invalid ciphertext size: expected {expected}, got {actual}")]
    InvalidCiphertextSize { expected: u64, actual: u64 },
    #[error("invalid ciphertext format")]
    InvalidCiphertextFormat,
    #[error("invalid signature size: expected {expected}, got {actual}")]
    InvalidSignatureSize { expected: u64, actual: u64 },
    #[error("invalid signature format")]
    InvalidSignatureFormat,
    #[error("decapsulation failed")]
    DecapsulationFailed,
    #[error("encryption failed")]
    EncryptionFailed,
    #[error("decryption failed")]
    DecryptionFailed,
    #[error("signature verification failed: {reason}")]
    SignatureVerificationFailed { reason: String },
    #[error("missing DH ratchet")]
    MissingDhRatchet,
    #[error("ratchet unavailable")]
    RatchetUnavailable,
    #[error("ratchet state corrupted")]
    RatchetStateCorrupted,
    #[error("maximum skip limit exceeded")]
    MaxSkipExceeded,
    #[error("noise error: {reason}")]
    NoiseError { reason: String },
    #[error("serialization error: {reason}")]
    SerializationError { reason: String },
    #[error("io error: {reason}")]
    IoError { reason: String },
    #[error("{reason}")]
    Other { reason: String },
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum P2PError {
    #[error("core store is not initialized")]
    NotInitialized,
    #[error("P2P manager not started")]
    NotStarted,
    #[error("P2P manager already started")]
    AlreadyStarted,
    #[error("connection failed: {reason}")]
    ConnectionFailed { reason: String },
    #[error("peer not found")]
    PeerNotFound,
    #[error("peer not connected")]
    PeerNotConnected,
    #[error("send failed: {reason}")]
    SendFailed { reason: String },
    #[error("transport error: {reason}")]
    TransportError { reason: String },
    #[error("DHT error: {reason}")]
    DhtError { reason: String },
    #[error("NAT traversal failed: {reason}")]
    NatTraversalFailed { reason: String },
    #[error("iroh error: {reason}")]
    Iroh { reason: String },
    #[error("io error: {reason}")]
    Io { reason: String },
    #[error("serialization error: {reason}")]
    Serialization { reason: String },
    #[error("{reason}")]
    Other { reason: String },
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum MediaError {
    #[error("media not initialized")]
    NotInitialized,
    #[error("encoder error: {reason}")]
    EncoderError { reason: String },
    #[error("decoder error: {reason}")]
    DecoderError { reason: String },
    #[error("capture error: {reason}")]
    CaptureError { reason: String },
    #[error("render error: {reason}")]
    RenderError { reason: String },
    #[error("unsupported format")]
    UnsupportedFormat,
    #[error("codec error: {reason}")]
    CodecError { reason: String },
    #[error("opus error: {reason}")]
    Opus { reason: String },
    #[error("io error: {reason}")]
    Io { reason: String },
    #[error("{reason}")]
    Other { reason: String },
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum CallError {
    #[error("invalid call state: current={current}, expected={expected}")]
    InvalidState { current: String, expected: String },
    #[error("peer unavailable")]
    PeerUnavailable,
    #[error("signaling failed: {reason}")]
    SignalingFailed { reason: String },
    #[error("media negotiation failed: {reason}")]
    MediaNegotiationFailed { reason: String },
    #[error("ICE failed: {reason}")]
    IceFailed { reason: String },
    #[error("call timed out")]
    Timeout,
    #[error("call ended")]
    Ended,
    #[error("call not found: {call_id}")]
    CallNotFound { call_id: String },
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum SignalingError {
    #[error("signaling not started")]
    NotStarted,
    #[error("peer not found")]
    PeerNotFound,
    #[error("invalid state: current={current}, expected={expected}")]
    InvalidState { current: String, expected: String },
    #[error("serialization error: {reason}")]
    SerializationError { reason: String },
    #[error("send failed: {reason}")]
    SendFailed { reason: String },
    #[error("iroh error: {reason}")]
    Iroh { reason: String },
    #[error("{reason}")]
    Other { reason: String },
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum CoreError {
    #[error("core store is not initialized")]
    NotInitialized,
    #[error("core store is already initialized")]
    AlreadyInitialized,
    #[error("storage error: {reason}")]
    StorageError { reason: String },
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
    #[error("permission denied: {reason}")]
    PermissionDenied { reason: String },
    #[error("invalid key bundle: {reason}")]
    InvalidBundle { reason: String },
    #[error("invalid message: {reason}")]
    InvalidMessage { reason: String },
    #[error("crypto error: {reason}")]
    Crypto { reason: String },
    #[error("transport error: {reason}")]
    Transport { reason: String },
}

// ============================================================================
// Crypto records
// ============================================================================

#[derive(Debug, Clone)]
pub struct IdentityPublicKey {
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct IdentitySecretKey {
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct EncryptionPublicKey {
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct PreKey {
    pub key_id: u32,
    pub public_key: EncryptionPublicKey,
    pub signature: HybridSignature,
    pub timestamp: i64,
}

#[derive(Debug, Clone)]
pub struct SignedPreKey {
    pub key_id: u32,
    pub public_key: EncryptionPublicKey,
    pub signature: HybridSignature,
    pub timestamp: i64,
}

#[derive(Debug, Clone)]
pub struct KeyBundle {
    pub identity_key: IdentityPublicKey,
    pub signed_pre_key: SignedPreKey,
    pub one_time_pre_keys: Vec<PreKey>,
    pub timestamp: i64,
}

#[derive(Debug, Clone)]
pub struct HybridKemPublicKey {
    pub mlkem_pk: Vec<u8>,
    pub x25519_pk: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct HybridKemSecretKey {
    pub mlkem_sk: Vec<u8>,
    pub x25519_sk: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct HybridKemKeypair {
    pub public_key: HybridKemPublicKey,
    pub secret_key: HybridKemSecretKey,
}

#[derive(Debug, Clone)]
pub struct HybridKemCiphertext {
    pub mlkem_ct: Vec<u8>,
    pub x25519_ephemeral_pk: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct HybridKemSharedSecret {
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct KemEncapsulation {
    pub ciphertext: HybridKemCiphertext,
    pub shared_secret: HybridKemSharedSecret,
}

#[derive(Debug, Clone)]
pub struct HybridSignKeypair {
    pub mldsa_pk: Vec<u8>,
    pub mldsa_sk: Vec<u8>,
    pub ed25519_sk: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct HybridVerifyKey {
    pub mldsa_pk: Vec<u8>,
    pub ed25519_pk: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct HybridSignature {
    pub mldsa_sig: Vec<u8>,
    pub ed25519_sig: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct OneTimePreKeySecret {
    pub key_id: u32,
    pub keypair: HybridKemKeypair,
}

#[derive(Debug, Clone)]
pub struct PqxdhInitiation {
    pub state: RatchetState,
    pub initial_message: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct PqxdhResponse {
    pub state: RatchetState,
    pub their_identity: IdentityPublicKey,
}

#[derive(Debug, Clone)]
pub struct RatchetHeader {
    pub dh_public: HybridKemPublicKey,
    pub kem_ciphertext: Option<HybridKemCiphertext>,
    pub message_number: u32,
    pub previous_chain_length: u32,
}

#[derive(Debug, Clone)]
pub struct RatchetMessage {
    pub header: RatchetHeader,
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct SkippedMessageKey {
    pub dh_public: HybridKemPublicKey,
    pub message_number: u32,
    pub message_key: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct RatchetState {
    pub root_key: Vec<u8>,
    pub send_chain_key: Vec<u8>,
    pub send_message_number: u32,
    pub send_chain_length: u32,
    pub recv_chain_key: Vec<u8>,
    pub recv_message_number: u32,
    pub recv_chain_length: u32,
    pub next_dh_ratchet: Option<HybridKemKeypair>,
    pub peer_dh_public: Option<HybridKemPublicKey>,
    pub encapsulated_to: Option<HybridKemPublicKey>,
    pub skipped_keys: Vec<SkippedMessageKey>,
    pub max_skip: u32,
}

#[derive(Debug, Clone)]
pub struct RatchetEncryptResult {
    pub state: RatchetState,
    pub message: RatchetMessage,
}

#[derive(Debug, Clone)]
pub struct RatchetDecryptResult {
    pub state: RatchetState,
    pub plaintext: Vec<u8>,
}

// ============================================================================
// P2P records and events
// ============================================================================

#[derive(Debug, Clone)]
pub struct Peer {
    pub node_id: Vec<u8>,
    pub name: Option<String>,
    pub connected_at: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct RawIncomingMessage {
    pub from: Vec<u8>,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct NodeKeypair {
    pub public_key: Vec<u8>,
    pub secret_key: Vec<u8>,
}

#[derive(Debug, Clone)]
pub enum P2PEvent {
    PeerConnected { peer: Peer },
    PeerDisconnected { node_id: Vec<u8> },
    IncomingStream { from: Vec<u8>, stream_id: u64 },
    IncomingMessage { message: RawIncomingMessage },
    Signaling { event: SignalingEvent },
    Error { error: P2PError },
}

// ============================================================================
// Media records and events
// ============================================================================

#[derive(Debug, Clone)]
pub struct AudioFrame {
    pub sequence: u64,
    pub timestamp: u64,
    pub payload: Vec<u8>,
    pub sample_rate: u32,
    pub channels: u16,
}

#[derive(Debug, Clone)]
pub struct VideoFrame {
    pub sequence: u64,
    pub timestamp: u64,
    pub payload: Vec<u8>,
    pub width: u32,
    pub height: u32,
    pub keyframe: bool,
}

#[derive(Debug, Clone)]
pub struct Region {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

#[derive(Debug, Clone)]
pub struct ScreenShareFrame {
    pub frame: VideoFrame,
    pub region: Option<Region>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CameraFacing {
    Front,
    Back,
}

#[derive(Debug, Clone)]
pub enum MediaEvent {
    AudioFrameReady {
        call_id: String,
        frame: AudioFrame,
    },
    VideoFrameReady {
        call_id: String,
        frame: VideoFrame,
    },
    ScreenShareFrameReady {
        call_id: String,
        frame: ScreenShareFrame,
    },
    AudioFrameDecoded {
        call_id: String,
        samples: Vec<i16>,
    },
    Error {
        call_id: String,
        error: MediaError,
    },
}

#[derive(Debug, Clone)]
pub struct CallConfig {
    pub call_id: String,
    pub peer_id: Vec<u8>,
    pub audio_enabled: bool,
    pub video_enabled: bool,
    pub screen_share_enabled: bool,
    pub audio_sample_rate: u32,
    pub audio_channels: u16,
    pub video_width: u32,
    pub video_height: u32,
    pub video_bitrate_kbps: u32,
}

// ============================================================================
// Call and signaling types
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallType {
    Voice,
    Video,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallState {
    Idle,
    Initiating,
    Ringing,
    Connecting,
    Connected,
    Holding,
    Ending,
    Ended,
    Failed,
}

#[derive(Debug, Clone)]
pub enum CallEvent {
    StateChanged {
        call_id: String,
        state: CallState,
    },
    IncomingCall {
        call_id: String,
        from: Vec<u8>,
        call_type: CallType,
    },
    RemoteAnswered {
        call_id: String,
    },
    RemoteRejected {
        call_id: String,
    },
    RemoteEnded {
        call_id: String,
    },
    MediaStarted {
        call_id: String,
    },
    MediaStopped {
        call_id: String,
    },
    Error {
        call_id: String,
        error: CallError,
    },
}

#[derive(Debug, Clone)]
pub struct IceCandidate {
    pub candidate: String,
    pub sdp_mid: String,
    pub sdp_mline_index: u16,
    pub username_fragment: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CallInfo {
    pub call_id: String,
    pub peer_id: Vec<u8>,
    pub call_type: CallType,
    pub state: CallState,
    pub local_sdp: Option<String>,
    pub remote_sdp: Option<String>,
    pub local_ice_candidates: Vec<IceCandidate>,
    pub remote_ice_candidates: Vec<IceCandidate>,
    pub created_at: u64,
    pub connected_at: Option<u64>,
    pub ended_at: Option<u64>,
}

#[derive(Debug, Clone)]
pub enum SignalingEvent {
    IncomingCall {
        call_info: CallInfo,
    },
    CallAccepted {
        call_id: String,
    },
    CallRejected {
        call_id: String,
        reason: String,
    },
    CallEnded {
        call_id: String,
    },
    CallStateChanged {
        call_id: String,
        state: CallState,
    },
    IceCandidateReceived {
        call_id: String,
        candidate: IceCandidate,
    },
    SdpReceived {
        call_id: String,
        sdp: String,
    },
    Error {
        call_id: String,
        error: SignalingError,
    },
}

// ============================================================================
// Messaging, contacts, groups
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    Text,
    Image,
    Video,
    File,
    Voice,
    Call,
    GroupMessage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageStatus {
    Sending,
    Sent,
    Delivered,
    Read,
    Failed,
}

#[derive(Debug, Clone)]
pub struct Message {
    pub id: String,
    pub conversation_id: String,
    pub sender: IdentityPublicKey,
    pub content: String,
    pub message_type: MessageType,
    pub timestamp: i64,
    pub is_read: bool,
    pub is_delivered: bool,
    pub status: MessageStatus,
    pub attachments: Option<Vec<String>>,
    pub ratchet_header: Option<RatchetHeader>,
}

#[derive(Debug, Clone)]
pub struct Conversation {
    pub id: String,
    pub peer_identity: IdentityPublicKey,
    pub peer_node_id: Option<Vec<u8>>,
    pub last_message: Option<Message>,
    pub unread_count: u32,
    pub updated_at: i64,
}

#[derive(Debug, Clone)]
pub enum MessageEvent {
    MessageReceived {
        message: Message,
    },
    ConversationUpdated {
        conversation: Conversation,
    },
    MessageStatusChanged {
        conversation_id: String,
        message_id: String,
        status: MessageStatus,
    },
    GroupUpdated {
        group: Group,
    },
}

// Bool fields are the UDL record shape, not a state machine.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone)]
pub struct PeerCapabilities {
    pub supports_voice: bool,
    pub supports_video: bool,
    pub supports_screen_share: bool,
    pub supports_file_transfer: bool,
    pub supports_groups: bool,
    pub max_video_resolution: String,
    pub supported_codecs: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct Contact {
    pub identity: IdentityPublicKey,
    pub alias: String,
    pub node_id: Option<Vec<u8>>,
    pub is_online: bool,
    pub last_seen: Option<i64>,
    pub capabilities: PeerCapabilities,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupRole {
    Owner,
    Admin,
    Member,
}

#[derive(Debug, Clone)]
pub struct GroupMember {
    pub identity: IdentityPublicKey,
    pub alias: String,
    pub role: GroupRole,
    pub joined_at: i64,
}

#[derive(Debug, Clone)]
pub struct Group {
    pub id: String,
    pub name: String,
    pub creator: IdentityPublicKey,
    pub members: Vec<GroupMember>,
    pub created_at: i64,
    pub updated_at: i64,
}

// ============================================================================
// Objects (UDL interfaces). Method implementations live in lib.rs.
// ============================================================================

/// Stateless cryptographic primitives.
pub struct CryptoManager;

/// iroh P2P transport manager.
pub struct P2PManager {
    pub(crate) core: Arc<Core>,
}

/// Opus/AV1 media engine manager.
pub struct MediaManager {
    pub(crate) core: Arc<Core>,
}

/// Call signaling manager (wire protocol).
pub struct SignalingManager {
    pub(crate) core: Arc<Core>,
}

/// High-level call facade (signaling + media).
pub struct CallManager {
    pub(crate) core: Arc<Core>,
}

/// Messaging backed by the encrypted core store.
pub struct MessageManager {
    pub(crate) core: Arc<Core>,
}

/// Group membership and sender-key group messaging.
pub struct GroupManager {
    pub(crate) core: Arc<Core>,
}

/// Main entry point; owns the shared core state.
pub struct Yzchat {
    pub(crate) core: Arc<Core>,
}

// ============================================================================
// Callback interfaces (implemented by the foreign side)
// ============================================================================

/// Receives P2P transport events.
pub trait P2PEventCallback: Send + Sync {
    fn on_event(&self, event: P2PEvent);
}

/// Receives media engine events.
pub trait MediaEventCallback: Send + Sync {
    fn on_event(&self, event: MediaEvent);
}

/// Receives call signaling events.
pub trait SignalingEventCallback: Send + Sync {
    fn on_event(&self, event: SignalingEvent);
}

/// Receives high-level call events.
pub trait CallEventCallback: Send + Sync {
    fn on_event(&self, event: CallEvent);
}

/// Receives messaging events.
pub trait MessageEventCallback: Send + Sync {
    fn on_event(&self, event: MessageEvent);
}
