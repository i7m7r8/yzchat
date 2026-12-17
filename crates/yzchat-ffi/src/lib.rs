//! `UniFFI` bindings for yzchat (Kotlin <-> Rust).
//!
//! The UDL in `src/yzchat.udl` is the contract; this module
//! implements it on top of:
//! - `core`: identity, pre-keys, PQXDH sessions, contacts,
//!   conversations, messages, groups, outbox, encrypted store.
//! - `pqxdh`: hybrid ML-KEM-768 + X25519 session establishment.
//! - `yzchat-crypto`: hybrid KEM/signatures, Double Ratchet.
//! - `yzchat-p2p`: iroh endpoint + call signaling.
//! - `yzchat-media`: Opus audio, AV1 (rav1e) video encoding.
//!
//! Threading: `UniFFI` calls arrive on arbitrary app threads. All
//! manager state sits behind mutexes; async P2P/signaling work runs
//! on a dedicated tokio runtime owned by [`Core`], and sync FFI
//! methods `block_on` it. A single event-forwarder task drains P2P
//! events (incoming envelopes, peer connect/disconnect, signaling)
//! and dispatches to the registered callbacks.

mod core;
mod ffi_types;
mod pqxdh;

pub use ffi_types::*;

// Generated UniFFI scaffolding. The pedantic/nursery/cargo lint
// groups are allowed here only: this is machine-generated code
// whose shape is dictated by the UDL, not hand-written code.
#[allow(
    clippy::pedantic,
    clippy::nursery,
    clippy::cargo,
    clippy::empty_line_after_doc_comments
)]
mod uniffi_scaffolding {
    use super::*;
    uniffi::include_scaffolding!("yzchat");
}

// The generated derive impls reference `crate::UniFfiTag`.
pub use uniffi_scaffolding::UniFfiTag;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use yzchat_crypto::hybrid_kem::{
    HybridKem, HybridKemCiphertext as RustKemCiphertext, HybridKemKeypair as RustKemKeypair,
    HybridKemPublicKey as RustKemPublicKey, HybridKemSecretKey as RustKemSecretKey,
    HybridKemSharedSecret as RustKemSharedSecret,
};
use yzchat_crypto::hybrid_sign::{
    HybridSign, HybridSignKeypair as RustSignKeypair, HybridSignature as RustSignature,
    HybridVerifyKey as RustVerifyKey,
};
use yzchat_crypto::ratchet::{
    DoubleRatchet, RatchetHeader as RustRatchetHeader, RatchetMessage as RustRatchetMessage,
    RatchetState as RustRatchetState, SkippedMessageKey as RustSkippedMessageKey,
};
use yzchat_crypto::types as crypto_types;
use yzchat_crypto::{domain, sizes, CryptoError as RustCryptoError};
use yzchat_media::MediaManager as RustMediaManager;
use yzchat_p2p::signaling::{
    CallInfo as RustCallInfo, CallState as RustCallState, CallType as RustCallType,
    IceCandidate as RustIceCandidate, SignalingEvent as RustSignalingEvent,
};
use yzchat_p2p::{P2PEvent as RustP2PEvent, P2PManager as RustP2PManager};

use core::{CoreEvent, Error as CoreStoreError, Store};

// ============================================================================
// Error conversions (exhaustive; no catch-all hiding)
// ============================================================================

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

impl From<RustCryptoError> for CryptoError {
    fn from(err: RustCryptoError) -> Self {
        match err {
            RustCryptoError::InvalidKeySize { expected, actual } => Self::InvalidKeySize {
                expected: expected as u64,
                actual: actual as u64,
            },
            RustCryptoError::InvalidKeyFormat => Self::InvalidKeyFormat,
            RustCryptoError::InvalidCiphertextSize { expected, actual } => {
                Self::InvalidCiphertextSize {
                    expected: expected as u64,
                    actual: actual as u64,
                }
            }
            RustCryptoError::InvalidCiphertextFormat => Self::InvalidCiphertextFormat,
            RustCryptoError::InvalidSignatureSize { expected, actual } => {
                Self::InvalidSignatureSize {
                    expected: expected as u64,
                    actual: actual as u64,
                }
            }
            RustCryptoError::InvalidSignatureFormat => Self::InvalidSignatureFormat,
            RustCryptoError::DecapsulationFailed => Self::DecapsulationFailed,
            RustCryptoError::EncryptionFailed => Self::EncryptionFailed,
            RustCryptoError::DecryptionFailed => Self::DecryptionFailed,
            RustCryptoError::SignatureVerificationFailed(reason) => {
                Self::SignatureVerificationFailed { reason }
            }
            RustCryptoError::MissingDhRatchet => Self::MissingDhRatchet,
            RustCryptoError::RatchetUnavailable => Self::RatchetUnavailable,
            RustCryptoError::RatchetStateCorrupted => Self::RatchetStateCorrupted,
            RustCryptoError::MaxSkipExceeded => Self::MaxSkipExceeded,
            RustCryptoError::NoiseError(e) => Self::NoiseError {
                reason: e.to_string(),
            },
            RustCryptoError::SerializationError(e) => Self::SerializationError {
                reason: e.to_string(),
            },
            RustCryptoError::IoError(e) => Self::IoError {
                reason: e.to_string(),
            },
            RustCryptoError::Other(e) => Self::Other {
                reason: format!("{e:#}"),
            },
        }
    }
}

impl From<yzchat_p2p::Error> for P2PError {
    fn from(err: yzchat_p2p::Error) -> Self {
        match err {
            yzchat_p2p::Error::NotStarted => Self::NotStarted,
            yzchat_p2p::Error::AlreadyStarted => Self::AlreadyStarted,
            yzchat_p2p::Error::ConnectionFailed { reason } => Self::ConnectionFailed { reason },
            yzchat_p2p::Error::PeerNotFound => Self::PeerNotFound,
            yzchat_p2p::Error::PeerNotConnected => Self::PeerNotConnected,
            yzchat_p2p::Error::SendFailed { reason } => Self::SendFailed { reason },
            yzchat_p2p::Error::TransportError { reason } => Self::TransportError { reason },
            yzchat_p2p::Error::DhtError { reason } => Self::DhtError { reason },
            yzchat_p2p::Error::NatTraversalFailed { reason } => Self::NatTraversalFailed { reason },
            yzchat_p2p::Error::Iroh(reason) => Self::Iroh { reason },
            yzchat_p2p::Error::Io(reason) => Self::Io { reason },
            yzchat_p2p::Error::Serialization(reason) => Self::Serialization { reason },
            yzchat_p2p::Error::Other(reason) => Self::Other { reason },
        }
    }
}

impl From<yzchat_p2p::SignalingError> for SignalingError {
    fn from(err: yzchat_p2p::SignalingError) -> Self {
        match err {
            yzchat_p2p::SignalingError::NotStarted => Self::NotStarted,
            yzchat_p2p::SignalingError::PeerNotFound => Self::PeerNotFound,
            yzchat_p2p::SignalingError::InvalidState { current, expected } => {
                Self::InvalidState { current, expected }
            }
            yzchat_p2p::SignalingError::SerializationError { reason } => {
                Self::SerializationError { reason }
            }
            yzchat_p2p::SignalingError::SendFailed { reason } => Self::SendFailed { reason },
            yzchat_p2p::SignalingError::Iroh(reason) => Self::Iroh { reason },
            yzchat_p2p::SignalingError::Other(reason) => Self::Other { reason },
        }
    }
}

impl From<yzchat_media::error::Error> for MediaError {
    fn from(err: yzchat_media::error::Error) -> Self {
        match err {
            yzchat_media::error::Error::NotInitialized => Self::NotInitialized,
            yzchat_media::error::Error::EncoderError { reason } => Self::EncoderError { reason },
            yzchat_media::error::Error::DecoderError { reason } => Self::DecoderError { reason },
            yzchat_media::error::Error::CaptureError { reason } => Self::CaptureError { reason },
            yzchat_media::error::Error::RenderError { reason } => Self::RenderError { reason },
            yzchat_media::error::Error::UnsupportedFormat => Self::UnsupportedFormat,
            yzchat_media::error::Error::CodecError { reason } => Self::CodecError { reason },
            yzchat_media::error::Error::Opus(reason) => Self::Opus { reason },
            yzchat_media::error::Error::Io(reason) => Self::Io { reason },
            yzchat_media::error::Error::Other(reason) => Self::Other { reason },
        }
    }
}

impl From<CoreStoreError> for CoreError {
    fn from(err: CoreStoreError) -> Self {
        match err {
            CoreStoreError::NotInitialized => Self::NotInitialized,
            CoreStoreError::AlreadyInitialized => Self::AlreadyInitialized,
            CoreStoreError::Storage(reason) => Self::StorageError { reason },
            CoreStoreError::IdentityNotFound => Self::IdentityNotFound,
            CoreStoreError::ContactNotFound => Self::ContactNotFound,
            CoreStoreError::ConversationNotFound => Self::ConversationNotFound,
            CoreStoreError::GroupNotFound => Self::GroupNotFound,
            CoreStoreError::SessionNotEstablished => Self::SessionNotEstablished,
            CoreStoreError::PermissionDenied(reason) => Self::PermissionDenied { reason },
            CoreStoreError::InvalidBundle(reason) => Self::InvalidBundle { reason },
            CoreStoreError::InvalidMessage(reason) => Self::InvalidMessage { reason },
            CoreStoreError::Crypto(e) => Self::Crypto {
                reason: e.to_string(),
            },
            CoreStoreError::Transport(reason) => Self::Transport { reason },
        }
    }
}

/// Core errors surfaced through the stateless crypto API keep their
/// meaning: bundle/message validation failures are crypto-layer
/// format errors there.
impl From<CoreStoreError> for CryptoError {
    fn from(err: CoreStoreError) -> Self {
        match err {
            CoreStoreError::Crypto(e) => e.into(),
            CoreStoreError::InvalidBundle(reason) | CoreStoreError::InvalidMessage(reason) => {
                Self::Other { reason }
            }
            other => Self::Other {
                reason: other.to_string(),
            },
        }
    }
}

// ============================================================================
// DTO conversions
// ============================================================================

fn kem_public_to_dto(pk: &RustKemPublicKey) -> HybridKemPublicKey {
    HybridKemPublicKey {
        mlkem_pk: pk.mlkem_pk.clone(),
        x25519_pk: pk.x25519_pk.clone(),
    }
}

fn kem_public_from_dto(dto: HybridKemPublicKey) -> RustKemPublicKey {
    RustKemPublicKey {
        mlkem_pk: dto.mlkem_pk,
        x25519_pk: dto.x25519_pk,
    }
}

fn kem_secret_to_dto(sk: &RustKemSecretKey) -> HybridKemSecretKey {
    HybridKemSecretKey {
        mlkem_sk: sk.mlkem_sk.clone(),
        x25519_sk: sk.x25519_sk.clone(),
    }
}

fn kem_secret_from_dto(dto: HybridKemSecretKey) -> RustKemSecretKey {
    RustKemSecretKey {
        mlkem_sk: dto.mlkem_sk,
        x25519_sk: dto.x25519_sk,
    }
}

fn kem_keypair_to_dto(kp: &RustKemKeypair) -> HybridKemKeypair {
    HybridKemKeypair {
        public_key: kem_public_to_dto(&kp.public_key()),
        secret_key: kem_secret_to_dto(&kp.secret_key()),
    }
}

fn kem_keypair_from_dto(dto: HybridKemKeypair) -> RustKemKeypair {
    RustKemKeypair {
        mlkem_pk: dto.public_key.mlkem_pk,
        mlkem_sk: dto.secret_key.mlkem_sk,
        x25519_pk: dto.public_key.x25519_pk,
        x25519_sk: dto.secret_key.x25519_sk,
    }
}

fn kem_ciphertext_to_dto(ct: &RustKemCiphertext) -> HybridKemCiphertext {
    HybridKemCiphertext {
        mlkem_ct: ct.mlkem_ct.clone(),
        x25519_ephemeral_pk: ct.x25519_ephemeral_pk.clone(),
    }
}

fn kem_ciphertext_from_dto(dto: HybridKemCiphertext) -> RustKemCiphertext {
    RustKemCiphertext {
        mlkem_ct: dto.mlkem_ct,
        x25519_ephemeral_pk: dto.x25519_ephemeral_pk,
    }
}

fn sign_keypair_to_dto(kp: &RustSignKeypair) -> HybridSignKeypair {
    HybridSignKeypair {
        mldsa_pk: kp.mldsa_pk.clone(),
        mldsa_sk: kp.mldsa_sk.clone(),
        ed25519_sk: kp.ed25519_sk.clone(),
    }
}

fn sign_keypair_from_dto(dto: HybridSignKeypair) -> RustSignKeypair {
    RustSignKeypair {
        mldsa_pk: dto.mldsa_pk,
        mldsa_sk: dto.mldsa_sk,
        ed25519_sk: dto.ed25519_sk,
    }
}

fn verify_key_from_dto(dto: HybridVerifyKey) -> RustVerifyKey {
    RustVerifyKey {
        mldsa_pk: dto.mldsa_pk,
        ed25519_pk: dto.ed25519_pk,
    }
}

fn signature_to_dto(sig: &RustSignature) -> HybridSignature {
    HybridSignature {
        mldsa_sig: sig.mldsa_sig.clone(),
        ed25519_sig: sig.ed25519_sig.clone(),
    }
}

fn signature_from_dto(dto: HybridSignature) -> RustSignature {
    RustSignature {
        mldsa_sig: dto.mldsa_sig,
        ed25519_sig: dto.ed25519_sig,
    }
}

fn prekey_to_dto(pk: &crypto_types::PreKey) -> PreKey {
    PreKey {
        key_id: pk.key_id,
        public_key: EncryptionPublicKey {
            bytes: pk.public_key.0.clone(),
        },
        signature: signature_to_dto(&pk.signature),
        timestamp: pk.timestamp,
    }
}

fn prekey_from_dto(dto: PreKey) -> crypto_types::PreKey {
    crypto_types::PreKey {
        key_id: dto.key_id,
        public_key: crypto_types::EncryptionPublicKey(dto.public_key.bytes),
        signature: signature_from_dto(dto.signature),
        timestamp: dto.timestamp,
    }
}

fn signed_prekey_to_dto(spk: &crypto_types::SignedPreKey) -> SignedPreKey {
    SignedPreKey {
        key_id: spk.key_id,
        public_key: EncryptionPublicKey {
            bytes: spk.public_key.0.clone(),
        },
        signature: signature_to_dto(&spk.signature),
        timestamp: spk.timestamp,
    }
}

fn signed_prekey_from_dto(dto: SignedPreKey) -> crypto_types::SignedPreKey {
    crypto_types::SignedPreKey {
        key_id: dto.key_id,
        public_key: crypto_types::EncryptionPublicKey(dto.public_key.bytes),
        signature: signature_from_dto(dto.signature),
        timestamp: dto.timestamp,
    }
}

fn bundle_to_dto(bundle: &crypto_types::KeyBundle) -> KeyBundle {
    KeyBundle {
        identity_key: IdentityPublicKey {
            bytes: bundle.identity_key.0.clone(),
        },
        signed_pre_key: signed_prekey_to_dto(&bundle.signed_pre_key),
        one_time_pre_keys: bundle.one_time_pre_keys.iter().map(prekey_to_dto).collect(),
        timestamp: bundle.timestamp,
    }
}

fn bundle_from_dto(dto: KeyBundle) -> crypto_types::KeyBundle {
    crypto_types::KeyBundle {
        identity_key: crypto_types::IdentityPublicKey(dto.identity_key.bytes),
        signed_pre_key: signed_prekey_from_dto(dto.signed_pre_key),
        one_time_pre_keys: dto
            .one_time_pre_keys
            .into_iter()
            .map(prekey_from_dto)
            .collect(),
        timestamp: dto.timestamp,
    }
}

fn ratchet_header_to_dto(header: &RustRatchetHeader) -> RatchetHeader {
    RatchetHeader {
        dh_public: kem_public_to_dto(&header.dh_public),
        kem_ciphertext: header.kem_ciphertext.as_ref().map(kem_ciphertext_to_dto),
        message_number: header.message_number,
        previous_chain_length: header.previous_chain_length,
    }
}

fn ratchet_header_from_dto(dto: RatchetHeader) -> RustRatchetHeader {
    RustRatchetHeader {
        dh_public: kem_public_from_dto(dto.dh_public),
        kem_ciphertext: dto.kem_ciphertext.map(kem_ciphertext_from_dto),
        message_number: dto.message_number,
        previous_chain_length: dto.previous_chain_length,
    }
}

fn ratchet_message_to_dto(msg: &RustRatchetMessage) -> RatchetMessage {
    RatchetMessage {
        header: ratchet_header_to_dto(&msg.header),
        ciphertext: msg.ciphertext.clone(),
    }
}

fn ratchet_message_from_dto(dto: RatchetMessage) -> RustRatchetMessage {
    RustRatchetMessage {
        header: ratchet_header_from_dto(dto.header),
        ciphertext: dto.ciphertext,
    }
}

fn key32(bytes: Vec<u8>) -> Result<[u8; 32], CryptoError> {
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| CryptoError::InvalidKeySize {
            expected: 32,
            actual: v.len() as u64,
        })
}

fn ratchet_state_to_dto(state: &RustRatchetState) -> RatchetState {
    RatchetState {
        root_key: state.root_key.to_vec(),
        send_chain_key: state.send_chain_key.to_vec(),
        send_message_number: state.send_message_number,
        send_chain_length: state.send_chain_length,
        recv_chain_key: state.recv_chain_key.to_vec(),
        recv_message_number: state.recv_message_number,
        recv_chain_length: state.recv_chain_length,
        next_dh_ratchet: state.next_dh_ratchet.as_ref().map(kem_keypair_to_dto),
        peer_dh_public: state.peer_dh_public.as_ref().map(kem_public_to_dto),
        encapsulated_to: state.encapsulated_to.as_ref().map(kem_public_to_dto),
        skipped_keys: state
            .skipped_keys
            .iter()
            .map(|sk| SkippedMessageKey {
                dh_public: kem_public_to_dto(&sk.dh_public),
                message_number: sk.message_number,
                message_key: sk.message_key.to_vec(),
            })
            .collect(),
        max_skip: u32::try_from(state.max_skip).unwrap_or(u32::MAX),
    }
}

fn ratchet_state_from_dto(dto: RatchetState) -> Result<RustRatchetState, CryptoError> {
    let skipped_keys = dto
        .skipped_keys
        .into_iter()
        .map(|sk| {
            Ok(RustSkippedMessageKey {
                dh_public: kem_public_from_dto(sk.dh_public),
                message_number: sk.message_number,
                message_key: key32(sk.message_key)?,
            })
        })
        .collect::<Result<Vec<_>, CryptoError>>()?;
    Ok(RustRatchetState {
        root_key: key32(dto.root_key)?,
        send_chain_key: key32(dto.send_chain_key)?,
        send_message_number: dto.send_message_number,
        send_chain_length: dto.send_chain_length,
        recv_chain_key: key32(dto.recv_chain_key)?,
        recv_message_number: dto.recv_message_number,
        recv_chain_length: dto.recv_chain_length,
        next_dh_ratchet: dto.next_dh_ratchet.map(kem_keypair_from_dto),
        peer_dh_public: dto.peer_dh_public.map(kem_public_from_dto),
        encapsulated_to: dto.encapsulated_to.map(kem_public_from_dto),
        skipped_keys: skipped_keys.into(),
        max_skip: dto.max_skip as usize,
    })
}

const fn call_type_to_dto(ct: &RustCallType) -> CallType {
    match ct {
        RustCallType::Voice => CallType::Voice,
        RustCallType::Video => CallType::Video,
    }
}

const fn call_type_from_dto(ct: CallType) -> RustCallType {
    match ct {
        CallType::Voice => RustCallType::Voice,
        CallType::Video => RustCallType::Video,
    }
}

const fn call_state_to_dto(state: RustCallState) -> CallState {
    match state {
        RustCallState::Idle => CallState::Idle,
        RustCallState::Initiating => CallState::Initiating,
        RustCallState::Ringing => CallState::Ringing,
        RustCallState::Connecting => CallState::Connecting,
        RustCallState::Connected => CallState::Connected,
        RustCallState::Holding => CallState::Holding,
        RustCallState::Ending => CallState::Ending,
        RustCallState::Ended => CallState::Ended,
        RustCallState::Failed => CallState::Failed,
    }
}

fn ice_candidate_to_dto(candidate: &RustIceCandidate) -> IceCandidate {
    IceCandidate {
        candidate: candidate.candidate.clone(),
        sdp_mid: candidate.sdp_mid.clone(),
        sdp_mline_index: candidate.sdp_mline_index,
        username_fragment: candidate.username_fragment.clone(),
    }
}

fn ice_candidate_from_dto(dto: IceCandidate) -> RustIceCandidate {
    RustIceCandidate {
        candidate: dto.candidate,
        sdp_mid: dto.sdp_mid,
        sdp_mline_index: dto.sdp_mline_index,
        username_fragment: dto.username_fragment,
    }
}

fn call_info_to_dto(info: RustCallInfo) -> CallInfo {
    CallInfo {
        call_id: info.call_id,
        peer_id: info.peer_id,
        call_type: call_type_to_dto(&info.call_type),
        state: call_state_to_dto(info.state),
        local_sdp: info.local_sdp,
        remote_sdp: info.remote_sdp,
        local_ice_candidates: info
            .local_ice_candidates
            .iter()
            .map(ice_candidate_to_dto)
            .collect(),
        remote_ice_candidates: info
            .remote_ice_candidates
            .iter()
            .map(ice_candidate_to_dto)
            .collect(),
        created_at: info.created_at,
        connected_at: info.connected_at,
        ended_at: info.ended_at,
    }
}

fn signaling_event_to_dto(event: RustSignalingEvent) -> SignalingEvent {
    match event {
        RustSignalingEvent::IncomingCall(info) => SignalingEvent::IncomingCall {
            call_info: call_info_to_dto(info),
        },
        RustSignalingEvent::CallAccepted(call_id) => SignalingEvent::CallAccepted { call_id },
        RustSignalingEvent::CallRejected { call_id, reason } => {
            SignalingEvent::CallRejected { call_id, reason }
        }
        RustSignalingEvent::CallEnded(call_id) => SignalingEvent::CallEnded { call_id },
        RustSignalingEvent::CallStateChanged(call_id, state) => SignalingEvent::CallStateChanged {
            call_id,
            state: call_state_to_dto(state),
        },
        RustSignalingEvent::IceCandidateReceived(call_id, candidate) => {
            SignalingEvent::IceCandidateReceived {
                call_id,
                candidate: ice_candidate_to_dto(&candidate),
            }
        }
        RustSignalingEvent::SdpReceived { call_id, sdp, .. } => {
            SignalingEvent::SdpReceived { call_id, sdp }
        }
        RustSignalingEvent::Error { call_id, error } => SignalingEvent::Error {
            call_id,
            error: error.into(),
        },
    }
}

const fn message_type_to_dto(mt: core::MessageType) -> MessageType {
    match mt {
        core::MessageType::Text => MessageType::Text,
        core::MessageType::Image => MessageType::Image,
        core::MessageType::Video => MessageType::Video,
        core::MessageType::File => MessageType::File,
        core::MessageType::Voice => MessageType::Voice,
        core::MessageType::Call => MessageType::Call,
        core::MessageType::GroupMessage => MessageType::GroupMessage,
    }
}

const fn message_type_from_dto(mt: MessageType) -> core::MessageType {
    match mt {
        MessageType::Text => core::MessageType::Text,
        MessageType::Image => core::MessageType::Image,
        MessageType::Video => core::MessageType::Video,
        MessageType::File => core::MessageType::File,
        MessageType::Voice => core::MessageType::Voice,
        MessageType::Call => core::MessageType::Call,
        MessageType::GroupMessage => core::MessageType::GroupMessage,
    }
}

const fn message_status_to_dto(status: core::MessageStatus) -> MessageStatus {
    match status {
        core::MessageStatus::Sending => MessageStatus::Sending,
        core::MessageStatus::Sent => MessageStatus::Sent,
        core::MessageStatus::Delivered => MessageStatus::Delivered,
        core::MessageStatus::Read => MessageStatus::Read,
        core::MessageStatus::Failed => MessageStatus::Failed,
    }
}

const fn group_role_to_dto(role: core::GroupRole) -> GroupRole {
    match role {
        core::GroupRole::Owner => GroupRole::Owner,
        core::GroupRole::Admin => GroupRole::Admin,
        core::GroupRole::Member => GroupRole::Member,
    }
}

const fn group_role_from_dto(role: GroupRole) -> core::GroupRole {
    match role {
        GroupRole::Owner => core::GroupRole::Owner,
        GroupRole::Admin => core::GroupRole::Admin,
        GroupRole::Member => core::GroupRole::Member,
    }
}

fn message_to_dto(message: &core::StoredMessage) -> Message {
    Message {
        id: message.id.clone(),
        conversation_id: message.conversation_id.clone(),
        sender: IdentityPublicKey {
            bytes: message.sender.clone(),
        },
        content: message.content.clone(),
        message_type: message_type_to_dto(message.message_type),
        timestamp: message.timestamp,
        is_read: message.is_read,
        is_delivered: message.is_delivered,
        status: message_status_to_dto(message.status),
        attachments: message.attachments.clone(),
        ratchet_header: message.ratchet_header.as_ref().map(ratchet_header_to_dto),
    }
}

fn group_to_dto(group: &core::StoredGroup) -> Group {
    Group {
        id: group.id.clone(),
        name: group.name.clone(),
        creator: IdentityPublicKey {
            bytes: group.creator.clone(),
        },
        members: group
            .members
            .iter()
            .map(|m| GroupMember {
                identity: IdentityPublicKey {
                    bytes: m.identity.clone(),
                },
                alias: m.alias.clone(),
                role: group_role_to_dto(m.role),
                joined_at: m.joined_at,
            })
            .collect(),
        created_at: group.created_at,
        updated_at: group.updated_at,
    }
}

fn group_member_from_dto(dto: GroupMember) -> core::StoredGroupMember {
    core::StoredGroupMember {
        identity: dto.identity.bytes,
        alias: dto.alias,
        role: group_role_from_dto(dto.role),
        joined_at: dto.joined_at,
    }
}

fn capabilities_to_dto(caps: &core::PeerCapabilities) -> PeerCapabilities {
    PeerCapabilities {
        supports_voice: caps.supports_voice,
        supports_video: caps.supports_video,
        supports_screen_share: caps.supports_screen_share,
        supports_file_transfer: caps.supports_file_transfer,
        supports_groups: caps.supports_groups,
        max_video_resolution: caps.max_video_resolution.clone(),
        supported_codecs: caps.supported_codecs.clone(),
    }
}

fn capabilities_from_dto(dto: PeerCapabilities) -> core::PeerCapabilities {
    core::PeerCapabilities {
        supports_voice: dto.supports_voice,
        supports_video: dto.supports_video,
        supports_screen_share: dto.supports_screen_share,
        supports_file_transfer: dto.supports_file_transfer,
        supports_groups: dto.supports_groups,
        max_video_resolution: dto.max_video_resolution,
        supported_codecs: dto.supported_codecs,
    }
}

// ============================================================================
// Shared core state
// ============================================================================

#[derive(Default)]
struct Callbacks {
    p2p: Option<Box<dyn P2PEventCallback>>,
    media: Option<Box<dyn MediaEventCallback>>,
    signaling: Option<Box<dyn SignalingEventCallback>>,
    call: Option<Box<dyn CallEventCallback>>,
    message: Option<Box<dyn MessageEventCallback>>,
}

struct StoreHandle {
    store: Store,
    path: PathBuf,
    key: [u8; 32],
}

/// State shared by every manager. One instance per `Yzchat`.
struct Core {
    runtime: tokio::runtime::Runtime,
    store: Mutex<Option<StoreHandle>>,
    p2p: tokio::sync::Mutex<RustP2PManager>,
    media: Mutex<RustMediaManager>,
    callbacks: Mutex<Callbacks>,
    /// Call configs by call id (for media lifecycle), and final
    /// states of ended calls so `call_state` stays truthful after
    /// the signaling layer drops the call.
    call_configs: Mutex<HashMap<String, CallConfig>>,
    ended_calls: Mutex<HashMap<String, CallState>>,
    forwarder_started: Mutex<bool>,
}

impl Core {
    fn new() -> Arc<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio runtime creation cannot fail");
        // Random node identity until initialize() loads the
        // persisted one; node_id() works before initialize.
        let p2p = RustP2PManager::new().expect("P2P manager creation cannot fail");
        Arc::new(Self {
            runtime,
            store: Mutex::new(None),
            p2p: tokio::sync::Mutex::new(p2p),
            media: Mutex::new(RustMediaManager::new()),
            callbacks: Mutex::new(Callbacks::default()),
            call_configs: Mutex::new(HashMap::new()),
            ended_calls: Mutex::new(HashMap::new()),
            forwarder_started: Mutex::new(false),
        })
    }

    /// Run `f` against the store and persist afterwards. The store
    /// mutex is held for the whole operation; `f` must not call
    /// back into FFI methods that need the store.
    fn with_store<T>(
        &self,
        f: impl FnOnce(&mut Store) -> Result<T, CoreStoreError>,
    ) -> Result<T, CoreError> {
        let mut guard = self.store.lock().expect("store mutex poisoned");
        let handle = guard.as_mut().ok_or(CoreError::NotInitialized)?;
        let result = f(&mut handle.store).map_err(CoreError::from)?;
        handle
            .store
            .save(&handle.path, &handle.key)
            .map_err(CoreError::from)?;
        drop(guard);
        Ok(result)
    }

    /// Read-only store access without persisting.
    fn read_store<T>(&self, f: impl FnOnce(&Store) -> T) -> Result<T, CoreError> {
        let guard = self.store.lock().expect("store mutex poisoned");
        let handle = guard.as_ref().ok_or(CoreError::NotInitialized)?;
        let value = f(&handle.store);
        drop(guard);
        Ok(value)
    }

    fn is_initialized(&self) -> bool {
        self.store.lock().expect("store mutex poisoned").is_some()
    }

    /// Convert core events to DTOs (needs store lookups for
    /// conversation/group records) and invoke the message callback.
    fn dispatch_core_events(&self, events: Vec<CoreEvent>) {
        if events.is_empty() {
            return;
        }
        let dto_events: Vec<MessageEvent> = {
            let guard = self.store.lock().expect("store mutex poisoned");
            let Some(handle) = guard.as_ref() else {
                return;
            };
            let store = &handle.store;
            let dto_events = events
                .into_iter()
                .filter_map(|event| match event {
                    CoreEvent::MessageReceived(message) => Some(MessageEvent::MessageReceived {
                        message: message_to_dto(&message),
                    }),
                    CoreEvent::ConversationUpdated(id) => {
                        store
                            .get_conversation(&id)
                            .map(|conv| MessageEvent::ConversationUpdated {
                                conversation: Self::conversation_to_dto(store, &conv),
                            })
                    }
                    CoreEvent::MessageStatusChanged {
                        conversation_id,
                        message_id,
                        status,
                    } => Some(MessageEvent::MessageStatusChanged {
                        conversation_id,
                        message_id,
                        status: message_status_to_dto(status),
                    }),
                    CoreEvent::GroupUpdated(id) => {
                        store
                            .get_group(&id)
                            .map(|group| MessageEvent::GroupUpdated {
                                group: group_to_dto(&group),
                            })
                    }
                })
                .collect::<Vec<_>>();
            drop(guard);
            dto_events
        };
        let callbacks = self.callbacks.lock().expect("callbacks mutex poisoned");
        if let Some(callback) = &callbacks.message {
            for event in dto_events {
                callback.on_event(event);
            }
        }
    }

    fn conversation_to_dto(store: &Store, conv: &core::StoredConversation) -> Conversation {
        Conversation {
            id: conv.id.clone(),
            peer_identity: IdentityPublicKey {
                bytes: conv.peer_identity.clone(),
            },
            peer_node_id: store
                .get_contact(&conv.peer_identity)
                .and_then(|c| c.node_id),
            last_message: store.last_message(&conv.id).map(|m| message_to_dto(&m)),
            unread_count: conv.unread_count,
            updated_at: conv.updated_at,
        }
    }

    fn contact_to_dto(contact: &core::StoredContact, online_nodes: &[Vec<u8>]) -> Contact {
        Contact {
            identity: IdentityPublicKey {
                bytes: contact.identity.clone(),
            },
            alias: contact.alias.clone(),
            node_id: contact.node_id.clone(),
            is_online: contact
                .node_id
                .as_ref()
                .is_some_and(|node| online_nodes.contains(node)),
            last_seen: contact.last_seen,
            capabilities: capabilities_to_dto(&contact.capabilities),
        }
    }

    /// Flush queued outbox envelopes to connected peers, FIFO per
    /// peer; stop at the first failure for a peer so ordering (key
    /// distribution before group messages) is preserved. Async:
    /// call from the runtime or via `block_on`.
    async fn flush_outbox(self: &Arc<Self>) {
        let entries = {
            let guard = self.store.lock().expect("store mutex poisoned");
            let Some(handle) = guard.as_ref() else {
                return;
            };
            let entries = handle.store.outbox_all();
            drop(guard);
            entries
        };
        if entries.is_empty() {
            return;
        }
        // Resolve recipient node ids from contacts.
        let node_ids: HashMap<Vec<u8>, Vec<u8>> = {
            let guard = self.store.lock().expect("store mutex poisoned");
            let Some(handle) = guard.as_ref() else {
                return;
            };
            let node_ids = handle
                .store
                .list_contacts()
                .into_iter()
                .filter_map(|c| c.node_id.map(|node| (c.identity, node)))
                .collect();
            drop(guard);
            node_ids
        };

        let mut blocked_peers: Vec<Vec<u8>> = Vec::new();
        let mut sent_ids: Vec<String> = Vec::new();
        {
            let p2p = self.p2p.lock().await;
            if !p2p.is_running() {
                return;
            }
            for entry in &entries {
                if blocked_peers.contains(&entry.peer_identity) {
                    continue;
                }
                let Some(node_id) = node_ids.get(&entry.peer_identity) else {
                    blocked_peers.push(entry.peer_identity.clone());
                    continue;
                };
                if !p2p.is_connected(node_id) {
                    blocked_peers.push(entry.peer_identity.clone());
                    continue;
                }
                match p2p.send(node_id.clone(), &entry.envelope).await {
                    Ok(()) => sent_ids.push(entry.id.clone()),
                    Err(e) => {
                        tracing::warn!("outbox flush to peer failed: {e}");
                        blocked_peers.push(entry.peer_identity.clone());
                    }
                }
            }
        }
        if sent_ids.is_empty() {
            return;
        }
        let mut events = Vec::new();
        let persist_result = self.with_store(|store| {
            for id in &sent_ids {
                events.extend(store.confirm_outbox_sent(id));
            }
            Ok(())
        });
        if let Err(e) = persist_result {
            tracing::error!("outbox confirm persist failed: {e:?}");
        }
        self.dispatch_core_events(events);
    }

    /// Spawn the P2P event forwarder once. Must be called after the
    /// P2P manager exists; the receiver is taken from the current
    /// manager, so call again after the manager is replaced
    /// (initialize/import) before first start.
    fn ensure_forwarder(self: &Arc<Self>) {
        {
            let started = self
                .forwarder_started
                .lock()
                .expect("forwarder mutex poisoned");
            if *started {
                return;
            }
            drop(started);
        }
        let receiver = self.runtime.block_on(async {
            let mut p2p = self.p2p.lock().await;
            p2p.take_event_receiver()
        });
        let Some(mut receiver) = receiver else {
            return;
        };
        *self
            .forwarder_started
            .lock()
            .expect("forwarder mutex poisoned") = true;
        let core = Arc::clone(self);
        self.runtime.spawn(async move {
            while let Some(event) = receiver.recv().await {
                core.handle_p2p_event(event).await;
            }
        });
    }

    async fn handle_p2p_event(self: &Arc<Self>, event: RustP2PEvent) {
        match event {
            RustP2PEvent::PeerConnected(peer) => {
                let _ = self.with_store(|store| {
                    store.touch_contact_by_node(&peer.node_id);
                    Ok(())
                });
                self.emit_p2p_event(P2PEvent::PeerConnected {
                    peer: Peer {
                        node_id: peer.node_id,
                        name: peer.name,
                        connected_at: peer.connected_at,
                    },
                });
                self.flush_outbox().await;
            }
            RustP2PEvent::PeerDisconnected(node_id) => {
                let _ = self.with_store(|store| {
                    store.touch_contact_by_node(&node_id);
                    Ok(())
                });
                self.emit_p2p_event(P2PEvent::PeerDisconnected { node_id });
            }
            RustP2PEvent::IncomingStream { from, stream_id } => {
                self.emit_p2p_event(P2PEvent::IncomingStream { from, stream_id });
            }
            RustP2PEvent::IncomingMessage(message) => {
                // Core envelope first; a payload that is not a core
                // envelope still surfaces to the app callback.
                let result = self.with_store(|store| {
                    store.receive_envelope(&message.payload, Some(&message.from))
                });
                match result {
                    Ok(events) => {
                        self.dispatch_core_events(events);
                        // Receipts/group distributions may be queued.
                        self.flush_outbox().await;
                    }
                    Err(CoreError::NotInitialized) => {
                        self.emit_p2p_event(P2PEvent::IncomingMessage {
                            message: RawIncomingMessage {
                                from: message.from,
                                payload: message.payload,
                            },
                        });
                    }
                    Err(e) => {
                        tracing::warn!("incoming envelope rejected: {e:?}");
                        self.emit_p2p_event(P2PEvent::IncomingMessage {
                            message: RawIncomingMessage {
                                from: message.from,
                                payload: message.payload,
                            },
                        });
                    }
                }
            }
            RustP2PEvent::Signaling(signaling_event) => {
                self.handle_signaling_event(signaling_event);
            }
            RustP2PEvent::Error(error) => {
                self.emit_p2p_event(P2PEvent::Error {
                    error: error.into(),
                });
            }
        }
    }

    fn emit_p2p_event(&self, event: P2PEvent) {
        let callbacks = self.callbacks.lock().expect("callbacks mutex poisoned");
        if let Some(callback) = &callbacks.p2p {
            callback.on_event(event);
        }
    }

    fn emit_call_event(&self, event: CallEvent) {
        let callbacks = self.callbacks.lock().expect("callbacks mutex poisoned");
        if let Some(callback) = &callbacks.call {
            callback.on_event(event);
        }
    }

    /// Map a signaling event to the signaling callback and the
    /// high-level call callback, driving media lifecycle.
    fn handle_signaling_event(&self, event: RustSignalingEvent) {
        // Call-facade mapping first (needs the typed event).
        match &event {
            RustSignalingEvent::IncomingCall(info) => {
                self.emit_call_event(CallEvent::IncomingCall {
                    call_id: info.call_id.clone(),
                    from: info.peer_id.clone(),
                    call_type: call_type_to_dto(&info.call_type),
                });
            }
            RustSignalingEvent::CallAccepted(call_id) => {
                self.emit_call_event(CallEvent::RemoteAnswered {
                    call_id: call_id.clone(),
                });
            }
            RustSignalingEvent::CallRejected { call_id, .. } => {
                self.finish_call_media(call_id, CallState::Ended);
                self.emit_call_event(CallEvent::RemoteRejected {
                    call_id: call_id.clone(),
                });
            }
            RustSignalingEvent::CallEnded(call_id) => {
                self.finish_call_media(call_id, CallState::Ended);
                self.emit_call_event(CallEvent::RemoteEnded {
                    call_id: call_id.clone(),
                });
            }
            RustSignalingEvent::CallStateChanged(call_id, state) => {
                let dto_state = call_state_to_dto(*state);
                if dto_state == CallState::Connected {
                    self.start_call_media_if_configured(call_id);
                }
                if matches!(dto_state, CallState::Ended | CallState::Failed) {
                    self.finish_call_media(call_id, dto_state);
                }
                self.emit_call_event(CallEvent::StateChanged {
                    call_id: call_id.clone(),
                    state: dto_state,
                });
            }
            RustSignalingEvent::Error { call_id, error } => {
                self.emit_call_event(CallEvent::Error {
                    call_id: call_id.clone(),
                    error: CallError::SignalingFailed {
                        reason: error.to_string(),
                    },
                });
            }
            RustSignalingEvent::IceCandidateReceived(..)
            | RustSignalingEvent::SdpReceived { .. } => {}
        }
        let callbacks = self.callbacks.lock().expect("callbacks mutex poisoned");
        if let Some(callback) = &callbacks.signaling {
            callback.on_event(signaling_event_to_dto(event));
        }
    }

    fn start_call_media_if_configured(&self, call_id: &str) {
        let config = {
            let configs = self.call_configs.lock().expect("call configs poisoned");
            configs.get(call_id).cloned()
        };
        let Some(config) = config else {
            return;
        };
        let mut media = self.media.lock().expect("media mutex poisoned");
        if media.has_call(call_id) {
            return;
        }
        match media.start_call_media(call_config_to_rust(&config)) {
            Ok(()) => {
                drop(media);
                self.emit_call_event(CallEvent::MediaStarted {
                    call_id: call_id.to_string(),
                });
            }
            Err(e) => {
                drop(media);
                self.emit_call_event(CallEvent::Error {
                    call_id: call_id.to_string(),
                    error: CallError::MediaNegotiationFailed {
                        reason: e.to_string(),
                    },
                });
            }
        }
    }

    fn finish_call_media(&self, call_id: &str, final_state: CallState) {
        let had_config = self
            .call_configs
            .lock()
            .expect("call configs poisoned")
            .remove(call_id)
            .is_some();
        self.ended_calls
            .lock()
            .expect("ended calls poisoned")
            .insert(call_id.to_string(), final_state);
        let mut media = self.media.lock().expect("media mutex poisoned");
        if media.has_call(call_id) {
            let _ = media.stop_call_media(call_id);
            drop(media);
            self.emit_call_event(CallEvent::MediaStopped {
                call_id: call_id.to_string(),
            });
        } else if had_config {
            drop(media);
            self.emit_call_event(CallEvent::MediaStopped {
                call_id: call_id.to_string(),
            });
        }
    }
}

fn call_config_to_rust(config: &CallConfig) -> yzchat_media::CallConfig {
    yzchat_media::CallConfig {
        call_id: config.call_id.clone(),
        peer_id: config.peer_id.clone(),
        audio_enabled: config.audio_enabled,
        video_enabled: config.video_enabled,
        screen_share_enabled: config.screen_share_enabled,
        audio_sample_rate: config.audio_sample_rate,
        audio_channels: config.audio_channels,
        video_width: config.video_width,
        video_height: config.video_height,
        video_bitrate_kbps: config.video_bitrate_kbps,
    }
}

// ============================================================================
// CryptoManager (stateless primitives)
// ============================================================================

// Stateless primitive layer: UDL methods take &self but
// use no state, and DTO arguments are passed by value.
#[allow(clippy::needless_pass_by_value, clippy::unused_self)]
impl CryptoManager {
    fn version(&self) -> String {
        env!("CARGO_PKG_VERSION").to_string()
    }

    fn generate_identity(&self) -> Result<HybridSignKeypair, CryptoError> {
        Ok(sign_keypair_to_dto(&HybridSign::generate()?))
    }

    fn export_identity_public(&self, key: HybridSignKeypair) -> IdentityPublicKey {
        IdentityPublicKey {
            bytes: sign_keypair_from_dto(key).verify_key_bytes(),
        }
    }

    fn export_identity_secret(&self, key: HybridSignKeypair) -> IdentitySecretKey {
        IdentitySecretKey {
            bytes: sign_keypair_from_dto(key).secret_key_bytes(),
        }
    }

    fn import_identity(
        &self,
        public_key: IdentityPublicKey,
        secret_key: IdentitySecretKey,
    ) -> Result<HybridSignKeypair, CryptoError> {
        // IdentityPublicKey bytes are the full hybrid verify key
        // (ML-DSA-65 pk || Ed25519 pk); from_bytes wants the ML-DSA
        // public key, which cannot be recovered from the secret.
        if public_key.bytes.len() != sizes::HYBRID_SIGN_PUBLIC {
            return Err(CryptoError::InvalidKeySize {
                expected: sizes::HYBRID_SIGN_PUBLIC as u64,
                actual: public_key.bytes.len() as u64,
            });
        }
        Ok(sign_keypair_to_dto(&RustSignKeypair::from_bytes(
            &public_key.bytes[..sizes::MLDSA65_PUBLIC],
            &secret_key.bytes,
        )?))
    }

    fn sign_message(
        &self,
        key: HybridSignKeypair,
        message: Vec<u8>,
        domain: Vec<u8>,
    ) -> Result<HybridSignature, CryptoError> {
        let keypair = sign_keypair_from_dto(key);
        Ok(signature_to_dto(&HybridSign::sign(
            &keypair, &message, &domain,
        )?))
    }

    fn verify_identity(
        &self,
        verify_key: HybridVerifyKey,
        message: Vec<u8>,
        signature: HybridSignature,
        domain: Vec<u8>,
    ) -> bool {
        HybridSign::verify(
            &verify_key_from_dto(verify_key),
            &message,
            &signature_from_dto(signature),
            &domain,
        )
        .is_ok()
    }

    fn generate_kem_keypair(&self) -> Result<HybridKemKeypair, CryptoError> {
        Ok(kem_keypair_to_dto(&HybridKem::generate()?))
    }

    fn kem_encapsulate(
        &self,
        public_key: HybridKemPublicKey,
    ) -> Result<KemEncapsulation, CryptoError> {
        let (ciphertext, shared_secret) = HybridKem::encapsulate(&kem_public_from_dto(public_key))?;
        Ok(KemEncapsulation {
            ciphertext: kem_ciphertext_to_dto(&ciphertext),
            shared_secret: HybridKemSharedSecret {
                bytes: shared_secret.as_ref().to_vec(),
            },
        })
    }

    fn kem_decapsulate(
        &self,
        secret_key: HybridKemSecretKey,
        ciphertext: HybridKemCiphertext,
    ) -> Result<HybridKemSharedSecret, CryptoError> {
        let shared_secret = HybridKem::decapsulate(
            &kem_secret_from_dto(secret_key),
            &kem_ciphertext_from_dto(ciphertext),
        )?;
        Ok(HybridKemSharedSecret {
            bytes: shared_secret.as_ref().to_vec(),
        })
    }

    fn sign_pre_key(
        &self,
        identity: HybridSignKeypair,
        key_id: u32,
        public_key: EncryptionPublicKey,
    ) -> Result<SignedPreKey, CryptoError> {
        let identity = sign_keypair_from_dto(identity);
        let public_key = crypto_types::EncryptionPublicKey(public_key.bytes);
        let signature = HybridSign::sign(
            &identity,
            &pqxdh::prekey_signing_payload(key_id, &public_key),
            domain::IDENTITY_BINDING,
        )?;
        Ok(signed_prekey_to_dto(&crypto_types::SignedPreKey {
            key_id,
            public_key,
            signature,
            timestamp: now_millis(),
        }))
    }

    fn sign_one_time_pre_key(
        &self,
        identity: HybridSignKeypair,
        key_id: u32,
        public_key: EncryptionPublicKey,
    ) -> Result<PreKey, CryptoError> {
        let identity = sign_keypair_from_dto(identity);
        let public_key = crypto_types::EncryptionPublicKey(public_key.bytes);
        let signature = HybridSign::sign(
            &identity,
            &pqxdh::prekey_signing_payload(key_id, &public_key),
            domain::IDENTITY_BINDING,
        )?;
        Ok(prekey_to_dto(&crypto_types::PreKey {
            key_id,
            public_key,
            signature,
            timestamp: now_millis(),
        }))
    }

    fn create_key_bundle(
        &self,
        identity: HybridSignKeypair,
        signed_pre_key: SignedPreKey,
        one_time_pre_keys: Vec<PreKey>,
    ) -> Result<KeyBundle, CryptoError> {
        let identity = sign_keypair_from_dto(identity);
        let bundle = crypto_types::KeyBundle {
            identity_key: crypto_types::IdentityPublicKey(identity.verify_key_bytes()),
            signed_pre_key: signed_prekey_from_dto(signed_pre_key),
            one_time_pre_keys: one_time_pre_keys.into_iter().map(prekey_from_dto).collect(),
            timestamp: now_millis(),
        };
        // Fail closed: never publish a bundle whose pre-key
        // signatures do not verify against the identity.
        let verify_key = identity.verify_key();
        let check = |key_id: u32,
                     public_key: &crypto_types::EncryptionPublicKey,
                     signature: &RustSignature|
         -> Result<(), CryptoError> {
            HybridSign::verify(
                &verify_key,
                &pqxdh::prekey_signing_payload(key_id, public_key),
                signature,
                domain::IDENTITY_BINDING,
            )
            .map_err(|_| CryptoError::SignatureVerificationFailed {
                reason: format!("pre-key {key_id} signature does not verify"),
            })
        };
        check(
            bundle.signed_pre_key.key_id,
            &bundle.signed_pre_key.public_key,
            &bundle.signed_pre_key.signature,
        )?;
        for opk in &bundle.one_time_pre_keys {
            check(opk.key_id, &opk.public_key, &opk.signature)?;
        }
        Ok(bundle_to_dto(&bundle))
    }

    fn x3dh_initiate(
        &self,
        our_identity: HybridSignKeypair,
        their_bundle: KeyBundle,
    ) -> Result<PqxdhInitiation, CryptoError> {
        let identity = sign_keypair_from_dto(our_identity);
        let bundle = bundle_from_dto(their_bundle);
        let (state, initial_message) = pqxdh::initiate(&identity, &bundle)?;
        Ok(PqxdhInitiation {
            state: ratchet_state_to_dto(&state),
            initial_message,
        })
    }

    fn x3dh_respond(
        &self,
        our_identity: HybridSignKeypair,
        our_signed_pre_key: HybridKemKeypair,
        our_one_time_pre_keys: Vec<OneTimePreKeySecret>,
        initial_message: Vec<u8>,
    ) -> Result<PqxdhResponse, CryptoError> {
        let identity = sign_keypair_from_dto(our_identity);
        let signed_prekey = kem_keypair_from_dto(our_signed_pre_key);
        let one_time_prekeys: Vec<(u32, RustKemKeypair)> = our_one_time_pre_keys
            .into_iter()
            .map(|opk| (opk.key_id, kem_keypair_from_dto(opk.keypair)))
            .collect();
        let (state, their_identity, _consumed) = pqxdh::respond_with_keypairs(
            &identity,
            &signed_prekey,
            &one_time_prekeys,
            &initial_message,
        )?;
        Ok(PqxdhResponse {
            state: ratchet_state_to_dto(&state),
            their_identity: IdentityPublicKey {
                bytes: their_identity,
            },
        })
    }

    fn ratchet_initialize(
        &self,
        shared_secret: HybridKemSharedSecret,
        is_initiator: bool,
    ) -> Result<RatchetState, CryptoError> {
        let secret = RustKemSharedSecret(key32(shared_secret.bytes)?);
        Ok(ratchet_state_to_dto(&DoubleRatchet::initialize(
            &secret,
            is_initiator,
        )?))
    }

    fn ratchet_encrypt(
        &self,
        state: RatchetState,
        plaintext: Vec<u8>,
        associated_data: Vec<u8>,
    ) -> Result<RatchetEncryptResult, CryptoError> {
        let mut state = ratchet_state_from_dto(state)?;
        let message = DoubleRatchet::encrypt(&mut state, &plaintext, &associated_data)?;
        Ok(RatchetEncryptResult {
            state: ratchet_state_to_dto(&state),
            message: ratchet_message_to_dto(&message),
        })
    }

    fn ratchet_decrypt(
        &self,
        state: RatchetState,
        message: RatchetMessage,
        associated_data: Vec<u8>,
    ) -> Result<RatchetDecryptResult, CryptoError> {
        let mut state = ratchet_state_from_dto(state)?;
        let plaintext = DoubleRatchet::decrypt(
            &mut state,
            &ratchet_message_from_dto(message),
            &associated_data,
        )?;
        Ok(RatchetDecryptResult {
            state: ratchet_state_to_dto(&state),
            plaintext,
        })
    }

    fn ratchet_serialize(&self, state: RatchetState) -> Result<Vec<u8>, CryptoError> {
        let state = ratchet_state_from_dto(state)?;
        serde_json::to_vec(&state).map_err(|e| CryptoError::SerializationError {
            reason: e.to_string(),
        })
    }

    fn ratchet_deserialize(&self, data: Vec<u8>) -> Result<RatchetState, CryptoError> {
        let state: RustRatchetState =
            serde_json::from_slice(&data).map_err(|e| CryptoError::SerializationError {
                reason: e.to_string(),
            })?;
        Ok(ratchet_state_to_dto(&state))
    }

    fn chacha20poly1305_encrypt(
        &self,
        key: Vec<u8>,
        nonce: Vec<u8>,
        plaintext: Vec<u8>,
        aad: Vec<u8>,
    ) -> Result<Vec<u8>, CryptoError> {
        let cipher = aead_cipher(&key, &nonce)?;
        cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::EncryptionFailed)
    }

    fn chacha20poly1305_decrypt(
        &self,
        key: Vec<u8>,
        nonce: Vec<u8>,
        ciphertext: Vec<u8>,
        aad: Vec<u8>,
    ) -> Result<Vec<u8>, CryptoError> {
        let cipher = aead_cipher(&key, &nonce)?;
        cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)
    }

    fn random_bytes(&self, len: u32) -> Vec<u8> {
        let mut buf = vec![0u8; len as usize];
        yzchat_crypto::random_bytes(&mut buf);
        buf
    }

    fn constant_time_eq(&self, a: Vec<u8>, b: Vec<u8>) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (x, y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        diff == 0
    }
}

fn aead_cipher(key: &[u8], nonce: &[u8]) -> Result<ChaCha20Poly1305, CryptoError> {
    if key.len() != sizes::CHACHA20POLY1305_KEY {
        return Err(CryptoError::InvalidKeySize {
            expected: sizes::CHACHA20POLY1305_KEY as u64,
            actual: key.len() as u64,
        });
    }
    if nonce.len() != sizes::CHACHA20POLY1305_NONCE {
        return Err(CryptoError::InvalidKeySize {
            expected: sizes::CHACHA20POLY1305_NONCE as u64,
            actual: nonce.len() as u64,
        });
    }
    ChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::InvalidKeyFormat)
}

// ============================================================================
// P2PManager
// ============================================================================

// UniFFI UDL signatures pass DTOs by value; the foreign
// side owns them, so needless_pass_by_value does not apply.
#[allow(clippy::needless_pass_by_value)]
impl P2PManager {
    fn start(&self) -> Result<(), P2PError> {
        if !self.core.is_initialized() {
            return Err(P2PError::NotInitialized);
        }
        self.core.ensure_forwarder();
        let core = Arc::clone(&self.core);
        self.core.runtime.block_on(async move {
            let mut p2p = core.p2p.lock().await;
            p2p.start().await.map_err(P2PError::from)
        })?;
        // Deliver anything queued while offline once peers connect;
        // flush now covers already-connected peers after restart.
        let core = Arc::clone(&self.core);
        self.core.runtime.spawn(async move {
            core.flush_outbox().await;
        });
        Ok(())
    }

    fn stop(&self) -> Result<(), P2PError> {
        let core = Arc::clone(&self.core);
        self.core.runtime.block_on(async move {
            let mut p2p = core.p2p.lock().await;
            p2p.stop().await.map_err(P2PError::from)
        })
    }

    fn is_running(&self) -> bool {
        let core = Arc::clone(&self.core);
        self.core
            .runtime
            .block_on(async move { core.p2p.lock().await.is_running() })
    }

    fn node_id(&self) -> Vec<u8> {
        let core = Arc::clone(&self.core);
        self.core
            .runtime
            .block_on(async move { core.p2p.lock().await.node_id() })
    }

    // UDL declares [Throws=P2PError]; currently infallible.
    #[allow(clippy::unnecessary_wraps)]
    fn export_node_keypair(&self) -> Result<NodeKeypair, P2PError> {
        let core = Arc::clone(&self.core);
        Ok(self.core.runtime.block_on(async move {
            let p2p = core.p2p.lock().await;
            NodeKeypair {
                public_key: p2p.node_id(),
                secret_key: p2p.export_secret_key().to_vec(),
            }
        }))
    }

    fn import_node_keypair(
        &self,
        public_key: Vec<u8>,
        secret_key: Vec<u8>,
    ) -> Result<(), P2PError> {
        let secret: [u8; 32] = secret_key
            .try_into()
            .map_err(|v: Vec<u8>| P2PError::Other {
                reason: format!("node secret key has {} bytes, expected 32", v.len()),
            })?;
        let replacement = RustP2PManager::with_secret_key(secret).map_err(P2PError::from)?;
        if replacement.node_id() != public_key {
            return Err(P2PError::Other {
                reason: "node public key does not match secret key".into(),
            });
        }
        let core = Arc::clone(&self.core);
        self.core.runtime.block_on(async move {
            let mut p2p = core.p2p.lock().await;
            if p2p.is_running() {
                return Err(P2PError::AlreadyStarted);
            }
            *p2p = replacement;
            drop(p2p);
            Ok(())
        })?;
        // The event receiver belonged to the old manager.
        *self
            .core
            .forwarder_started
            .lock()
            .expect("forwarder mutex poisoned") = false;
        // Persist the imported identity when the store exists.
        if self.core.is_initialized() {
            self.core
                .with_store(|store| {
                    store.set_node_secret_key(secret);
                    Ok(())
                })
                .map_err(|e| P2PError::Other {
                    reason: format!("persist node key: {e:?}"),
                })?;
        }
        Ok(())
    }

    fn connect(&self, peer_node_id: Vec<u8>) -> Result<(), P2PError> {
        let core = Arc::clone(&self.core);
        self.core.runtime.block_on(async move {
            let p2p = core.p2p.lock().await;
            p2p.connect(peer_node_id).await.map_err(P2PError::from)
        })?;
        let core = Arc::clone(&self.core);
        self.core.runtime.spawn(async move {
            core.flush_outbox().await;
        });
        Ok(())
    }

    fn disconnect(&self, peer_node_id: Vec<u8>) -> Result<(), P2PError> {
        let core = Arc::clone(&self.core);
        self.core.runtime.block_on(async move {
            let p2p = core.p2p.lock().await;
            p2p.disconnect(peer_node_id).await.map_err(P2PError::from)
        })
    }

    fn is_connected(&self, peer_node_id: Vec<u8>) -> bool {
        let core = Arc::clone(&self.core);
        self.core
            .runtime
            .block_on(async move { core.p2p.lock().await.is_connected(&peer_node_id) })
    }

    fn connected_peers(&self) -> Vec<Peer> {
        let core = Arc::clone(&self.core);
        self.core.runtime.block_on(async move {
            core.p2p
                .lock()
                .await
                .peer_list()
                .into_iter()
                .map(|peer| Peer {
                    node_id: peer.node_id,
                    name: peer.name,
                    connected_at: peer.connected_at,
                })
                .collect()
        })
    }

    fn send(&self, peer_node_id: Vec<u8>, payload: Vec<u8>) -> Result<(), P2PError> {
        let core = Arc::clone(&self.core);
        self.core.runtime.block_on(async move {
            let p2p = core.p2p.lock().await;
            p2p.send(peer_node_id, &payload)
                .await
                .map_err(P2PError::from)
        })
    }

    fn broadcast(&self, payload: Vec<u8>) -> Result<(), P2PError> {
        let core = Arc::clone(&self.core);
        self.core.runtime.block_on(async move {
            let p2p = core.p2p.lock().await;
            if !p2p.is_running() {
                return Err(P2PError::NotStarted);
            }
            let peers = p2p.peers();
            if peers.is_empty() {
                return Err(P2PError::PeerNotConnected);
            }
            let mut last_error = None;
            let mut delivered = 0usize;
            for peer in peers {
                match p2p.send(peer, &payload).await {
                    Ok(()) => delivered += 1,
                    Err(e) => last_error = Some(e),
                }
            }
            if delivered == 0 {
                return Err(last_error.map_or(P2PError::PeerNotConnected, P2PError::from));
            }
            Ok(())
        })
    }

    fn signaling(&self) -> Arc<SignalingManager> {
        Arc::new(SignalingManager {
            core: Arc::clone(&self.core),
        })
    }

    fn set_event_callback(&self, callback: Box<dyn P2PEventCallback>) {
        self.core
            .callbacks
            .lock()
            .expect("callbacks mutex poisoned")
            .p2p = Some(callback);
    }
}

// ============================================================================
// SignalingManager
// ============================================================================

impl SignalingManager {
    fn rust_signaling(&self) -> Arc<yzchat_p2p::SignalingManager> {
        let core = Arc::clone(&self.core);
        self.core
            .runtime
            .block_on(async move { core.p2p.lock().await.signaling() })
    }
}

// UniFFI UDL signatures pass DTOs by value; the foreign
// side owns them, so needless_pass_by_value does not apply.
#[allow(clippy::needless_pass_by_value)]
impl SignalingManager {
    fn initiate_call(
        &self,
        peer_id: Vec<u8>,
        call_type: CallType,
        local_sdp: String,
        local_ice_candidates: Vec<IceCandidate>,
    ) -> Result<String, SignalingError> {
        let signaling = self.rust_signaling();
        self.core.runtime.block_on(async move {
            signaling
                .initiate_call(
                    peer_id,
                    call_type_from_dto(call_type),
                    local_sdp,
                    local_ice_candidates
                        .into_iter()
                        .map(ice_candidate_from_dto)
                        .collect(),
                )
                .await
                .map_err(SignalingError::from)
        })
    }

    fn accept_call(
        &self,
        call_id: String,
        local_sdp: String,
        local_ice_candidates: Vec<IceCandidate>,
    ) -> Result<(), SignalingError> {
        let signaling = self.rust_signaling();
        self.core.runtime.block_on(async move {
            signaling
                .accept_call(
                    &call_id,
                    local_sdp,
                    local_ice_candidates
                        .into_iter()
                        .map(ice_candidate_from_dto)
                        .collect(),
                )
                .await
                .map_err(SignalingError::from)
        })
    }

    fn reject_call(&self, call_id: String, reason: String) -> Result<(), SignalingError> {
        let signaling = self.rust_signaling();
        self.core.runtime.block_on(async move {
            signaling
                .reject_call(&call_id, reason)
                .await
                .map_err(SignalingError::from)
        })
    }

    fn end_call(&self, call_id: String) -> Result<(), SignalingError> {
        let signaling = self.rust_signaling();
        self.core.runtime.block_on(async move {
            signaling
                .end_call(&call_id)
                .await
                .map_err(SignalingError::from)
        })
    }

    fn hold_call(&self, call_id: String, hold: bool) -> Result<(), SignalingError> {
        let signaling = self.rust_signaling();
        self.core.runtime.block_on(async move {
            signaling
                .hold_call(&call_id, hold)
                .await
                .map_err(SignalingError::from)
        })
    }

    fn send_ice_candidate(
        &self,
        call_id: String,
        candidate: IceCandidate,
    ) -> Result<(), SignalingError> {
        let signaling = self.rust_signaling();
        self.core.runtime.block_on(async move {
            signaling
                .send_ice_candidate(&call_id, ice_candidate_from_dto(candidate))
                .await
                .map_err(SignalingError::from)
        })
    }

    fn renegotiate(&self, call_id: String, new_sdp: String) -> Result<(), SignalingError> {
        let signaling = self.rust_signaling();
        self.core.runtime.block_on(async move {
            signaling
                .renegotiate(&call_id, new_sdp)
                .await
                .map_err(SignalingError::from)
        })
    }

    fn get_call(&self, call_id: String) -> Option<CallInfo> {
        let signaling = self.rust_signaling();
        self.core
            .runtime
            .block_on(async move { signaling.get_call(&call_id).await })
            .map(call_info_to_dto)
    }

    fn list_calls(&self) -> Vec<CallInfo> {
        let signaling = self.rust_signaling();
        self.core
            .runtime
            .block_on(async move { signaling.list_calls().await })
            .into_iter()
            .map(call_info_to_dto)
            .collect()
    }

    fn active_calls(&self) -> Vec<CallInfo> {
        let signaling = self.rust_signaling();
        self.core
            .runtime
            .block_on(async move { signaling.active_calls().await })
            .into_iter()
            .map(call_info_to_dto)
            .collect()
    }

    fn set_event_callback(&self, callback: Box<dyn SignalingEventCallback>) {
        self.core
            .callbacks
            .lock()
            .expect("callbacks mutex poisoned")
            .signaling = Some(callback);
    }
}

// ============================================================================
// MediaManager
// ============================================================================

// UniFFI UDL signatures pass DTOs by value; the foreign
// side owns them, so needless_pass_by_value does not apply.
#[allow(clippy::needless_pass_by_value)]
impl MediaManager {
    fn init_audio(&self, sample_rate: u32, channels: u16) -> Result<(), MediaError> {
        self.core
            .media
            .lock()
            .expect("media mutex poisoned")
            .init_audio(sample_rate, channels)
            .map_err(MediaError::from)
    }

    fn encode_audio(&self, samples: Vec<i16>) -> Result<Vec<u8>, MediaError> {
        let mut media = self.core.media.lock().expect("media mutex poisoned");
        let codec = media.audio_codec().ok_or(MediaError::NotInitialized)?;
        let result = codec.encode(&samples).map_err(|e| MediaError::CodecError {
            reason: format!("{e:#}"),
        });
        drop(media);
        result
    }

    fn decode_audio(&self, payload: Vec<u8>) -> Result<Vec<i16>, MediaError> {
        let mut media = self.core.media.lock().expect("media mutex poisoned");
        let codec = media.audio_codec().ok_or(MediaError::NotInitialized)?;
        let result = codec.decode(&payload).map_err(|e| MediaError::CodecError {
            reason: format!("{e:#}"),
        });
        drop(media);
        result
    }

    fn init_video_encoder(
        &self,
        width: u32,
        height: u32,
        bitrate_kbps: u32,
    ) -> Result<(), MediaError> {
        self.core
            .media
            .lock()
            .expect("media mutex poisoned")
            .init_video_encoder(width, height, bitrate_kbps)
            .map_err(MediaError::from)
    }

    fn encode_video(
        &self,
        y: Vec<u8>,
        u: Vec<u8>,
        v: Vec<u8>,
        keyframe: bool,
    ) -> Result<Vec<u8>, MediaError> {
        let mut media = self.core.media.lock().expect("media mutex poisoned");
        let encoder = media.video_encoder().ok_or(MediaError::NotInitialized)?;
        let result = encoder
            .encode(&y, &u, &v, keyframe)
            .map_err(|e| MediaError::EncoderError {
                reason: format!("{e:#}"),
            });
        drop(media);
        result
    }

    fn start_call_media(&self, config: CallConfig) -> Result<(), MediaError> {
        self.core
            .media
            .lock()
            .expect("media mutex poisoned")
            .start_call_media(call_config_to_rust(&config))
            .map_err(MediaError::from)
    }

    fn stop_call_media(&self, call_id: String) -> Result<(), MediaError> {
        self.core
            .media
            .lock()
            .expect("media mutex poisoned")
            .stop_call_media(&call_id)
            .map_err(MediaError::from)
    }

    fn encode_audio_for_call(
        &self,
        call_id: String,
        samples: Vec<i16>,
    ) -> Result<AudioFrame, MediaError> {
        let frame = self
            .core
            .media
            .lock()
            .expect("media mutex poisoned")
            .encode_audio(&call_id, &samples)
            .map_err(MediaError::from)?;
        let dto = AudioFrame {
            sequence: frame.sequence,
            timestamp: frame.timestamp,
            payload: frame.payload,
            sample_rate: frame.sample_rate,
            channels: frame.channels,
        };
        self.emit_media_event(MediaEvent::AudioFrameReady {
            call_id,
            frame: dto.clone(),
        });
        Ok(dto)
    }

    fn decode_audio_for_call(
        &self,
        call_id: String,
        payload: Vec<u8>,
    ) -> Result<Vec<i16>, MediaError> {
        let samples = self
            .core
            .media
            .lock()
            .expect("media mutex poisoned")
            .decode_audio(&call_id, &payload)
            .map_err(MediaError::from)?;
        self.emit_media_event(MediaEvent::AudioFrameDecoded {
            call_id,
            samples: samples.clone(),
        });
        Ok(samples)
    }

    fn encode_video_for_call(
        &self,
        call_id: String,
        y: Vec<u8>,
        u: Vec<u8>,
        v: Vec<u8>,
        keyframe: bool,
    ) -> Result<VideoFrame, MediaError> {
        let frame = self
            .core
            .media
            .lock()
            .expect("media mutex poisoned")
            .encode_video(&call_id, &y, &u, &v, keyframe)
            .map_err(MediaError::from)?;
        let dto = VideoFrame {
            sequence: frame.sequence,
            timestamp: frame.timestamp,
            payload: frame.payload,
            width: frame.width,
            height: frame.height,
            keyframe: frame.keyframe,
        };
        self.emit_media_event(MediaEvent::VideoFrameReady {
            call_id,
            frame: dto.clone(),
        });
        Ok(dto)
    }

    fn set_audio_muted(&self, call_id: String, muted: bool) -> Result<(), MediaError> {
        self.core
            .media
            .lock()
            .expect("media mutex poisoned")
            .set_audio_muted(&call_id, muted)
            .map_err(MediaError::from)
    }

    fn set_video_muted(&self, call_id: String, muted: bool) -> Result<(), MediaError> {
        self.core
            .media
            .lock()
            .expect("media mutex poisoned")
            .set_video_muted(&call_id, muted)
            .map_err(MediaError::from)
    }

    fn switch_camera(&self, call_id: String) -> Result<CameraFacing, MediaError> {
        let facing = self
            .core
            .media
            .lock()
            .expect("media mutex poisoned")
            .switch_camera(&call_id)
            .map_err(MediaError::from)?;
        Ok(match facing {
            yzchat_media::CameraFacing::Front => CameraFacing::Front,
            yzchat_media::CameraFacing::Back => CameraFacing::Back,
        })
    }

    fn set_event_callback(&self, callback: Box<dyn MediaEventCallback>) {
        self.core
            .callbacks
            .lock()
            .expect("callbacks mutex poisoned")
            .media = Some(callback);
    }
}

impl MediaManager {
    fn emit_media_event(&self, event: MediaEvent) {
        let callbacks = self
            .core
            .callbacks
            .lock()
            .expect("callbacks mutex poisoned");
        if let Some(callback) = &callbacks.media {
            callback.on_event(event);
        }
    }
}

// ============================================================================
// CallManager (signaling + media facade)
// ============================================================================

impl CallManager {
    fn rust_signaling(&self) -> Arc<yzchat_p2p::SignalingManager> {
        let core = Arc::clone(&self.core);
        self.core
            .runtime
            .block_on(async move { core.p2p.lock().await.signaling() })
    }

    fn p2p_running(&self) -> bool {
        let core = Arc::clone(&self.core);
        self.core
            .runtime
            .block_on(async move { core.p2p.lock().await.is_running() })
    }
}

// UniFFI UDL signatures pass DTOs by value; the foreign
// side owns them, so needless_pass_by_value does not apply.
#[allow(clippy::needless_pass_by_value)]
impl CallManager {
    fn initiate_call(
        &self,
        peer_id: Vec<u8>,
        call_type: CallType,
        config: CallConfig,
        local_sdp: String,
        local_ice_candidates: Vec<IceCandidate>,
    ) -> Result<String, CallError> {
        if !self.p2p_running() {
            return Err(CallError::PeerUnavailable);
        }
        let signaling = self.rust_signaling();
        let call_id = self
            .core
            .runtime
            .block_on(async move {
                signaling
                    .initiate_call(
                        peer_id,
                        call_type_from_dto(call_type),
                        local_sdp,
                        local_ice_candidates
                            .into_iter()
                            .map(ice_candidate_from_dto)
                            .collect(),
                    )
                    .await
            })
            .map_err(|e| CallError::SignalingFailed {
                reason: e.to_string(),
            })?;
        // The signaling layer owns the call id; media config is
        // stored under it (config.call_id from the caller is
        // replaced) and media starts when the call connects.
        let mut config = config;
        config.call_id.clone_from(&call_id);
        self.core
            .call_configs
            .lock()
            .expect("call configs poisoned")
            .insert(call_id.clone(), config);
        self.core.emit_call_event(CallEvent::StateChanged {
            call_id: call_id.clone(),
            state: CallState::Initiating,
        });
        Ok(call_id)
    }

    fn accept_call(
        &self,
        call_id: String,
        config: CallConfig,
        local_sdp: String,
        local_ice_candidates: Vec<IceCandidate>,
    ) -> Result<(), CallError> {
        let signaling = self.rust_signaling();
        let call_id_for_signaling = call_id.clone();
        self.core
            .runtime
            .block_on(async move {
                signaling
                    .accept_call(
                        &call_id_for_signaling,
                        local_sdp,
                        local_ice_candidates
                            .into_iter()
                            .map(ice_candidate_from_dto)
                            .collect(),
                    )
                    .await
            })
            .map_err(|e| match e {
                yzchat_p2p::SignalingError::PeerNotFound => CallError::CallNotFound {
                    call_id: call_id.clone(),
                },
                other => CallError::SignalingFailed {
                    reason: other.to_string(),
                },
            })?;
        let mut config = config;
        config.call_id.clone_from(&call_id);
        self.core
            .call_configs
            .lock()
            .expect("call configs poisoned")
            .insert(call_id.clone(), config);
        self.core.start_call_media_if_configured(&call_id);
        Ok(())
    }

    fn reject_call(&self, call_id: String, reason: String) -> Result<(), CallError> {
        let signaling = self.rust_signaling();
        let id = call_id.clone();
        self.core
            .runtime
            .block_on(async move { signaling.reject_call(&id, reason).await })
            .map_err(|e| CallError::SignalingFailed {
                reason: e.to_string(),
            })?;
        self.core.finish_call_media(&call_id, CallState::Ended);
        Ok(())
    }

    fn end_call(&self, call_id: String) -> Result<(), CallError> {
        let signaling = self.rust_signaling();
        let id = call_id.clone();
        self.core
            .runtime
            .block_on(async move { signaling.end_call(&id).await })
            .map_err(|e| CallError::SignalingFailed {
                reason: e.to_string(),
            })?;
        self.core.finish_call_media(&call_id, CallState::Ended);
        Ok(())
    }

    fn hold_call(&self, call_id: String) -> Result<(), CallError> {
        let signaling = self.rust_signaling();
        self.core
            .runtime
            .block_on(async move { signaling.hold_call(&call_id, true).await })
            .map_err(|e| CallError::SignalingFailed {
                reason: e.to_string(),
            })
    }

    fn resume_call(&self, call_id: String) -> Result<(), CallError> {
        let signaling = self.rust_signaling();
        self.core
            .runtime
            .block_on(async move { signaling.hold_call(&call_id, false).await })
            .map_err(|e| CallError::SignalingFailed {
                reason: e.to_string(),
            })
    }

    fn send_ice_candidate(
        &self,
        call_id: String,
        candidate: IceCandidate,
    ) -> Result<(), CallError> {
        let signaling = self.rust_signaling();
        self.core
            .runtime
            .block_on(async move {
                signaling
                    .send_ice_candidate(&call_id, ice_candidate_from_dto(candidate))
                    .await
            })
            .map_err(|e| CallError::IceFailed {
                reason: e.to_string(),
            })
    }

    fn renegotiate(&self, call_id: String, new_sdp: String) -> Result<(), CallError> {
        let signaling = self.rust_signaling();
        self.core
            .runtime
            .block_on(async move { signaling.renegotiate(&call_id, new_sdp).await })
            .map_err(|e| CallError::SignalingFailed {
                reason: e.to_string(),
            })
    }

    fn call_state(&self, call_id: String) -> CallState {
        let signaling = self.rust_signaling();
        let id = call_id.clone();
        let info = self
            .core
            .runtime
            .block_on(async move { signaling.get_call(&id).await });
        if let Some(info) = info {
            return call_state_to_dto(info.state);
        }
        self.core
            .ended_calls
            .lock()
            .expect("ended calls poisoned")
            .get(&call_id)
            .copied()
            .unwrap_or(CallState::Idle)
    }

    fn active_calls(&self) -> Vec<String> {
        let signaling = self.rust_signaling();
        self.core
            .runtime
            .block_on(async move { signaling.active_calls().await })
            .into_iter()
            .map(|info| info.call_id)
            .collect()
    }

    fn set_event_callback(&self, callback: Box<dyn CallEventCallback>) {
        self.core
            .callbacks
            .lock()
            .expect("callbacks mutex poisoned")
            .call = Some(callback);
    }
}

// ============================================================================
// MessageManager
// ============================================================================

impl MessageManager {
    fn online_nodes(&self) -> Vec<Vec<u8>> {
        let core = Arc::clone(&self.core);
        self.core
            .runtime
            .block_on(async move { core.p2p.lock().await.peers() })
    }

    fn flush_outbox_async(&self) {
        let core = Arc::clone(&self.core);
        self.core.runtime.spawn(async move {
            core.flush_outbox().await;
        });
    }
}

// UniFFI UDL signatures pass DTOs by value; the foreign
// side owns them, so needless_pass_by_value does not apply.
#[allow(clippy::needless_pass_by_value)]
impl MessageManager {
    fn identity_public_key(&self) -> Result<IdentityPublicKey, CoreError> {
        self.core.read_store(|store| IdentityPublicKey {
            bytes: store.identity_public_key(),
        })
    }

    fn create_key_bundle(&self) -> Result<KeyBundle, CoreError> {
        let bundle = self.core.with_store(core::Store::create_key_bundle)?;
        Ok(bundle_to_dto(&bundle))
    }

    fn establish_session(
        &self,
        peer_identity: IdentityPublicKey,
        their_bundle: KeyBundle,
    ) -> Result<String, CoreError> {
        let bundle = bundle_from_dto(their_bundle);
        self.core
            .with_store(|store| store.establish_session(&peer_identity.bytes, &bundle))
    }

    fn send_message(
        &self,
        conversation_id: String,
        message: Message,
    ) -> Result<Message, CoreError> {
        let stored = self.core.with_store(|store| {
            store.prepare_send(
                &conversation_id,
                Some(message.id),
                message.content,
                message_type_from_dto(message.message_type),
                Some(message.timestamp),
                message.attachments,
            )
        })?;
        self.flush_outbox_async();
        Ok(message_to_dto(&stored))
    }

    fn receive_message(
        &self,
        ciphertext: Vec<u8>,
        from: IdentityPublicKey,
    ) -> Result<Message, CoreError> {
        // Verify the envelope sender matches the claimed sender
        // before touching the store: the envelope JSON carries the
        // authenticated identity inside the PQXDH transcript /
        // ratchet AD, and a mismatch means misdelivery.
        #[derive(serde::Deserialize)]
        struct EnvelopeSender {
            from: Option<Vec<u8>>,
            sender: Option<Vec<u8>>,
        }
        let claimed: EnvelopeSender =
            serde_json::from_slice(&ciphertext).map_err(|e| CoreError::InvalidMessage {
                reason: format!("envelope parse: {e}"),
            })?;
        let envelope_sender = claimed.from.or(claimed.sender);
        if let Some(sender) = envelope_sender {
            if sender != from.bytes {
                return Err(CoreError::InvalidMessage {
                    reason: "envelope sender does not match claimed sender".into(),
                });
            }
        }
        let events = self
            .core
            .with_store(|store| store.receive_envelope(&ciphertext, None))?;
        let received = events.iter().find_map(|event| match event {
            CoreEvent::MessageReceived(message) => Some(message_to_dto(message)),
            _ => None,
        });
        self.core.dispatch_core_events(events);
        self.flush_outbox_async();
        received.ok_or_else(|| CoreError::InvalidMessage {
            reason: "envelope did not contain a new chat message".into(),
        })
    }

    fn create_conversation(&self, peer_id: Vec<u8>) -> Result<String, CoreError> {
        self.core
            .with_store(|store| store.create_conversation(&peer_id))
    }

    fn get_conversation(&self, conversation_id: String) -> Option<Conversation> {
        self.core
            .read_store(|store| {
                store
                    .get_conversation(&conversation_id)
                    .map(|conv| Core::conversation_to_dto(store, &conv))
            })
            .ok()
            .flatten()
    }

    fn list_conversations(&self) -> Vec<Conversation> {
        self.core
            .read_store(|store| {
                store
                    .list_conversations()
                    .iter()
                    .map(|conv| Core::conversation_to_dto(store, conv))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn get_messages(
        &self,
        conversation_id: String,
        limit: u32,
        before_id: Option<String>,
    ) -> Vec<Message> {
        self.core
            .read_store(|store| {
                store
                    .get_messages(&conversation_id, limit, before_id.as_deref())
                    .iter()
                    .map(message_to_dto)
                    .collect()
            })
            .unwrap_or_default()
    }

    fn mark_read(&self, conversation_id: String) -> Result<(), CoreError> {
        let events = self
            .core
            .with_store(|store| store.mark_read(&conversation_id))?;
        self.core.dispatch_core_events(events);
        self.flush_outbox_async();
        Ok(())
    }

    fn add_contact(&self, contact: Contact) -> Result<(), CoreError> {
        self.core.with_store(|store| {
            store.add_contact(
                contact.identity.bytes,
                contact.alias,
                contact.node_id,
                capabilities_from_dto(contact.capabilities),
            );
            Ok(())
        })
    }

    fn remove_contact(&self, peer_id: Vec<u8>) -> Result<(), CoreError> {
        self.core.with_store(|store| store.remove_contact(&peer_id))
    }

    fn get_contact(&self, peer_id: Vec<u8>) -> Option<Contact> {
        let online = self.online_nodes();
        self.core
            .read_store(|store| {
                store
                    .get_contact(&peer_id)
                    .map(|contact| Core::contact_to_dto(&contact, &online))
            })
            .ok()
            .flatten()
    }

    fn list_contacts(&self) -> Vec<Contact> {
        let online = self.online_nodes();
        self.core
            .read_store(|store| {
                store
                    .list_contacts()
                    .iter()
                    .map(|contact| Core::contact_to_dto(contact, &online))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn set_event_callback(&self, callback: Box<dyn MessageEventCallback>) {
        self.core
            .callbacks
            .lock()
            .expect("callbacks mutex poisoned")
            .message = Some(callback);
    }
}

// ============================================================================
// GroupManager
// ============================================================================

impl GroupManager {
    fn flush_outbox_async(&self) {
        let core = Arc::clone(&self.core);
        self.core.runtime.spawn(async move {
            core.flush_outbox().await;
        });
    }

    fn emit_group_updated(&self, group_id: &str) {
        self.core
            .dispatch_core_events(vec![CoreEvent::GroupUpdated(group_id.to_string())]);
    }
}

// UniFFI UDL signatures pass DTOs by value; the foreign
// side owns them, so needless_pass_by_value does not apply.
#[allow(clippy::needless_pass_by_value)]
impl GroupManager {
    fn create_group(&self, name: String, members: Vec<GroupMember>) -> Result<Group, CoreError> {
        let members: Vec<core::StoredGroupMember> =
            members.into_iter().map(group_member_from_dto).collect();
        let group = self
            .core
            .with_store(|store| Ok(store.create_group(name, members)))?;
        self.flush_outbox_async();
        self.emit_group_updated(&group.id);
        Ok(group_to_dto(&group))
    }

    fn add_member(&self, group_id: String, member: GroupMember) -> Result<(), CoreError> {
        let member = group_member_from_dto(member);
        self.core
            .with_store(|store| store.add_group_member(&group_id, member))?;
        self.flush_outbox_async();
        self.emit_group_updated(&group_id);
        Ok(())
    }

    fn remove_member(
        &self,
        group_id: String,
        member_id: IdentityPublicKey,
    ) -> Result<(), CoreError> {
        self.core
            .with_store(|store| store.remove_group_member(&group_id, &member_id.bytes))?;
        self.flush_outbox_async();
        self.emit_group_updated(&group_id);
        Ok(())
    }

    fn update_member_role(
        &self,
        group_id: String,
        member_id: IdentityPublicKey,
        role: GroupRole,
    ) -> Result<(), CoreError> {
        self.core.with_store(|store| {
            store.update_group_member_role(&group_id, &member_id.bytes, group_role_from_dto(role))
        })?;
        self.flush_outbox_async();
        self.emit_group_updated(&group_id);
        Ok(())
    }

    fn get_group(&self, group_id: String) -> Option<Group> {
        self.core
            .read_store(|store| store.get_group(&group_id).map(|g| group_to_dto(&g)))
            .ok()
            .flatten()
    }

    fn list_groups(&self) -> Vec<Group> {
        self.core
            .read_store(|store| store.list_groups().iter().map(group_to_dto).collect())
            .unwrap_or_default()
    }

    fn send_group_message(&self, group_id: String, content: String) -> Result<Message, CoreError> {
        let stored = self
            .core
            .with_store(|store| store.prepare_group_send(&group_id, content))?;
        self.flush_outbox_async();
        Ok(message_to_dto(&stored))
    }

    fn get_group_messages(
        &self,
        group_id: String,
        limit: u32,
        before_id: Option<String>,
    ) -> Vec<Message> {
        self.core
            .read_store(|store| {
                store
                    .get_messages(&group_id, limit, before_id.as_deref())
                    .iter()
                    .map(message_to_dto)
                    .collect()
            })
            .unwrap_or_default()
    }
}

// ============================================================================
// Yzchat entry point
// ============================================================================

impl Yzchat {
    fn initialize_inner(
        &self,
        data_dir: &str,
        store_key: Option<[u8; 32]>,
    ) -> Result<(), CoreError> {
        let data_dir = PathBuf::from(data_dir);
        let key = match store_key {
            Some(key) => key,
            None => core::load_or_create_store_key(&data_dir).map_err(CoreError::from)?,
        };
        let path = core::store_path(&data_dir);

        let mut guard = self.core.store.lock().expect("store mutex poisoned");
        if guard.is_some() {
            return Err(CoreError::AlreadyInitialized);
        }
        let store = if let Some(mut store) = Store::load(&path, &key).map_err(CoreError::from)? {
            store.maintain_prekeys().map_err(CoreError::from)?;
            store
        } else {
            // Fresh store: adopt the current P2P node identity
            // so node_id() is stable across initialize.
            let node_secret = self
                .core
                .runtime
                .block_on(async { self.core.p2p.lock().await.export_secret_key() });
            Store::new_fresh(node_secret).map_err(CoreError::from)?
        };
        let persisted_node_secret = store.node_secret_key();
        store.save(&path, &key).map_err(CoreError::from)?;
        *guard = Some(StoreHandle { store, path, key });
        drop(guard);

        // Align the P2P manager with the persisted node identity
        // (only possible while stopped; start() requires
        // initialize() first, so this is the normal path).
        let core = Arc::clone(&self.core);
        let replaced = self.core.runtime.block_on(async move {
            let mut p2p = core.p2p.lock().await;
            if p2p.is_running() || p2p.export_secret_key() == persisted_node_secret {
                drop(p2p);
                return false;
            }
            let replaced = match RustP2PManager::with_secret_key(persisted_node_secret) {
                Ok(replacement) => {
                    *p2p = replacement;
                    true
                }
                Err(e) => {
                    tracing::error!("restore node identity failed: {e}");
                    false
                }
            };
            drop(p2p);
            replaced
        });
        if replaced {
            *self
                .core
                .forwarder_started
                .lock()
                .expect("forwarder mutex poisoned") = false;
        }
        Ok(())
    }
}

// UniFFI UDL signatures pass DTOs by value; the foreign
// side owns them, so needless_pass_by_value does not apply.
#[allow(clippy::needless_pass_by_value, clippy::unused_self)]
impl Yzchat {
    fn crypto(&self) -> Arc<CryptoManager> {
        Arc::new(CryptoManager)
    }

    fn p2p(&self) -> Arc<P2PManager> {
        Arc::new(P2PManager {
            core: Arc::clone(&self.core),
        })
    }

    fn media(&self) -> Arc<MediaManager> {
        Arc::new(MediaManager {
            core: Arc::clone(&self.core),
        })
    }

    fn calls(&self) -> Arc<CallManager> {
        Arc::new(CallManager {
            core: Arc::clone(&self.core),
        })
    }

    fn messages(&self) -> Arc<MessageManager> {
        Arc::new(MessageManager {
            core: Arc::clone(&self.core),
        })
    }

    fn groups(&self) -> Arc<GroupManager> {
        Arc::new(GroupManager {
            core: Arc::clone(&self.core),
        })
    }

    fn signaling(&self) -> Arc<SignalingManager> {
        Arc::new(SignalingManager {
            core: Arc::clone(&self.core),
        })
    }

    fn initialize(&self, data_dir: String) -> Result<(), CoreError> {
        self.initialize_inner(&data_dir, None)
    }

    fn initialize_with_key(&self, data_dir: String, store_key: Vec<u8>) -> Result<(), CoreError> {
        let key: [u8; 32] = store_key
            .try_into()
            .map_err(|v: Vec<u8>| CoreError::StorageError {
                reason: format!("store key has {} bytes, expected 32", v.len()),
            })?;
        self.initialize_inner(&data_dir, Some(key))
    }

    fn shutdown(&self) {
        // Stop transport first so no new envelopes arrive while the
        // store is being closed.
        let core = Arc::clone(&self.core);
        let _ = self.core.runtime.block_on(async move {
            let mut p2p = core.p2p.lock().await;
            if p2p.is_running() {
                p2p.stop().await
            } else {
                Ok(())
            }
        });
        let mut guard = self.core.store.lock().expect("store mutex poisoned");
        if let Some(handle) = guard.as_ref() {
            if let Err(e) = handle.store.save(&handle.path, &handle.key) {
                tracing::error!("store save on shutdown failed: {e}");
            }
        }
        *guard = None;
    }

    fn version(&self) -> String {
        env!("CARGO_PKG_VERSION").to_string()
    }
}

/// Create a new yzchat instance. Call `initialize(data_dir)` before
/// using the message/group managers or starting P2P.
#[must_use]
pub fn create_yzchat() -> Arc<Yzchat> {
    Arc::new(Yzchat { core: Core::new() })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("yzchat-ffi-test-{tag}-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn outgoing_message(content: &str) -> Message {
        Message {
            id: String::new(),
            conversation_id: String::new(),
            sender: IdentityPublicKey { bytes: Vec::new() },
            content: content.to_string(),
            message_type: MessageType::Text,
            timestamp: 0,
            is_read: true,
            is_delivered: false,
            status: MessageStatus::Sending,
            attachments: None,
            ratchet_header: None,
        }
    }

    #[test]
    fn ffi_end_to_end_messaging_and_persistence() {
        let alice_dir = temp_dir("alice");
        let bob_dir = temp_dir("bob");
        let alice = create_yzchat();
        let bob = create_yzchat();
        alice
            .initialize(alice_dir.to_string_lossy().into_owned())
            .unwrap();
        bob.initialize(bob_dir.to_string_lossy().into_owned())
            .unwrap();

        let alice_messages = alice.messages();
        let bob_messages = bob.messages();
        let bob_identity = bob_messages.identity_public_key().unwrap();
        let bob_bundle = bob_messages.create_key_bundle().unwrap();

        // Contact + session establishment through the FFI surface.
        alice_messages
            .add_contact(Contact {
                identity: bob_identity.clone(),
                alias: "Bob".into(),
                node_id: None,
                is_online: false,
                last_seen: None,
                capabilities: PeerCapabilities {
                    supports_voice: true,
                    supports_video: true,
                    supports_screen_share: true,
                    supports_file_transfer: true,
                    supports_groups: true,
                    max_video_resolution: "1920x1080".into(),
                    supported_codecs: vec!["opus".into(), "av1".into()],
                },
            })
            .unwrap();
        assert_eq!(alice_messages.list_contacts().len(), 1);

        let conversation_id = alice_messages
            .establish_session(bob_identity, bob_bundle)
            .unwrap();
        let sent = alice_messages
            .send_message(conversation_id.clone(), outgoing_message("hello from ffi"))
            .unwrap();
        assert_eq!(sent.status, MessageStatus::Sending);
        assert_eq!(alice_messages.list_conversations().len(), 1);
        assert_eq!(
            alice_messages
                .get_messages(conversation_id.clone(), 10, None)
                .len(),
            1
        );

        // Persistence: shutdown + re-initialize keeps identity,
        // conversation and queued message.
        let alice_identity = alice_messages.identity_public_key().unwrap();
        alice.shutdown();
        alice
            .initialize(alice_dir.to_string_lossy().into_owned())
            .unwrap();
        let alice_messages = alice.messages();
        assert_eq!(
            alice_messages.identity_public_key().unwrap().bytes,
            alice_identity.bytes
        );
        assert_eq!(alice_messages.list_conversations().len(), 1);
        let messages = alice_messages.get_messages(conversation_id, 10, None);
        assert_eq!(messages[0].content, "hello from ffi");

        alice.shutdown();
        bob.shutdown();
        std::fs::remove_dir_all(&alice_dir).unwrap();
        std::fs::remove_dir_all(&bob_dir).unwrap();
    }

    #[test]
    fn ffi_group_basics() {
        let dir = temp_dir("group");
        let yzchat = create_yzchat();
        yzchat
            .initialize(dir.to_string_lossy().into_owned())
            .unwrap();
        let groups = yzchat.groups();

        let group = groups.create_group("team".into(), Vec::new()).unwrap();
        assert_eq!(group.members.len(), 1);
        assert_eq!(group.members[0].role, GroupRole::Owner);

        // Add a member (no session yet: key distribution queues).
        let crypto = yzchat.crypto();
        let member_identity = crypto.generate_identity().unwrap();
        let member_public = crypto.export_identity_public(member_identity);
        groups
            .add_member(
                group.id.clone(),
                GroupMember {
                    identity: member_public.clone(),
                    alias: "Carol".into(),
                    role: GroupRole::Member,
                    joined_at: 0,
                },
            )
            .unwrap();
        assert_eq!(groups.get_group(group.id.clone()).unwrap().members.len(), 2);

        groups
            .update_member_role(group.id.clone(), member_public.clone(), GroupRole::Admin)
            .unwrap();
        let group = groups.get_group(group.id).unwrap();
        assert_eq!(group.members[1].role, GroupRole::Admin);

        let sent = groups
            .send_group_message(group.id.clone(), "hello group".into())
            .unwrap();
        assert_eq!(sent.message_type, MessageType::GroupMessage);
        assert_eq!(
            groups.get_group_messages(group.id.clone(), 10, None).len(),
            1
        );

        groups
            .remove_member(group.id.clone(), member_public)
            .unwrap();
        assert_eq!(groups.get_group(group.id).unwrap().members.len(), 1);
        assert_eq!(groups.list_groups().len(), 1);

        yzchat.shutdown();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ffi_crypto_primitives() {
        let yzchat = create_yzchat();
        let crypto = yzchat.crypto();

        let identity = crypto.generate_identity().unwrap();
        let public = crypto.export_identity_public(identity.clone());
        let secret = crypto.export_identity_secret(identity.clone());
        let imported = crypto.import_identity(public, secret).unwrap();
        assert_eq!(imported.mldsa_pk, identity.mldsa_pk);

        let signature = crypto
            .sign_message(
                identity.clone(),
                b"message".to_vec(),
                domain::IDENTITY_BINDING.to_vec(),
            )
            .unwrap();
        let verify_key = HybridVerifyKey {
            mldsa_pk: identity.mldsa_pk.clone(),
            ed25519_pk: yzchat_crypto::hybrid_sign::HybridSign::verify_key_from_bytes(
                &crypto.export_identity_public(identity).bytes,
            )
            .unwrap()
            .ed25519_pk,
        };
        assert!(crypto.verify_identity(
            verify_key,
            b"message".to_vec(),
            signature,
            domain::IDENTITY_BINDING.to_vec()
        ));

        let kem_keypair = crypto.generate_kem_keypair().unwrap();
        let encapsulation = crypto
            .kem_encapsulate(kem_keypair.public_key.clone())
            .unwrap();
        let decapsulated = crypto
            .kem_decapsulate(kem_keypair.secret_key, encapsulation.ciphertext)
            .unwrap();
        assert_eq!(decapsulated.bytes, encapsulation.shared_secret.bytes);

        // Stateless PQXDH + ratchet roundtrip through the FFI DTOs.
        let alice = crypto.generate_identity().unwrap();
        let bob = crypto.generate_identity().unwrap();
        let bob_spk = crypto.generate_kem_keypair().unwrap();
        let bob_signed = crypto
            .sign_pre_key(
                bob.clone(),
                1,
                EncryptionPublicKey {
                    bytes: HybridKem::public_key_to_bytes(&kem_public_from_dto(
                        bob_spk.public_key.clone(),
                    )),
                },
            )
            .unwrap();
        let bob_bundle = crypto
            .create_key_bundle(bob.clone(), bob_signed, Vec::new())
            .unwrap();
        let initiation = crypto.x3dh_initiate(alice, bob_bundle).unwrap();
        let response = crypto
            .x3dh_respond(bob, bob_spk, Vec::new(), initiation.initial_message)
            .unwrap();
        let encrypted = crypto
            .ratchet_encrypt(initiation.state, b"secret".to_vec(), b"ad".to_vec())
            .unwrap();
        let decrypted = crypto
            .ratchet_decrypt(response.state, encrypted.message, b"ad".to_vec())
            .unwrap();
        assert_eq!(decrypted.plaintext, b"secret");

        // AEAD roundtrip + typed size errors.
        let key = crypto.random_bytes(32);
        let nonce = crypto.random_bytes(12);
        let ciphertext = crypto
            .chacha20poly1305_encrypt(key.clone(), nonce.clone(), b"data".to_vec(), Vec::new())
            .unwrap();
        let plaintext = crypto
            .chacha20poly1305_decrypt(key, nonce, ciphertext, Vec::new())
            .unwrap();
        assert_eq!(plaintext, b"data");
        assert!(crypto
            .chacha20poly1305_encrypt(vec![0u8; 16], vec![0u8; 12], Vec::new(), Vec::new())
            .is_err());
        assert!(crypto.constant_time_eq(vec![1, 2, 3], vec![1, 2, 3]));
        assert!(!crypto.constant_time_eq(vec![1, 2, 3], vec![1, 2, 4]));
    }

    #[test]
    fn ffi_media_audio_roundtrip() {
        let yzchat = create_yzchat();
        let media = yzchat.media();
        // Not initialized yet: typed error, not a panic.
        assert!(matches!(
            media.encode_audio(vec![0i16; 960]),
            Err(MediaError::NotInitialized)
        ));
        media.init_audio(48_000, 1).unwrap();
        let samples: Vec<i16> = (0..960).map(|i| (i % 100) as i16 * 10).collect();
        let payload = media.encode_audio(samples).unwrap();
        assert_ne!(payload, [] as [u8; 0]);
        let decoded = media.decode_audio(payload).unwrap();
        assert_eq!(decoded.len(), 960);
    }

    #[test]
    fn ffi_call_manager_state_without_network() {
        let dir = temp_dir("call");
        let yzchat = create_yzchat();
        yzchat
            .initialize(dir.to_string_lossy().into_owned())
            .unwrap();
        let calls = yzchat.calls();
        // Unknown call: Idle, no active calls.
        assert_eq!(calls.call_state("nope".into()), CallState::Idle);
        assert_eq!(calls.active_calls(), [] as [std::string::String; 0]);
        // P2P not started: initiate fails with PeerUnavailable.
        let config = CallConfig {
            call_id: String::new(),
            peer_id: vec![0u8; 32],
            audio_enabled: true,
            video_enabled: false,
            screen_share_enabled: false,
            audio_sample_rate: 48_000,
            audio_channels: 1,
            video_width: 1280,
            video_height: 720,
            video_bitrate_kbps: 1000,
        };
        assert!(matches!(
            calls.initiate_call(
                vec![0u8; 32],
                CallType::Voice,
                config,
                "sdp".into(),
                Vec::new()
            ),
            Err(CallError::PeerUnavailable)
        ));
        yzchat.shutdown();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ffi_uninitialized_store_errors() {
        let yzchat = create_yzchat();
        assert!(matches!(
            yzchat.messages().identity_public_key(),
            Err(CoreError::NotInitialized)
        ));
        assert!(matches!(
            yzchat.p2p().start(),
            Err(P2PError::NotInitialized)
        ));
        // Node id is available before initialize.
        assert_eq!(yzchat.p2p().node_id().len(), 32);
    }
}
