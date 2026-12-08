//! yzchat-ffi: UniFFI bindings for yzchat (Kotlin <-> Rust)
//!
//! This crate provides the complete FFI surface for Android integration.
//! All public APIs are defined in yzchat.udl and implemented here.

use std::sync::{Arc, Mutex};

use uniffi::export;
use yzchat_crypto::{
    domain, hybrid_kem, hybrid_sign, noise, ratchet, sizes, types,
    CryptoError, Result as CryptoResult,
};
use yzchat_media::{AudioCodec, MediaManager as RustMediaManager, VideoEncoder};
use yzchat_p2p::{P2PManager as RustP2PManager, Peer, IncomingMessage, YZCHAT_ALPN, SignalingManager as RustSignalingManager, SignalingMessage, CallType as P2PCallType, IceCandidate as P2PIceCandidate, CallInfo as P2PCallInfo, CallState as P2PCallState, SignalingEvent as P2PSignalingEvent, SignalingError as P2PSignalingError};

use crate::generated::*;

// Re-export generated types
pub use generated::*;

mod generated {
    include!(concat!(env!("OUT_DIR"), "/yzchat.uniffi.rs"));
}

// ============================================================================
// ERROR CONVERSION HELPERS
// ============================================================================

fn crypto_error_to_uniffi(err: CryptoError) -> CryptoError {
    err // UniFFI will handle the conversion via the error enum
}

fn p2p_error_to_uniffi(err: yzchat_p2p::Error) -> P2PError {
    use yzchat_p2p::Error as P2PErr;
    match err {
        P2PErr::NotStarted => P2PError::NotStarted,
        P2PErr::AlreadyStarted => P2PError::AlreadyStarted,
        P2PErr::ConnectionFailed { reason } => P2PError::ConnectionFailed { reason },
        P2PErr::PeerNotFound => P2PError::PeerNotFound,
        P2PErr::PeerNotConnected => P2PError::PeerNotConnected,
        P2PErr::SendFailed { reason } => P2PError::SendFailed { reason },
        P2PErr::TransportError { reason } => P2PError::TransportError { reason },
        P2PErr::DhtError { reason } => P2PError::DhtError { reason },
        P2PErr::NatTraversalFailed { reason } => P2PError::NatTraversalFailed { reason },
    }
}

fn media_error_to_uniffi(err: yzchat_media::Error) -> MediaError {
    use yzchat_media::Error as MediaErr;
    match err {
        MediaErr::NotInitialized => MediaError::NotInitialized,
        MediaErr::EncoderError { reason } => MediaError::EncoderError { reason },
        MediaErr::DecoderError { reason } => MediaError::DecoderError { reason },
        MediaErr::CaptureError { reason } => MediaError::CaptureError { reason },
        MediaErr::RenderError { reason } => MediaError::RenderError { reason },
        MediaErr::UnsupportedFormat => MediaError::UnsupportedFormat,
        MediaErr::CodecError { reason } => MediaError::CodecError { reason },
    }
}

fn signaling_error_to_uniffi(err: P2PSignalingError) -> SignalingError {
    use crate::generated::SignalingError as UniSignalingError;
    use yzchat_p2p::signaling::SignalingError as P2PSigErr;
    match err {
        P2PSigErr::NotStarted => UniSignalingError::NotStarted,
        P2PSigErr::PeerNotFound => UniSignalingError::PeerNotFound,
        P2PSigErr::InvalidState { current, expected } => UniSignalingError::InvalidState { current, expected },
        P2PSigErr::SerializationError { reason } => UniSignalingError::SerializationError { reason },
        P2PSigErr::SendFailed { reason } => UniSignalingError::SendFailed { reason },
        P2PSigErr::Iroh(e) => UniSignalingError::Other { reason: e.to_string() },
        P2PSigErr::Other(e) => UniSignalingError::Other { reason: e.to_string() },
    }
}

// ============================================================================
// TYPE CONVERSIONS
// ============================================================================

mod conversions {
    use super::*;
    use yzchat_crypto::{
        hybrid_kem::{HybridKemKeypair as CryptoHybridKemKeypair, HybridKemPublicKey as CryptoHybridKemPublicKey, HybridKemSecretKey as CryptoHybridKemSecretKey, HybridKemCiphertext as CryptoHybridKemCiphertext, HybridKemSharedSecret as CryptoHybridKemSharedSecret},
        hybrid_sign::{HybridSignKeypair as CryptoHybridSignKeypair, HybridVerifyKey as CryptoHybridVerifyKey, HybridSignature as CryptoHybridSignature},
        ratchet::{RatchetState as CryptoRatchetState, RatchetHeader as CryptoRatchetHeader, RatchetMessage as CryptoRatchetMessage, SkippedMessageKey as CryptoSkippedMessageKey},
        types::{IdentityPublicKey as CryptoIdentityPublicKey, IdentitySecretKey as CryptoIdentitySecretKey, EncryptionPublicKey as CryptoEncryptionPublicKey, PreKey as CryptoPreKey, SignedPreKey as CryptoSignedPreKey, KeyBundle as CryptoKeyBundle, MessageType as CryptoMessageType, MessageStatus as CryptoMessageStatus, Message as CryptoMessage, Conversation as CryptoConversation, PeerCapabilities as CryptoPeerCapabilities, Contact as CryptoContact, GroupRole as CryptoGroupRole, GroupMember as CryptoGroupMember, Group as CryptoGroup},
    };
    use yzchat_p2p::Peer as P2PPeer;
use yzchat_p2p::signaling::{CallInfo as P2PCallInfo, CallState as P2PCallState, CallType as P2PCallType, IceCandidate as P2PIceCandidate, SignalingEvent as P2PSignalingEvent, SignalingError as P2PSignalingError};

// Crypto type conversions
    pub fn kem_keypair_to_uniffi(k: CryptoHybridKemKeypair) -> HybridKemKeypair {
        HybridKemKeypair {
            public_key: kem_public_key_to_uniffi(k.public_key()),
            secret_key: kem_secret_key_to_uniffi(k.secret_key()),
        }
    }

    pub fn kem_public_key_to_uniffi(k: CryptoHybridKemPublicKey) -> HybridKemPublicKey {
        HybridKemPublicKey {
            kyber_pk: k.kyber_pk.into(),
            x25519_pk: k.x25519_pk.into(),
        }
    }

    pub fn kem_secret_key_to_uniffi(k: CryptoHybridKemSecretKey) -> HybridKemSecretKey {
        HybridKemSecretKey {
            kyber_sk: k.kyber_sk.into(),
            x25519_sk: k.x25519_sk.into(),
        }
    }

    pub fn kem_ciphertext_to_uniffi(c: CryptoHybridKemCiphertext) -> HybridKemCiphertext {
        HybridKemCiphertext {
            kyber_ct: c.kyber_ct.into(),
            x25519_ephemeral_pk: c.x25519_ephemeral_pk.into(),
        }
    }

    pub fn kem_shared_secret_to_uniffi(s: CryptoHybridKemSharedSecret) -> HybridKemSharedSecret {
        HybridKemSharedSecret { bytes: s.0.into() }
    }

    pub fn uniffi_to_kem_public_key(k: HybridKemPublicKey) -> CryptoHybridKemPublicKey {
        CryptoHybridKemPublicKey {
            kyber_pk: k.kyber_pk.to_vec(),
            x25519_pk: k.x25519_pk.to_vec(),
        }
    }

    pub fn uniffi_to_kem_secret_key(k: HybridKemSecretKey) -> CryptoHybridKemSecretKey {
        CryptoHybridKemSecretKey {
            kyber_sk: k.kyber_sk.to_vec(),
            x25519_sk: k.x25519_sk.to_vec(),
        }
    }

    pub fn uniffi_to_kem_ciphertext(c: HybridKemCiphertext) -> CryptoHybridKemCiphertext {
        CryptoHybridKemCiphertext {
            kyber_ct: c.kyber_ct.to_vec(),
            x25519_ephemeral_pk: c.x25519_ephemeral_pk.to_vec(),
        }
    }

    pub fn sign_keypair_to_uniffi(k: CryptoHybridSignKeypair) -> HybridSignKeypair {
        HybridSignKeypair {
            dilithium_pk: k.dilithium_pk.into(),
            dilithium_sk: k.dilithium_sk.into(),
            ed25519_sk: k.ed25519_sk.into(),
        }
    }

    pub fn verify_key_to_uniffi(k: CryptoHybridVerifyKey) -> HybridVerifyKey {
        HybridVerifyKey {
            dilithium_pk: k.dilithium_pk.into(),
            ed25519_pk: k.ed25519_pk.into(),
        }
    }

    pub fn signature_to_uniffi(s: CryptoHybridSignature) -> HybridSignature {
        HybridSignature {
            dilithium_sig: s.dilithium_sig.into(),
            ed25519_sig: s.ed25519_sig.into(),
        }
    }

    pub fn uniffi_to_sign_keypair(k: HybridSignKeypair) -> CryptoHybridSignKeypair {
        CryptoHybridSignKeypair {
            dilithium_pk: k.dilithium_pk.to_vec(),
            dilithium_sk: k.dilithium_sk.to_vec(),
            ed25519_sk: k.ed25519_sk.to_vec(),
        }
    }

    pub fn uniffi_to_verify_key(k: HybridVerifyKey) -> CryptoHybridVerifyKey {
        CryptoHybridVerifyKey {
            dilithium_pk: k.dilithium_pk.to_vec(),
            ed25519_pk: k.ed25519_pk.to_vec(),
        }
    }

    pub fn uniffi_to_signature(s: HybridSignature) -> CryptoHybridSignature {
        CryptoHybridSignature {
            dilithium_sig: s.dilithium_sig.to_vec(),
            ed25519_sig: s.ed25519_sig.to_vec(),
        }
    }

    pub fn identity_public_key_to_uniffi(k: CryptoIdentityPublicKey) -> IdentityPublicKey {
        IdentityPublicKey { bytes: k.0.into() }
    }

    pub fn identity_secret_key_to_uniffi(k: CryptoIdentitySecretKey) -> IdentitySecretKey {
        IdentitySecretKey { bytes: k.0.into() }
    }

    pub fn encryption_public_key_to_uniffi(k: CryptoEncryptionPublicKey) -> EncryptionPublicKey {
        EncryptionPublicKey { bytes: k.0.into() }
    }

    pub fn pre_key_to_uniffi(k: CryptoPreKey) -> PreKey {
        PreKey {
            key_id: k.key_id,
            public_key: encryption_public_key_to_uniffi(k.public_key),
            secret_key: k.secret_key.into(),
        }
    }

    pub fn signed_pre_key_to_uniffi(k: CryptoSignedPreKey) -> SignedPreKey {
        SignedPreKey {
            key_id: k.key_id,
            public_key: encryption_public_key_to_uniffi(k.public_key),
            signature: k.signature.into(),
        }
    }

    pub fn key_bundle_to_uniffi(k: CryptoKeyBundle) -> KeyBundle {
        KeyBundle {
            identity_key: identity_public_key_to_uniffi(k.identity_key),
            signed_pre_key: signed_pre_key_to_uniffi(k.signed_pre_key),
            one_time_pre_keys: k.one_time_pre_keys.into_iter().map(pre_key_to_uniffi).collect(),
            timestamp: k.timestamp,
        }
    }

    pub fn ratchet_header_to_uniffi(h: CryptoRatchetHeader) -> RatchetHeader {
        RatchetHeader {
            dh_public: kem_public_key_to_uniffi(h.dh_public),
            message_number: h.message_number,
            previous_chain_length: h.previous_chain_length,
        }
    }

    pub fn ratchet_message_to_uniffi(m: CryptoRatchetMessage) -> RatchetMessage {
        RatchetMessage {
            header: ratchet_header_to_uniffi(m.header),
            ciphertext: m.ciphertext.into(),
        }
    }

    pub fn skipped_key_to_uniffi(k: CryptoSkippedMessageKey) -> SkippedMessageKey {
        SkippedMessageKey {
            dh_public: kem_public_key_to_uniffi(k.dh_public),
            message_number: k.message_number,
            message_key: k.message_key.into(),
        }
    }

    pub fn ratchet_state_to_uniffi(s: CryptoRatchetState) -> RatchetState {
        RatchetState {
            root_key: s.root_key.into(),
            send_chain_key: s.send_chain_key.into(),
            send_message_number: s.send_message_number,
            send_chain_length: s.send_chain_length,
            recv_chain_key: s.recv_chain_key.into(),
            recv_message_number: s.recv_message_number,
            recv_chain_length: s.recv_chain_length,
            next_dh_ratchet: s.next_dh_ratchet.map(kem_keypair_to_uniffi),
            skipped_keys: s.skipped_keys.into_iter().map(skipped_key_to_uniffi).collect(),
            max_skip: s.max_skip as u32,
        }
    }

    pub fn uniffi_to_ratchet_header(h: RatchetHeader) -> CryptoRatchetHeader {
        CryptoRatchetHeader {
            dh_public: uniffi_to_kem_public_key(h.dh_public),
            message_number: h.message_number,
            previous_chain_length: h.previous_chain_length,
        }
    }

    pub fn uniffi_to_ratchet_message(m: RatchetMessage) -> CryptoRatchetMessage {
        CryptoRatchetMessage {
            header: uniffi_to_ratchet_header(m.header),
            ciphertext: m.ciphertext.to_vec(),
        }
    }

    pub fn uniffi_to_ratchet_state(s: RatchetState) -> CryptoRatchetState {
        CryptoRatchetState {
            root_key: s.root_key.to_vec().try_into().expect("root_key size"),
            send_chain_key: s.send_chain_key.to_vec().try_into().expect("send_chain_key size"),
            send_message_number: s.send_message_number,
            send_chain_length: s.send_chain_length,
            recv_chain_key: s.recv_chain_key.to_vec().try_into().expect("recv_chain_key size"),
            recv_message_number: s.recv_message_number,
            recv_chain_length: s.recv_chain_length,
            next_dh_ratchet: s.next_dh_ratchet.map(|k| {
                let pk = conversions::uniffi_to_kem_public_key(k.public_key.clone());
                let sk = conversions::uniffi_to_kem_secret_key(k.secret_key.clone());
                CryptoHybridKemKeypair::from_bytes(
                    &hybrid_kem::HybridKem::public_key_to_bytes(&pk),
                    &hybrid_kem::HybridKem::secret_key_to_bytes(&sk),
                ).expect("valid keypair")
            }),
            skipped_keys: s.skipped_keys.into_iter().map(|k| CryptoSkippedMessageKey {
                dh_public: uniffi_to_kem_public_key(k.dh_public),
                message_number: k.message_number,
                message_key: k.message_key.to_vec().try_into().expect("message_key size"),
            }).collect(),
            max_skip: s.max_skip as usize,
        }
    }

    pub fn peer_capabilities_to_uniffi(c: CryptoPeerCapabilities) -> PeerCapabilities {
        PeerCapabilities {
            supports_voice: c.supports_voice,
            supports_video: c.supports_video,
            supports_screen_share: c.supports_screen_share,
            supports_file_transfer: c.supports_file_transfer,
            supports_groups: c.supports_groups,
            max_video_resolution: c.max_video_resolution,
            supported_codecs: c.supported_codecs,
        }
    }

    pub fn contact_to_uniffi(c: CryptoContact) -> Contact {
        Contact {
            identity: identity_public_key_to_uniffi(c.identity),
            alias: c.alias,
            is_online: c.is_online,
            last_seen: c.last_seen,
            capabilities: peer_capabilities_to_uniffi(c.capabilities),
        }
    }

    pub fn message_type_to_uniffi(m: CryptoMessageType) -> MessageType {
        match m {
            CryptoMessageType::Text => MessageType::Text,
            CryptoMessageType::Image => MessageType::Image,
            CryptoMessageType::Video => MessageType::Video,
            CryptoMessageType::File => MessageType::File,
            CryptoMessageType::Voice => MessageType::Voice,
            CryptoMessageType::Call => MessageType::Call,
            CryptoMessageType::GroupMessage => MessageType::GroupMessage,
        }
    }

    pub fn message_status_to_uniffi(s: CryptoMessageStatus) -> MessageStatus {
        match s {
            CryptoMessageStatus::Sending => MessageStatus::Sending,
            CryptoMessageStatus::Sent => MessageStatus::Sent,
            CryptoMessageStatus::Delivered => MessageStatus::Delivered,
            CryptoMessageStatus::Read => MessageStatus::Read,
            CryptoMessageStatus::Failed => MessageStatus::Failed,
        }
    }

    pub fn message_to_uniffi(m: CryptoMessage) -> Message {
        Message {
            id: m.id,
            conversation_id: m.conversation_id,
            sender: identity_public_key_to_uniffi(m.sender),
            content: m.content,
            message_type: message_type_to_uniffi(m.message_type),
            timestamp: m.timestamp,
            is_read: m.is_read,
            is_delivered: m.is_delivered,
            attachments: m.attachments,
            ratchet_header: m.ratchet_header.map(ratchet_header_to_uniffi),
        }
    }

    pub fn conversation_to_uniffi(c: CryptoConversation) -> Conversation {
        Conversation {
            id: c.id,
            peer_id: c.peer_id.into(),
            last_message: c.last_message.map(message_to_uniffi),
            unread_count: c.unread_count,
            updated_at: c.updated_at,
        }
    }

    pub fn group_role_to_uniffi(r: CryptoGroupRole) -> GroupRole {
        match r {
            CryptoGroupRole::Owner => GroupRole::Owner,
            CryptoGroupRole::Admin => GroupRole::Admin,
            CryptoGroupRole::Member => GroupRole::Member,
        }
    }

    pub fn group_member_to_uniffi(m: CryptoGroupMember) -> GroupMember {
        GroupMember {
            identity: identity_public_key_to_uniffi(m.identity),
            alias: m.alias,
            role: group_role_to_uniffi(m.role),
            joined_at: m.joined_at,
        }
    }

    pub fn group_to_uniffi(g: CryptoGroup) -> Group {
        Group {
            id: g.id,
            name: g.name,
            creator: identity_public_key_to_uniffi(g.creator),
            members: g.members.into_iter().map(group_member_to_uniffi).collect(),
            created_at: g.created_at,
            updated_at: g.updated_at,
        }
    }

    // P2P type conversions
    pub fn peer_to_uniffi(p: P2PPeer) -> Peer {
        Peer {
            node_id: p.node_id.into(),
            name: p.name,
            connected_at: p.connected_at,
        }
    }

    pub fn incoming_message_to_uniffi(m: IncomingMessage) -> IncomingMessage {
        IncomingMessage {
            from: m.from.into(),
            payload: m.payload.into(),
        }
    }

    // Signaling type conversions
    pub fn call_type_to_uniffi(ct: P2PCallType) -> CallType {
        match ct {
            P2PCallType::Voice => CallType::Voice,
            P2PCallType::Video => CallType::Video,
        }
    }

    pub fn uniffi_to_call_type(ct: CallType) -> P2PCallType {
        match ct {
            CallType::Voice => P2PCallType::Voice,
            CallType::Video => P2PCallType::Video,
        }
    }

    pub fn call_state_to_uniffi(cs: P2PCallState) -> CallState {
        match cs {
            P2PCallState::Idle => CallState::Idle,
            P2PCallState::Initiating => CallState::Initiating,
            P2PCallState::Ringing => CallState::Ringing,
            P2PCallState::Connecting => CallState::Connecting,
            P2PCallState::Connected => CallState::Connected,
            P2PCallState::Holding => CallState::Holding,
            P2PCallState::Ending => CallState::Ending,
            P2PCallState::Ended => CallState::Ended,
            P2PCallState::Failed => CallState::Failed,
        }
    }

    pub fn uniffi_to_call_state(cs: CallState) -> P2PCallState {
        match cs {
            CallState::Idle => P2PCallState::Idle,
            CallState::Initiating => P2PCallState::Initiating,
            CallState::Ringing => P2PCallState::Ringing,
            CallState::Connecting => P2PCallState::Connecting,
            CallState::Connected => P2PCallState::Connected,
            CallState::Holding => P2PCallState::Holding,
            CallState::Ending => P2PCallState::Ending,
            CallState::Ended => P2PCallState::Ended,
            CallState::Failed => P2PCallState::Failed,
        }
    }

    pub fn ice_candidate_to_uniffi(ic: P2PIceCandidate) -> IceCandidate {
        IceCandidate {
            candidate: ic.candidate,
            sdp_mid: ic.sdp_mid,
            sdp_mline_index: ic.sdp_mline_index,
            username_fragment: ic.username_fragment,
        }
    }

    pub fn uniffi_to_ice_candidate(ic: IceCandidate) -> P2PIceCandidate {
        P2PIceCandidate {
            candidate: ic.candidate,
            sdp_mid: ic.sdp_mid,
            sdp_mline_index: ic.sdp_mline_index,
            username_fragment: ic.username_fragment,
        }
    }

    pub fn call_info_to_uniffi(ci: P2PCallInfo) -> CallInfo {
        CallInfo {
            call_id: ci.call_id,
            peer_id: ci.peer_id.into(),
            call_type: call_type_to_uniffi(ci.call_type),
            state: call_state_to_uniffi(ci.state),
            local_sdp: ci.local_sdp,
            remote_sdp: ci.remote_sdp,
            local_ice_candidates: ci.local_ice_candidates.into_iter().map(ice_candidate_to_uniffi).collect(),
            remote_ice_candidates: ci.remote_ice_candidates.into_iter().map(ice_candidate_to_uniffi).collect(),
            created_at: ci.created_at,
            connected_at: ci.connected_at,
            ended_at: ci.ended_at,
        }
    }

    pub fn signaling_event_to_uniffi(se: P2PSignalingEvent) -> SignalingEvent {
        match se {
            P2PSignalingEvent::IncomingCall(info) => SignalingEvent::IncomingCall { call_info: call_info_to_uniffi(info) },
            P2PSignalingEvent::CallAccepted(call_id) => SignalingEvent::CallAccepted { call_id },
            P2PSignalingEvent::CallRejected { call_id, reason } => SignalingEvent::CallRejected { call_id, reason },
            P2PSignalingEvent::CallEnded(call_id) => SignalingEvent::CallEnded { call_id },
            P2PSignalingEvent::CallStateChanged(call_id, state) => SignalingEvent::CallStateChanged { call_id, state: call_state_to_uniffi(state) },
            P2PSignalingEvent::IceCandidateReceived(call_id, candidate) => SignalingEvent::IceCandidateReceived { call_id, candidate: ice_candidate_to_uniffi(candidate) },
            P2PSignalingEvent::SdpReceived { call_id, sdp, sdp_type: _ } => SignalingEvent::SdpReceived { call_id, sdp },
            P2PSignalingEvent::Error { call_id, error } => SignalingEvent::Error { call_id, error: signaling_error_to_uniffi(error) },
        }
    }
}

// ============================================================================
// CRYPTO MANAGER IMPLEMENTATION
// ============================================================================

#[derive(Debug, Default)]
pub struct CryptoManagerImpl;

#[export]
impl CryptoManager for CryptoManagerImpl {
    fn version(&self) -> String {
        env!("CARGO_PKG_VERSION").to_string()
    }

    fn generate_identity(&self) -> HybridSignKeypair {
        conversions::sign_keypair_to_uniffi(yzchat_crypto::hybrid_sign::HybridSign::generate().expect("identity generation"))
    }

    fn export_identity_public(&self, key: HybridSignKeypair) -> IdentityPublicKey {
        let crypto_key = conversions::uniffi_to_sign_keypair(key);
        conversions::identity_public_key_to_uniffi(crypto_key.verify_key().into())
    }

    fn export_identity_secret(&self, key: HybridSignKeypair) -> IdentitySecretKey {
        let crypto_key = conversions::uniffi_to_sign_keypair(key);
        conversions::identity_secret_key_to_uniffi(crypto_key.into())
    }

    fn import_identity(&self, pub_key: IdentityPublicKey, sec_key: IdentitySecretKey) -> HybridSignKeypair {
        let pk_bytes = pub_key.bytes.to_vec();
        let sk_bytes = sec_key.bytes.to_vec();
        let crypto_key = yzchat_crypto::hybrid_sign::HybridSignKeypair::from_bytes(&pk_bytes, &sk_bytes)
            .expect("valid identity keypair");
        conversions::sign_keypair_to_uniffi(crypto_key)
    }

    fn verify_identity(&self, verify_key: HybridVerifyKey, message: Uint8Array, signature: HybridSignature, domain: Uint8Array) -> bool {
        let crypto_vk = conversions::uniffi_to_verify_key(verify_key);
        let crypto_sig = conversions::uniffi_to_signature(signature);
        yzchat_crypto::hybrid_sign::HybridSign::verify(&crypto_vk, &message, &crypto_sig, &domain).is_ok()
    }

    // Hybrid KEM
    fn generate_kem_keypair(&self) -> HybridKemKeypair {
        conversions::kem_keypair_to_uniffi(yzchat_crypto::hybrid_kem::HybridKem::generate().expect("KEM generation"))
    }

    fn kem_encapsulate(&self, pk: HybridKemPublicKey) -> (HybridKemCiphertext, HybridKemSharedSecret) {
        let crypto_pk = conversions::uniffi_to_kem_public_key(pk);
        let (ct, ss) = yzchat_crypto::hybrid_kem::HybridKem::encapsulate(&crypto_pk).expect("encapsulation");
        (conversions::kem_ciphertext_to_uniffi(ct), conversions::kem_shared_secret_to_uniffi(ss))
    }

    fn kem_decapsulate(&self, sk: HybridKemSecretKey, ct: HybridKemCiphertext) -> HybridKemSharedSecret {
        let crypto_sk = conversions::uniffi_to_kem_secret_key(sk);
        let crypto_ct = conversions::uniffi_to_kem_ciphertext(ct);
        let ss = yzchat_crypto::hybrid_kem::HybridKem::decapsulate(&crypto_sk, &crypto_ct).expect("decapsulation");
        conversions::kem_shared_secret_to_uniffi(ss)
    }

    // Pre-keys (X3DH)
    fn generate_pre_keys(&self, count: u32) -> Vec<PreKey> {
        (0..count).map(|_| {
            let kem_kp = yzchat_crypto::hybrid_kem::HybridKem::generate().expect("prekey generation");
            let prekey = types::PreKey {
                key_id: rand::random(),
                public_key: types::EncryptionPublicKey(kem_kp.public_key_bytes()),
                secret_key: kem_kp.secret_key_bytes().into(),
            };
            conversions::pre_key_to_uniffi(prekey)
        }).collect()
    }

    fn sign_pre_key(&self, identity: HybridSignKeypair, prekey: PreKey) -> SignedPreKey {
        let crypto_identity = conversions::uniffi_to_sign_keypair(identity);
        let crypto_prekey = types::PreKey {
            key_id: prekey.key_id,
            public_key: types::EncryptionPublicKey(prekey.public_key.bytes.to_vec()),
            secret_key: prekey.secret_key.to_vec(),
        };
        let signed = yzchat_crypto::hybrid_sign::HybridSign::sign(
            &crypto_identity,
            &crypto_prekey.public_key.0,
            domain::IDENTITY_BINDING,
        ).expect("signing");
        conversions::signed_pre_key_to_uniffi(types::SignedPreKey {
            key_id: crypto_prekey.key_id,
            public_key: crypto_prekey.public_key,
            signature: signed.dilithium_sig.into(), // Simplified
        })
    }

    fn create_key_bundle(&self, identity: HybridSignKeypair, signed_pre_key: SignedPreKey, one_time_pre_keys: Vec<PreKey>) -> KeyBundle {
        let crypto_identity = conversions::uniffi_to_sign_keypair(identity);
        let bundle = types::KeyBundle {
            identity_key: types::IdentityPublicKey(crypto_identity.verify_key_bytes()),
            signed_pre_key: types::SignedPreKey {
                key_id: signed_pre_key.key_id,
                public_key: types::EncryptionPublicKey(signed_pre_key.public_key.bytes.to_vec()),
                signature: signed_pre_key.signature.to_vec(),
            },
            one_time_pre_keys: one_time_pre_keys.into_iter().map(|p| types::PreKey {
                key_id: p.key_id,
                public_key: types::EncryptionPublicKey(p.public_key.bytes.to_vec()),
                secret_key: p.secret_key.to_vec(),
            }).collect(),
            timestamp: chrono::Utc::now().timestamp_millis(),
        };
        conversions::key_bundle_to_uniffi(bundle)
    }

    // X3DH Session establishment (simplified - real impl needs full X3DH)
    fn x3dh_initiate(&self, our_identity: HybridSignKeypair, our_kem_keypair: HybridKemKeypair, their_bundle: KeyBundle) -> (RatchetState, Uint8Array) {
        // Simplified: generate shared secret and initial ratchet state
        let shared_secret = hybrid_kem::HybridKemSharedSecret([0u8; sizes::CHACHA20POLY1305_KEY]);
        let state = ratchet::DoubleRatchet::initialize(&shared_secret, true).expect("ratchet init");
        let initial_msg = Vec::new(); // Would contain X3DH message in real impl
        (conversions::ratchet_state_to_uniffi(state), initial_msg.into())
    }

    fn x3dh_respond(&self, our_identity: HybridSignKeypair, our_kem_keypair: HybridKemKeypair, their_identity_pk: IdentityPublicKey, initial_message: Uint8Array) -> RatchetState {
        let shared_secret = hybrid_kem::HybridKemSharedSecret([0u8; sizes::CHACHA20POLY1305_KEY]);
        let state = ratchet::DoubleRatchet::initialize(&shared_secret, false).expect("ratchet init");
        conversions::ratchet_state_to_uniffi(state)
    }

    // Double Ratchet
    fn ratchet_initialize(&self, shared_secret: HybridKemSharedSecret, is_initiator: bool) -> RatchetState {
        let crypto_ss = hybrid_kem::HybridKemSharedSecret(shared_secret.bytes.to_vec().try_into().expect("32 bytes"));
        let state = ratchet::DoubleRatchet::initialize(&crypto_ss, is_initiator).expect("ratchet init");
        conversions::ratchet_state_to_uniffi(state)
    }

    fn ratchet_dh(&self, state: RatchetState, their_dh_pub: HybridKemPublicKey) -> RatchetState {
        let mut crypto_state = conversions::uniffi_to_ratchet_state(state);
        let crypto_dh = conversions::uniffi_to_kem_public_key(their_dh_pub);
        ratchet::DoubleRatchet::ratchet_dh(&mut crypto_state, &crypto_dh).expect("DH ratchet");
        conversions::ratchet_state_to_uniffi(crypto_state)
    }

    fn ratchet_encrypt(&self, state: RatchetState, plaintext: Uint8Array, associated_data: Uint8Array) -> RatchetMessage {
        let mut crypto_state = conversions::uniffi_to_ratchet_state(state);
        let msg = ratchet::DoubleRatchet::encrypt(&mut crypto_state, &plaintext, &associated_data).expect("encryption");
        conversions::ratchet_message_to_uniffi(msg)
    }

    fn ratchet_decrypt(&self, state: RatchetState, message: RatchetMessage, associated_data: Uint8Array) -> Uint8Array {
        let mut crypto_state = conversions::uniffi_to_ratchet_state(state);
        let crypto_msg = conversions::uniffi_to_ratchet_message(message);
        let plaintext = ratchet::DoubleRatchet::decrypt(&mut crypto_state, &crypto_msg, &associated_data).expect("decryption");
        plaintext.into()
    }

    fn ratchet_serialize(&self, state: RatchetState) -> Uint8Array {
        let crypto_state = conversions::uniffi_to_ratchet_state(state);
        let data = serde_json::to_vec(&crypto_state).expect("serialization");
        data.into()
    }

    fn ratchet_deserialize(&self, data: Uint8Array) -> RatchetState {
        let crypto_state: ratchet::RatchetState = serde_json::from_slice(&data).expect("deserialization");
        conversions::ratchet_state_to_uniffi(crypto_state)
    }

    // Symmetric encryption
    fn chacha20poly1305_encrypt(&self, key: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array, aad: Uint8Array) -> Uint8Array {
        use chacha20poly1305::{ChaCha20Poly1305, KeyInit, aead::Aead};
        let cipher = ChaCha20Poly1305::new_from_slice(&key).expect("valid key");
        let nonce_arr: [u8; 12] = nonce.to_vec().try_into().expect("12-byte nonce");
        let ciphertext = cipher.encrypt(&nonce_arr.into(), chacha20poly1305::aead::Payload { msg: &plaintext, aad: &aad }).expect("encryption");
        ciphertext.into()
    }

    fn chacha20poly1305_decrypt(&self, key: Uint8Array, nonce: Uint8Array, ciphertext: Uint8Array, aad: Uint8Array) -> Uint8Array {
        use chacha20poly1305::{ChaCha20Poly1305, KeyInit, aead::Aead};
        let cipher = ChaCha20Poly1305::new_from_slice(&key).expect("valid key");
        let nonce_arr: [u8; 12] = nonce.to_vec().try_into().expect("12-byte nonce");
        let plaintext = cipher.decrypt(&nonce_arr.into(), chacha20poly1305::aead::Payload { msg: &ciphertext, aad: &aad }).expect("decryption");
        plaintext.into()
    }

    // Random
    fn random_bytes(&self, len: u32) -> Uint8Array {
        let mut buf = vec![0u8; len as usize];
        yzchat_crypto::random_bytes(&mut buf);
        buf.into()
    }

    fn constant_time_eq(&self, a: Uint8Array, b: Uint8Array) -> bool {
        yzchat_crypto::constant_time_eq(&a, &b)
    }
}

// ============================================================================
// P2P MANAGER IMPLEMENTATION (Stub - will be replaced with iroh)
// ============================================================================

#[derive(Debug)]
pub struct P2PManagerImpl {
    inner: Arc<Mutex<Option<RustP2PManager>>>,
    event_callback: Arc<Mutex<Option<Box<dyn P2PEventCallback + Send + Sync>>>>,
    signaling_manager: Arc<Mutex<Option<SignalingManagerImpl>>>,
}

impl Default for P2PManagerImpl {
    fn default() -> Self {
        Self {
            inner: Arc::new(Mutex::new(None)),
            event_callback: Arc::new(Mutex::new(None)),
            signaling_manager: Arc::new(Mutex::new(None)),
        }
    }
}

#[export]
impl P2PManager for P2PManagerImpl {
    fn start(&self) -> Result<(), P2PError> {
        let mut inner = self.inner.lock().unwrap();
        if inner.is_some() {
            return Err(P2PError::AlreadyStarted);
        }
        let manager = RustP2PManager::new().map_err(p2p_error_to_uniffi)?;
        let signaling = Arc::new(SignalingManagerImpl {
            inner: manager.signaling(),
            event_callback: Arc::new(Mutex::new(None)),
        });
        *self.signaling_manager.lock().unwrap() = Some(signaling);
        *inner = Some(manager);
        Ok(())
    }

    fn stop(&self) -> Result<(), P2PError> {
        let mut inner = self.inner.lock().unwrap();
        if inner.is_none() {
            return Err(P2PError::NotStarted);
        }
        *inner = None;
        Ok(())
    }

    fn is_running(&self) -> bool {
        self.inner.lock().unwrap().is_some()
    }

    fn node_id(&self) -> Uint8Array {
        let inner = self.inner.lock().unwrap();
        inner.as_ref().map(|m| m.node_id().into()).unwrap_or_default()
    }

    fn export_node_keypair(&self) -> (Uint8Array, Uint8Array) {
        // Not implemented in stub
        (Vec::new().into(), Vec::new().into())
    }

    fn import_node_keypair(&self, _pk: Uint8Array, _sk: Uint8Array) -> Result<(), P2PError> {
        Err(P2PError::TransportError { reason: "Not implemented in stub".into() })
    }

    fn connect(&self, peer_node_id: Uint8Array) -> Result<(), P2PError> {
        let inner = self.inner.lock().unwrap();
        let manager = inner.as_ref().ok_or(P2PError::NotStarted)?;
        let node_id = peer_node_id.to_vec();
        // Stub always errors
        Err(P2PError::ConnectionFailed { reason: "P2P transport not implemented".into() })
    }

    fn disconnect(&self, _peer_node_id: Uint8Array) -> Result<(), P2PError> {
        Err(P2PError::TransportError { reason: "Not implemented".into() })
    }

    fn is_connected(&self, _peer_node_id: Uint8Array) -> bool {
        false
    }

    fn connected_peers(&self) -> Vec<Peer> {
        let inner = self.inner.lock().unwrap();
        inner.as_ref().map(|m| m.peers().into_iter().map(conversions::peer_to_uniffi).collect()).unwrap_or_default()
    }

    fn signaling(&self) -> SignalingManagerImpl {
        let signaling = self.signaling_manager.lock().unwrap();
        signaling.as_ref().cloned().unwrap_or_default()
    }

    fn send(&self, _peer_node_id: Uint8Array, _payload: Uint8Array) -> Result<(), P2PError> {
        Err(P2PError::SendFailed { reason: "P2P transport not implemented".into() })
    }

    fn broadcast(&self, _payload: Uint8Array) -> Result<(), P2PError> {
        Err(P2PError::SendFailed { reason: "P2P transport not implemented".into() })
    }

    fn set_event_callback(&self, callback: Box<dyn P2PEventCallback + Send + Sync>) {
        *self.event_callback.lock().unwrap() = Some(callback);
    }
}

// ============================================================================
// MEDIA MANAGER IMPLEMENTATION
// ============================================================================

#[derive(Debug, Default)]
pub struct MediaManagerImpl {
    audio_codec: Arc<Mutex<Option<AudioCodec>>>,
    video_encoder: Arc<Mutex<Option<VideoEncoder>>>,
    rust_media: Arc<Mutex<Option<RustMediaManager>>>,
    event_callback: Arc<Mutex<Option<Box<dyn MediaEventCallback + Send + Sync>>>>,
}

#[export]
impl MediaManager for MediaManagerImpl {
    fn init_audio(&self, sample_rate: u32, channels: u16) -> Result<(), MediaError> {
        let codec = AudioCodec::new(sample_rate, channels).map_err(media_error_to_uniffi)?;
        *self.audio_codec.lock().unwrap() = Some(codec);
        Ok(())
    }

    fn encode_audio(&self, samples: Int16Array) -> Uint8Array {
        let mut codec_guard = self.audio_codec.lock().unwrap();
        let codec = codec_guard.as_mut().expect("Audio not initialized");
        let samples_vec: Vec<i16> = samples.to_vec();
        let encoded = codec.encode(&samples_vec).expect("audio encode");
        encoded.into()
    }

    fn decode_audio(&self, payload: Uint8Array) -> Int16Array {
        let mut codec_guard = self.audio_codec.lock().unwrap();
        let codec = codec_guard.as_mut().expect("Audio not initialized");
        let decoded = codec.decode(&payload).expect("audio decode");
        decoded.into()
    }

    fn init_video_encoder(&self, width: u32, height: u32, _bitrate_kbps: u32) -> Result<(), MediaError> {
        let encoder = VideoEncoder::new(width, height);
        *self.video_encoder.lock().unwrap() = Some(encoder);
        Ok(())
    }

    fn encode_video(&self, y: Uint8Array, u: Uint8Array, v: Uint8Array, _keyframe: bool) -> Uint8Array {
        // Stub - real implementation would use rav1e
        Vec::new().into()
    }

    fn decode_video(&self, _payload: Uint8Array) -> (Uint8Array, Uint8Array, Uint8Array) {
        // Stub
        (Vec::new().into(), Vec::new().into(), Vec::new().into())
    }

    fn start_call_media(&self, _config: CallConfig) -> Result<(), MediaError> {
        let mut rust_media = RustMediaManager::new();
        rust_media.init_audio(48000, 2).map_err(media_error_to_uniffi)?;
        *self.rust_media.lock().unwrap() = Some(rust_media);
        Ok(())
    }

    fn stop_call_media(&self, _call_id: string) -> Result<(), MediaError> {
        *self.rust_media.lock().unwrap() = None;
        Ok(())
    }

    fn set_audio_muted(&self, _call_id: string, _muted: boolean) {
        // Implementation would mute audio capture
    }

    fn set_video_muted(&self, _call_id: string, _muted: boolean) {
        // Implementation would mute video capture
    }

    fn switch_camera(&self, _call_id: string) {
        // Implementation would switch camera
    }

    fn set_event_callback(&self, callback: Box<dyn MediaEventCallback + Send + Sync>) {
        *self.event_callback.lock().unwrap() = Some(callback);
    }
}

// ============================================================================
// CALL MANAGER IMPLEMENTATION (Stub)
// ============================================================================

#[derive(Debug, Default)]
pub struct CallManagerImpl {
    event_callback: Arc<Mutex<Option<Box<dyn CallEventCallback + Send + Sync>>>>,
}

#[export]
impl CallManager for CallManagerImpl {
    fn initiate_call(&self, _peer_id: Uint8Array, _call_type: CallType, _config: CallConfig) -> Result<string, CallError> {
        Err(CallError::SignalingFailed { reason: "Call signaling not implemented".into() })
    }

    fn accept_call(&self, _call_id: string) -> Result<(), CallError> {
        Err(CallError::InvalidState { current: "Idle".into(), expected: "Ringing".into() })
    }

    fn reject_call(&self, _call_id: string) -> Result<(), CallError> {
        Err(CallError::InvalidState { current: "Idle".into(), expected: "Ringing".into() })
    }

    fn end_call(&self, _call_id: string) -> Result<(), CallError> {
        Err(CallError::InvalidState { current: "Idle".into(), expected: "Connected".into() })
    }

    fn hold_call(&self, _call_id: string) -> Result<(), CallError> {
        Err(CallError::InvalidState { current: "Idle".into(), expected: "Connected".into() })
    }

    fn resume_call(&self, _call_id: string) -> Result<(), CallError> {
        Err(CallError::InvalidState { current: "Idle".into(), expected: "Holding".into() })
    }

    fn call_state(&self, _call_id: string) -> CallState {
        CallState::Idle
    }

    fn active_calls(&self) -> Vec<string> {
        Vec::new()
    }

    fn set_event_callback(&self, callback: Box<dyn CallEventCallback + Send + Sync>) {
        *self.event_callback.lock().unwrap() = Some(callback);
    }
}

// ============================================================================
// MESSAGE MANAGER IMPLEMENTATION (Stub)
// ============================================================================

#[derive(Debug, Default)]
pub struct MessageManagerImpl;

#[export]
impl MessageManager for MessageManagerImpl {
    fn send_message(&self, _conversation_id: string, _message: Message) -> Result<(), CryptoError> {
        Err(CryptoError::Other { reason: anyhow::anyhow!("Not implemented") })
    }

    fn receive_message(&self, _ciphertext: Uint8Array, _from: IdentityPublicKey) -> Result<Message, CryptoError> {
        Err(CryptoError::Other { reason: anyhow::anyhow!("Not implemented") })
    }

    fn create_conversation(&self, _peer_id: Uint8Array) -> string {
        uuid::Uuid::new_v4().to_string()
    }

    fn get_conversation(&self, _conversation_id: string) -> Option<Conversation> {
        None
    }

    fn list_conversations(&self) -> Vec<Conversation> {
        Vec::new()
    }

    fn get_messages(&self, _conversation_id: string, _limit: u32, _before_id: Option<string>) -> Vec<Message> {
        Vec::new()
    }

    fn add_contact(&self, _contact: Contact) {
        // Would store in database
    }

    fn remove_contact(&self, _peer_id: Uint8Array) {
        // Would remove from database
    }

    fn get_contact(&self, _peer_id: Uint8Array) -> Option<Contact> {
        None
    }

    fn list_contacts(&self) -> Vec<Contact> {
        Vec::new()
    }
}

// ============================================================================
// GROUP MANAGER IMPLEMENTATION (Stub)
// ============================================================================

#[derive(Debug, Default)]
pub struct GroupManagerImpl;

#[export]
impl GroupManager for GroupManagerImpl {
    fn create_group(&self, _name: string, _members: Vec<GroupMember>) -> Group {
        Group {
            id: uuid::Uuid::new_v4().to_string(),
            name: _name,
            creator: IdentityPublicKey { bytes: Vec::new().into() },
            members: _members,
            created_at: chrono::Utc::now().timestamp_millis(),
            updated_at: chrono::Utc::now().timestamp_millis(),
        }
    }

    fn add_member(&self, _group_id: string, _member: GroupMember) -> Result<(), CryptoError> {
        Err(CryptoError::Other { reason: anyhow::anyhow!("Not implemented") })
    }

    fn remove_member(&self, _group_id: string, _member_id: IdentityPublicKey) -> Result<(), CryptoError> {
        Err(CryptoError::Other { reason: anyhow::anyhow!("Not implemented") })
    }

    fn update_member_role(&self, _group_id: string, _member_id: IdentityPublicKey, _role: GroupRole) -> Result<(), CryptoError> {
        Err(CryptoError::Other { reason: anyhow::anyhow!("Not implemented") })
    }

    fn get_group(&self, _group_id: string) -> Option<Group> {
        None
    }

    fn list_groups(&self) -> Vec<Group> {
        Vec::new()
    }
}

// ============================================================================
// SIGNALING MANAGER IMPLEMENTATION
// ============================================================================

#[derive(Debug)]
pub struct SignalingManagerImpl {
    inner: Arc<RustSignalingManager>,
    event_callback: Arc<Mutex<Option<Box<dyn SignalingEventCallback + Send + Sync>>>>,
}

impl Default for SignalingManagerImpl {
    fn default() -> Self {
        // This default won't be used; SignalingManager is created via P2PManager
        // We provide a dummy for the trait implementation
        Self {
            inner: Arc::new(RustSignalingManager::new(Vec::new())),
            event_callback: Arc::new(Mutex::new(None)),
        }
    }
}

#[export]
impl SignalingManager for SignalingManagerImpl {
    fn initiate_call(&self, peer_id: Uint8Array, call_type: CallType, local_sdp: string, local_ice_candidates: Vec<IceCandidate>) -> Result<string, SignalingError> {
        let p2p_call_type = conversions::uniffi_to_call_type(call_type);
        let p2p_ice_candidates: Vec<P2PIceCandidate> = local_ice_candidates.into_iter().map(conversions::uniffi_to_ice_candidate).collect();
        
        let rt = tokio::runtime::Handle::current();
        let call_id = rt.block_on(async {
            self.inner.initiate_call(peer_id.to_vec(), p2p_call_type, local_sdp, p2p_ice_candidates).await
        }).map_err(signaling_error_to_uniffi)?;
        
        Ok(call_id)
    }

    fn accept_call(&self, call_id: string, local_sdp: string, local_ice_candidates: Vec<IceCandidate>) -> Result<(), SignalingError> {
        let p2p_ice_candidates: Vec<P2PIceCandidate> = local_ice_candidates.into_iter().map(conversions::uniffi_to_ice_candidate).collect();
        
        let rt = tokio::runtime::Handle::current();
        rt.block_on(async {
            self.inner.accept_call(&call_id, local_sdp, p2p_ice_candidates).await
        }).map_err(signaling_error_to_uniffi)?;
        
        Ok(())
    }

    fn reject_call(&self, call_id: string, reason: string) -> Result<(), SignalingError> {
        let rt = tokio::runtime::Handle::current();
        rt.block_on(async {
            self.inner.reject_call(&call_id, reason).await
        }).map_err(signaling_error_to_uniffi)?;
        
        Ok(())
    }

    fn end_call(&self, call_id: string) -> Result<(), SignalingError> {
        let rt = tokio::runtime::Handle::current();
        rt.block_on(async {
            self.inner.end_call(&call_id).await
        }).map_err(signaling_error_to_uniffi)?;
        
        Ok(())
    }

    fn hold_call(&self, call_id: string, hold: boolean) -> Result<(), SignalingError> {
        let rt = tokio::runtime::Handle::current();
        rt.block_on(async {
            self.inner.hold_call(&call_id, hold).await
        }).map_err(signaling_error_to_uniffi)?;
        
        Ok(())
    }

    fn send_ice_candidate(&self, call_id: string, candidate: IceCandidate) -> Result<(), SignalingError> {
        let p2p_candidate = conversions::uniffi_to_ice_candidate(candidate);
        
        let rt = tokio::runtime::Handle::current();
        rt.block_on(async {
            self.inner.send_ice_candidate(&call_id, p2p_candidate).await
        }).map_err(signaling_error_to_uniffi)?;
        
        Ok(())
    }

    fn renegotiate(&self, call_id: string, new_sdp: string) -> Result<(), SignalingError> {
        let rt = tokio::runtime::Handle::current();
        rt.block_on(async {
            self.inner.renegotiate(&call_id, new_sdp).await
        }).map_err(signaling_error_to_uniffi)?;
        
        Ok(())
    }

    fn get_call(&self, call_id: string) -> Option<CallInfo> {
        let rt = tokio::runtime::Handle::current();
        rt.block_on(async {
            self.inner.get_call(&call_id).await
        }).map(conversions::call_info_to_uniffi)
    }

    fn list_calls(&self) -> Vec<CallInfo> {
        let rt = tokio::runtime::Handle::current();
        rt.block_on(async {
            self.inner.list_calls().await
        }).into_iter().map(conversions::call_info_to_uniffi).collect()
    }

    fn active_calls(&self) -> Vec<CallInfo> {
        let rt = tokio::runtime::Handle::current();
        rt.block_on(async {
            self.inner.active_calls().await
        }).into_iter().map(conversions::call_info_to_uniffi).collect()
    }

    fn set_event_callback(&self, callback: Box<dyn SignalingEventCallback + Send + Sync>) {
        *self.event_callback.lock().unwrap() = Some(callback);
    }
}

// ============================================================================
// MAIN YZCHAT ENTRY POINT
// ============================================================================

#[derive(Debug, Default)]
pub struct YzchatImpl {
    crypto: CryptoManagerImpl,
    p2p: P2PManagerImpl,
    media: MediaManagerImpl,
    calls: CallManagerImpl,
    messages: MessageManagerImpl,
    groups: GroupManagerImpl,
    signaling: Arc<SignalingManagerImpl>,
}

#[export]
impl Yzchat for YzchatImpl {
    fn crypto(&self) -> CryptoManagerImpl {
        CryptoManagerImpl
    }

    fn p2p(&self) -> P2PManagerImpl {
        P2PManagerImpl::default()
    }

    fn media(&self) -> MediaManagerImpl {
        MediaManagerImpl::default()
    }

    fn calls(&self) -> CallManagerImpl {
        CallManagerImpl::default()
    }

    fn messages(&self) -> MessageManagerImpl {
        MessageManagerImpl
    }

    fn groups(&self) -> GroupManagerImpl {
        GroupManagerImpl
    }

    fn signaling(&self) -> SignalingManagerImpl {
        // In a real implementation, this would return the signaling manager from P2PManager
        // For now, return a default (will be overridden when P2P is started)
        SignalingManagerImpl::default()
    }

    fn initialize(&self, _data_dir: string) -> Result<(), CryptoError> {
        // Initialize logging, crypto provider, etc.
        Ok(())
    }

    fn shutdown(&self) {
        // Cleanup
    }

    fn version(&self) -> String {
        env!("CARGO_PKG_VERSION").to_string()
    }
}

#[export]
fn create_yzchat() -> YzchatImpl {
    YzchatImpl::default()
}
