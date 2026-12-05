//! Double Ratchet Implementation for yzchat
//!
//! Prototype only. The message and DH operations are disabled until the
//! protocol is implemented and independently verified.

use crate::{
    domain,
    hybrid_kem::{HybridKemKeypair, HybridKemPublicKey, HybridKemSharedSecret},
    sizes, CryptoError, Result,
};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::VecDeque;
use std::fmt;

/// Double Ratchet state
#[derive(Clone, Serialize, Deserialize)]
pub struct RatchetState {
    // Root key chain
    pub root_key: [u8; sizes::CHACHA20POLY1305_KEY],

    // Sending chain
    pub send_chain_key: [u8; sizes::CHACHA20POLY1305_KEY],
    pub send_message_number: u32,
    pub send_chain_length: u32,

    // Receiving chain
    pub recv_chain_key: [u8; sizes::CHACHA20POLY1305_KEY],
    pub recv_message_number: u32,
    pub recv_chain_length: u32,

    // Next DH ratchet (for DH ratchet step)
    pub next_dh_ratchet: Option<HybridKemKeypair>,

    // Skipped message keys for out-of-order delivery
    pub skipped_keys: VecDeque<SkippedMessageKey>,

    // Maximum skipped keys to store
    pub max_skip: usize,
}

/// Skipped message key for out-of-order messages
#[derive(Clone, Serialize, Deserialize)]
pub struct SkippedMessageKey {
    pub dh_public: HybridKemPublicKey,
    pub message_number: u32,
    pub message_key: [u8; sizes::CHACHA20POLY1305_KEY],
}

impl fmt::Debug for RatchetState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RatchetState")
            .field("send_msg_num", &self.send_message_number)
            .field("recv_msg_num", &self.recv_message_number)
            .field("skipped_keys", &self.skipped_keys.len())
            .finish_non_exhaustive()
    }
}

/// Double Ratchet operations
pub struct DoubleRatchet;

impl DoubleRatchet {
    /// Initialize a new Double Ratchet session from a shared secret
    pub fn initialize(
        shared_secret: &HybridKemSharedSecret,
        is_initiator: bool,
    ) -> Result<RatchetState> {
        // Derive root key and initial chain keys from shared secret
        let hkdf = Hkdf::<Sha256>::new(Some(domain::MESSAGE_ENCRYPTION), shared_secret.as_ref());
        let mut okm = [0u8; sizes::CHACHA20POLY1305_KEY * 3];
        hkdf.expand(b"yzchat-double-ratchet-init", &mut okm)
            .map_err(|_| CryptoError::Other(anyhow::anyhow!("hkdf expand failed")))?;

        let root_key = okm[..sizes::CHACHA20POLY1305_KEY].try_into().unwrap();
        let (send_chain_key, recv_chain_key) = if is_initiator {
            (
                okm[sizes::CHACHA20POLY1305_KEY..2 * sizes::CHACHA20POLY1305_KEY]
                    .try_into()
                    .unwrap(),
                okm[2 * sizes::CHACHA20POLY1305_KEY..].try_into().unwrap(),
            )
        } else {
            (
                okm[2 * sizes::CHACHA20POLY1305_KEY..].try_into().unwrap(),
                okm[sizes::CHACHA20POLY1305_KEY..2 * sizes::CHACHA20POLY1305_KEY]
                    .try_into()
                    .unwrap(),
            )
        };

        Ok(RatchetState {
            root_key,
            send_chain_key,
            send_message_number: 0,
            send_chain_length: 0,
            recv_chain_key,
            recv_message_number: 0,
            recv_chain_length: 0,
            next_dh_ratchet: None,
            skipped_keys: VecDeque::new(),
            max_skip: 1000,
        })
    }

    /// Disabled until the ratchet protocol and key exchange are verified.
    pub fn ratchet_dh(_state: &mut RatchetState, _remote_dh_pk: &HybridKemPublicKey) -> Result<()> {
        Err(CryptoError::RatchetUnavailable)
    }

    /// Disabled: the prototype does not safely establish a sending chain.
    pub fn encrypt(
        _state: &mut RatchetState,
        _plaintext: &[u8],
        _associated_data: &[u8],
    ) -> Result<(Vec<u8>, u32, HybridKemPublicKey)> {
        Err(CryptoError::RatchetUnavailable)
    }

    /// Disabled: receive-state changes have not been authenticated safely.
    pub fn decrypt(
        _state: &mut RatchetState,
        _ciphertext: &[u8],
        _associated_data: &[u8],
        _msg_num: u32,
        _dh_pk: &HybridKemPublicKey,
    ) -> Result<Vec<u8>> {
        Err(CryptoError::RatchetUnavailable)
    }

}

/// Message header for Double Ratchet
#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct RatchetHeader {
    pub dh_public: HybridKemPublicKey,
    pub message_number: u32,
    pub previous_chain_length: u32,
}

/// Encrypted message with header
#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct RatchetMessage {
    pub header: RatchetHeader,
    pub ciphertext: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_operations_do_not_modify_state() {
        let secret = HybridKemSharedSecret([7; sizes::CHACHA20POLY1305_KEY]);
        let mut state = DoubleRatchet::initialize(&secret, true).unwrap();
        let initial = serde_json::to_vec(&state).unwrap();
        let key = HybridKemPublicKey {
            kyber_pk: Vec::new(),
            x25519_pk: Vec::new(),
        };
        assert!(matches!(
            DoubleRatchet::ratchet_dh(&mut state, &key),
            Err(CryptoError::RatchetUnavailable)
        ));
        assert!(initial == serde_json::to_vec(&state).unwrap());
        assert!(matches!(
            DoubleRatchet::encrypt(&mut state, b"message", b"aad"),
            Err(CryptoError::RatchetUnavailable)
        ));
        assert!(initial == serde_json::to_vec(&state).unwrap());
        assert!(matches!(
            DoubleRatchet::decrypt(&mut state, b"ciphertext", b"aad", u32::MAX, &key),
            Err(CryptoError::RatchetUnavailable)
        ));
        assert!(initial == serde_json::to_vec(&state).unwrap());
    }
}
