//! Double Ratchet Implementation for yzchat
//!
//! Implements the Double Ratchet algorithm with hybrid KEM (ML-KEM-768 + X25519)
//! for post-quantum forward secrecy. Based on the Signal Protocol specification.

use crate::{
    domain,
    hybrid_kem::{HybridKemKeypair, HybridKemPublicKey, HybridKemSharedSecret},
    sizes, CryptoError, Result,
};
use chacha20poly1305::{
    aead::{Aead, AeadCore, KeyInit, OsRng},
    ChaCha20Poly1305, Key, Nonce,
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

    /// Perform a DH ratchet step: derive new root key and chain keys
    pub fn ratchet_dh(state: &mut RatchetState, remote_dh_pk: &HybridKemPublicKey) -> Result<()> {
        // Generate new ephemeral keypair if not already set
        let dh_keypair = state.next_dh_ratchet.take().unwrap_or_else(|| {
            HybridKem::generate().expect("DH keypair generation")
        });

        // Perform KEM decapsulation with our ephemeral secret and their public key
        let shared_secret = HybridKem::decapsulate(&dh_keypair.secret_key(), remote_dh_pk)?;

        // Derive new root key and receiving chain key
        let hkdf = Hkdf::<Sha256>::new(Some(&state.root_key), shared_secret.as_ref());
        let mut okm = [0u8; sizes::CHACHA20POLY1305_KEY * 2];
        hkdf.expand(b"yzchat-dh-ratchet", &mut okm)
            .map_err(|_| CryptoError::Other(anyhow::anyhow!("hkdf expand failed")))?;

        state.root_key = okm[..sizes::CHACHA20POLY1305_KEY].try_into().unwrap();
        state.recv_chain_key = okm[sizes::CHACHA20POLY1305_KEY..].try_into().unwrap();

        // Reset receiving chain
        state.recv_message_number = 0;
        state.recv_chain_length = 0;

        // Store their DH public key for skipped message keys
        state.next_dh_ratchet = Some(dh_keypair);

        Ok(())
    }

    /// Derive next message key from chain key (KDF-CK)
    fn chain_key_next(chain_key: &[u8; sizes::CHACHA20POLY1305_KEY]) -> ([u8; sizes::CHACHA20POLY1305_KEY], [u8; sizes::CHACHA20POLY1305_KEY]) {
        let hkdf = Hkdf::<Sha256>::new(None, chain_key);
        let mut okm = [0u8; sizes::CHACHA20POLY1305_KEY * 2];
        hkdf.expand(b"yzchat-chain-key", &mut okm)
            .expect("hkdf expand should not fail with fixed output size");
        
        let next_chain_key = okm[..sizes::CHACHA20POLY1305_KEY].try_into().unwrap();
        let message_key = okm[sizes::CHACHA20POLY1305_KEY..].try_into().unwrap();
        (next_chain_key, message_key)
    }

    /// Encrypt a plaintext message
    pub fn encrypt(
        state: &mut RatchetState,
        plaintext: &[u8],
        associated_data: &[u8],
    ) -> Result<RatchetMessage> {
        // Derive message key from sending chain
        let (next_send_chain_key, message_key) = Self::chain_key_next(&state.send_chain_key);
        state.send_chain_key = next_send_chain_key;
        state.send_message_number += 1;
        state.send_chain_length += 1;

        // Create header with our current DH public key
        let dh_keypair = state.next_dh_ratchet.as_ref()
            .ok_or(CryptoError::MissingDhRatchet)?;
        let header = RatchetHeader {
            dh_public: dh_keypair.public_key(),
            message_number: state.send_message_number,
            previous_chain_length: state.send_chain_length - 1,
        };

        // Encrypt with ChaCha20-Poly1305
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&message_key));
        let nonce = ChaCha20Poly1305::generate_nonce(&mut OsRng);
        
        let mut payload = plaintext.to_vec();
        let ciphertext = cipher.encrypt(&nonce, chacha20poly1305::aead::Payload {
            msg: &payload,
            aad: associated_data,
        }).map_err(|_| CryptoError::EncryptionFailed)?;

        // Prepend nonce to ciphertext
        let mut full_ciphertext = nonce.to_vec();
        full_ciphertext.extend_from_slice(&ciphertext);

        Ok(RatchetMessage { header, ciphertext: full_ciphertext })
    }

    /// Decrypt a ciphertext message
    pub fn decrypt(
        state: &mut RatchetState,
        message: &RatchetMessage,
        associated_data: &[u8],
    ) -> Result<Vec<u8>> {
        // Check if we need to perform DH ratchet
        if state.recv_chain_length == 0 || message.header.dh_public != state.next_dh_ratchet.as_ref().map(|k| k.public_key()) {
            // Perform DH ratchet step
            Self::ratchet_dh(state, &message.header.dh_public)?;
        }

        // Check for skipped message keys
        if message.header.message_number < state.recv_message_number {
            // Try to find skipped key
            if let Some(pos) = state.skipped_keys.iter().position(|k| {
                k.dh_public == message.header.dh_public && k.message_number == message.header.message_number
            }) {
                let skipped = state.skipped_keys.remove(pos).unwrap();
                return Self::decrypt_with_key(&message.ciphertext, &skipped.message_key, associated_data);
            }
            return Err(CryptoError::DecryptionFailed);
        }

        // Skip forward to the message number
        if message.header.message_number > state.recv_message_number {
            let skip_count = message.header.message_number - state.recv_message_number;
            if skip_count as usize > state.max_skip {
                return Err(CryptoError::MaxSkipExceeded);
            }
            
            // Generate and store skipped message keys
            for i in 1..=skip_count {
                let (next_chain_key, message_key) = Self::chain_key_next(&state.recv_chain_key);
                state.recv_chain_key = next_chain_key;
                
                state.skipped_keys.push_back(SkippedMessageKey {
                    dh_public: message.header.dh_public.clone(),
                    message_number: state.recv_message_number + i,
                    message_key,
                });
            }
            state.recv_message_number = message.header.message_number;
            state.recv_chain_length = message.header.previous_chain_length + skip_count;
        }

        // Derive message key for this message
        let (next_chain_key, message_key) = Self::chain_key_next(&state.recv_chain_key);
        state.recv_chain_key = next_chain_key;
        state.recv_message_number += 1;
        state.recv_chain_length += 1;

        Self::decrypt_with_key(&message.ciphertext, &message_key, associated_data)
    }

    /// Decrypt with a specific message key
    fn decrypt_with_key(
        ciphertext: &[u8],
        message_key: &[u8; sizes::CHACHA20POLY1305_KEY],
        associated_data: &[u8],
    ) -> Result<Vec<u8>> {
        if ciphertext.len() < sizes::CHACHA20POLY1305_NONCE + sizes::CHACHA20POLY1305_TAG {
            return Err(CryptoError::InvalidCiphertextSize {
                expected: sizes::CHACHA20POLY1305_NONCE + sizes::CHACHA20POLY1305_TAG,
                actual: ciphertext.len(),
            });
        }

        let nonce = Nonce::from_slice(&ciphertext[..sizes::CHACHA20POLY1305_NONCE]);
        let encrypted = &ciphertext[sizes::CHACHA20POLY1305_NONCE..];

        let cipher = ChaCha20Poly1305::new(Key::from_slice(message_key));
        let plaintext = cipher.decrypt(nonce, chacha20poly1305::aead::Payload {
            msg: encrypted,
            aad: associated_data,
        }).map_err(|_| CryptoError::DecryptionFailed)?;

        Ok(plaintext)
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
    use crate::hybrid_kem::HybridKem;

    #[test]
    fn double_ratchet_encrypt_decrypt_roundtrip() {
        let shared_secret = HybridKemSharedSecret([42; sizes::CHACHA20POLY1305_KEY]);
        let mut alice_state = DoubleRatchet::initialize(&shared_secret, true).unwrap();
        let mut bob_state = DoubleRatchet::initialize(&shared_secret, false).unwrap();

        // Alice generates DH keypair for first message
        let alice_dh = HybridKem::generate().unwrap();
        alice_state.next_dh_ratchet = Some(alice_dh.clone());

        // Alice encrypts
        let plaintext = b"Hello, Bob!";
        let aad = b"message-1";
        let msg = DoubleRatchet::encrypt(&mut alice_state, plaintext, aad).unwrap();

        // Bob decrypts (will trigger DH ratchet)
        let decrypted = DoubleRatchet::decrypt(&mut bob_state, &msg, aad).unwrap();
        assert_eq!(decrypted, plaintext);

        // Bob replies - generates his own DH keypair
        let bob_dh = HybridKem::generate().unwrap();
        bob_state.next_dh_ratchet = Some(bob_dh.clone());

        let reply = DoubleRatchet::encrypt(&mut bob_state, b"Hi Alice!", aad).unwrap();
        
        // Alice decrypts (will trigger DH ratchet)
        let decrypted_reply = DoubleRatchet::decrypt(&mut alice_state, &reply, aad).unwrap();
        assert_eq!(decrypted_reply, b"Hi Alice!");
    }

    #[test]
    fn double_ratchet_out_of_order() {
        let shared_secret = HybridKemSharedSecret([99; sizes::CHACHA20POLY1305_KEY]);
        let mut alice_state = DoubleRatchet::initialize(&shared_secret, true).unwrap();
        let mut bob_state = DoubleRatchet::initialize(&shared_secret, false).unwrap();

        let alice_dh = HybridKem::generate().unwrap();
        alice_state.next_dh_ratchet = Some(alice_dh.clone());

        let aad = b"test";

        // Send messages 1, 2, 3
        let msg1 = DoubleRatchet::encrypt(&mut alice_state, b"msg1", aad).unwrap();
        let msg2 = DoubleRatchet::encrypt(&mut alice_state, b"msg2", aad).unwrap();
        let msg3 = DoubleRatchet::encrypt(&mut alice_state, b"msg3", aad).unwrap();

        // Receive out of order: 3, 1, 2
        let decrypted3 = DoubleRatchet::decrypt(&mut bob_state, &msg3, aad).unwrap();
        assert_eq!(decrypted3, b"msg3");

        let decrypted1 = DoubleRatchet::decrypt(&mut bob_state, &msg1, aad).unwrap();
        assert_eq!(decrypted1, b"msg1");

        let decrypted2 = DoubleRatchet::decrypt(&mut bob_state, &msg2, aad).unwrap();
        assert_eq!(decrypted2, b"msg2");
    }

    #[test]
    fn ratchet_serialization() {
        let shared_secret = HybridKemSharedSecret([123; sizes::CHACHA20POLY1305_KEY]);
        let state = DoubleRatchet::initialize(&shared_secret, true).unwrap();
        
        let serialized = serde_json::to_vec(&state).unwrap();
        let deserialized: RatchetState = serde_json::from_slice(&serialized).unwrap();
        
        assert_eq!(state.root_key, deserialized.root_key);
        assert_eq!(state.send_chain_key, deserialized.send_chain_key);
        assert_eq!(state.recv_chain_key, deserialized.recv_chain_key);
    }
}
