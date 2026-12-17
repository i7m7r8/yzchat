//! Double Ratchet Implementation for yzchat
//!
//! Implements the Double Ratchet algorithm with a hybrid KEM
//! (ML-KEM-768 + X25519) ratchet step for post-quantum forward secrecy.
//! Based on the Signal Protocol specification, adapted from Diffie-Hellman
//! to a KEM: where Signal mixes `DH(own_secret, peer_public)` into the
//! root chain, this implementation encapsulates to the peer's current
//! hybrid public key and mixes the resulting shared secret into the root
//! chain. The KEM ciphertext travels in the message header of the first
//! message sent after learning a new peer public key; the peer
//! decapsulates it with its current secret key to derive the matching
//! receiving chain.
//!
//! The previous version of this module tried to decapsulate using the
//! peer's *public* key (ECDH thinking applied to a KEM), which neither
//! compiled nor could have worked: decapsulation needs a ciphertext.
//! It also ratcheted on the first received message and had an off-by-one
//! in skipped-key handling, so no message could ever be decrypted.

use crate::{
    domain,
    hybrid_kem::{
        HybridKem, HybridKemCiphertext, HybridKemKeypair, HybridKemPublicKey, HybridKemSharedSecret,
    },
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

    // Sending chain. `send_message_number` counts messages sent in the
    // current chain (the next header carries it as its message number);
    // `send_chain_length` is the number of messages sent in the previous
    // chain (Signal's PN), reported in every header of the current chain.
    pub send_chain_key: [u8; sizes::CHACHA20POLY1305_KEY],
    pub send_message_number: u32,
    pub send_chain_length: u32,

    // Receiving chain, same numbering as the sending chain.
    pub recv_chain_key: [u8; sizes::CHACHA20POLY1305_KEY],
    pub recv_message_number: u32,
    pub recv_chain_length: u32,

    // Our current hybrid KEM keypair. The public half is advertised in
    // message headers; the secret half decapsulates the peer's next
    // ratchet ciphertext. Rotated on every sending ratchet step.
    pub next_dh_ratchet: Option<HybridKemKeypair>,

    // The peer's latest hybrid public key, learned from message headers.
    #[serde(default)]
    pub peer_dh_public: Option<HybridKemPublicKey>,

    // The peer public key our current sending chain was derived from by
    // encapsulation, or `None` while still on the initial chain. A
    // sending ratchet step is due when this differs from
    // `peer_dh_public`.
    #[serde(default)]
    pub encapsulated_to: Option<HybridKemPublicKey>,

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
    /// Initialize a new Double Ratchet session from a shared secret.
    ///
    /// Derives the root key and the initial sending/receiving chain keys
    /// (mirrored between initiator and responder) and generates the
    /// initial hybrid KEM keypair whose public half is advertised in
    /// outgoing headers. Callers may replace `next_dh_ratchet` with a
    /// keypair whose public half the peer already knows (e.g. from a
    /// pre-key bundle) before sending or receiving.
    ///
    /// # Errors
    /// Returns an error if key derivation or initial keypair
    /// generation fails.
    ///
    /// # Panics
    /// Panics only if HKDF output slicing is inconsistent, which
    /// cannot happen with the fixed output sizes used here.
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
            next_dh_ratchet: Some(HybridKem::generate()?),
            peer_dh_public: None,
            encapsulated_to: None,
            skipped_keys: VecDeque::new(),
            max_skip: 1000,
        })
    }

    /// Root-chain KDF: mix a ratchet shared secret into the root key,
    /// producing the next root key and a fresh chain key. Both sides of
    /// a ratchet step derive identical output from the same inputs.
    fn kdf_rk(
        root_key: &[u8; sizes::CHACHA20POLY1305_KEY],
        shared_secret: &HybridKemSharedSecret,
    ) -> (
        [u8; sizes::CHACHA20POLY1305_KEY],
        [u8; sizes::CHACHA20POLY1305_KEY],
    ) {
        let hkdf = Hkdf::<Sha256>::new(Some(root_key), shared_secret.as_ref());
        let mut okm = [0u8; sizes::CHACHA20POLY1305_KEY * 2];
        hkdf.expand(b"yzchat-dh-ratchet", &mut okm)
            .expect("hkdf expand should not fail with fixed output size");
        (
            okm[..sizes::CHACHA20POLY1305_KEY].try_into().unwrap(),
            okm[sizes::CHACHA20POLY1305_KEY..].try_into().unwrap(),
        )
    }

    /// Receiving ratchet step: the peer encapsulated to our current
    /// public key and sent `kem_ciphertext` with its new public key
    /// `remote_dh_pk`. Decapsulate, derive the new root key and
    /// receiving chain, and remember the peer's new public key so the
    /// next outgoing message encapsulates to it.
    ///
    /// `previous_chain_length` is the header's count of messages the
    /// peer sent in its previous chain; keys for any of those we have
    /// not received yet are stored as skipped keys first.
    ///
    /// # Errors
    /// Returns [`CryptoError::MissingDhRatchet`] if no local keypair
    /// is set, [`CryptoError::MaxSkipExceeded`] if too many previous
    /// messages were skipped, or a decapsulation error if the
    /// ciphertext is invalid.
    pub fn ratchet_dh(
        state: &mut RatchetState,
        remote_dh_pk: &HybridKemPublicKey,
        kem_ciphertext: &HybridKemCiphertext,
        previous_chain_length: u32,
    ) -> Result<()> {
        // Store skipped keys for the tail of the previous receiving chain
        if let Some(old_peer_pk) = state.peer_dh_public.clone() {
            Self::skip_message_keys(state, &old_peer_pk, previous_chain_length)?;
        }

        let own_keypair = state
            .next_dh_ratchet
            .as_ref()
            .ok_or(CryptoError::MissingDhRatchet)?;
        let shared_secret = HybridKem::decapsulate(&own_keypair.secret_key(), kem_ciphertext)?;

        let (root_key, recv_chain_key) = Self::kdf_rk(&state.root_key, &shared_secret);
        state.root_key = root_key;
        state.recv_chain_key = recv_chain_key;
        state.recv_chain_length = state.recv_message_number;
        state.recv_message_number = 0;
        state.peer_dh_public = Some(remote_dh_pk.clone());

        Ok(())
    }

    /// Derive next message key from chain key (KDF-CK)
    fn chain_key_next(
        chain_key: &[u8; sizes::CHACHA20POLY1305_KEY],
    ) -> (
        [u8; sizes::CHACHA20POLY1305_KEY],
        [u8; sizes::CHACHA20POLY1305_KEY],
    ) {
        let hkdf = Hkdf::<Sha256>::new(None, chain_key);
        let mut okm = [0u8; sizes::CHACHA20POLY1305_KEY * 2];
        hkdf.expand(b"yzchat-chain-key", &mut okm)
            .expect("hkdf expand should not fail with fixed output size");

        let next_chain_key = okm[..sizes::CHACHA20POLY1305_KEY].try_into().unwrap();
        let message_key = okm[sizes::CHACHA20POLY1305_KEY..].try_into().unwrap();
        (next_chain_key, message_key)
    }

    /// Advance the receiving chain to `until`, storing the message keys
    /// passed over as skipped keys for out-of-order delivery.
    fn skip_message_keys(
        state: &mut RatchetState,
        dh_public: &HybridKemPublicKey,
        until: u32,
    ) -> Result<()> {
        if until <= state.recv_message_number {
            return Ok(());
        }
        let skip_count = usize::try_from(until - state.recv_message_number)
            .map_err(|_| CryptoError::MaxSkipExceeded)?;
        if skip_count > state.max_skip {
            return Err(CryptoError::MaxSkipExceeded);
        }
        while state.recv_message_number < until {
            let (next_chain_key, message_key) = Self::chain_key_next(&state.recv_chain_key);
            state.recv_chain_key = next_chain_key;
            state.skipped_keys.push_back(SkippedMessageKey {
                dh_public: dh_public.clone(),
                message_number: state.recv_message_number,
                message_key,
            });
            state.recv_message_number += 1;
        }
        // Bound total stored skipped keys, evicting the oldest first.
        while state.skipped_keys.len() > state.max_skip {
            state.skipped_keys.pop_front();
        }
        Ok(())
    }

    /// Encrypt a plaintext message.
    ///
    /// If the peer's public key has changed since our sending chain was
    /// derived, this first performs a sending ratchet step: encapsulate
    /// to the peer's public key, derive a fresh root key and sending
    /// chain, rotate our own keypair, and carry the KEM ciphertext in
    /// the header so the peer can derive the matching receiving chain.
    ///
    /// # Errors
    /// Returns [`CryptoError::MissingDhRatchet`] if no local keypair
    /// is set and none can be generated, or
    /// [`CryptoError::EncryptionFailed`] if AEAD encryption fails.
    pub fn encrypt(
        state: &mut RatchetState,
        plaintext: &[u8],
        associated_data: &[u8],
    ) -> Result<RatchetMessage> {
        let mut kem_ciphertext = None;
        if let Some(peer_pk) = state.peer_dh_public.clone() {
            if state.encapsulated_to.as_ref() != Some(&peer_pk) {
                let (ciphertext, shared_secret) = HybridKem::encapsulate(&peer_pk)?;
                let (root_key, send_chain_key) = Self::kdf_rk(&state.root_key, &shared_secret);
                state.root_key = root_key;
                state.send_chain_key = send_chain_key;
                state.send_chain_length = state.send_message_number;
                state.send_message_number = 0;
                state.encapsulated_to = Some(peer_pk);
                state.next_dh_ratchet = Some(HybridKem::generate()?);
                kem_ciphertext = Some(ciphertext);
            }
        }

        let dh_keypair = state
            .next_dh_ratchet
            .as_ref()
            .ok_or(CryptoError::MissingDhRatchet)?;
        let header = RatchetHeader {
            dh_public: dh_keypair.public_key(),
            kem_ciphertext,
            message_number: state.send_message_number,
            previous_chain_length: state.send_chain_length,
        };

        // Derive message key from sending chain
        let (next_send_chain_key, message_key) = Self::chain_key_next(&state.send_chain_key);
        state.send_chain_key = next_send_chain_key;
        state.send_message_number += 1;

        // Encrypt with ChaCha20-Poly1305
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&message_key));
        let nonce = ChaCha20Poly1305::generate_nonce(&mut OsRng);
        let ciphertext = cipher
            .encrypt(
                &nonce,
                chacha20poly1305::aead::Payload {
                    msg: plaintext,
                    aad: associated_data,
                },
            )
            .map_err(|_| CryptoError::EncryptionFailed)?;

        // Prepend nonce to ciphertext
        let mut full_ciphertext = nonce.to_vec();
        full_ciphertext.extend_from_slice(&ciphertext);

        Ok(RatchetMessage {
            header,
            ciphertext: full_ciphertext,
        })
    }

    /// Decrypt a ciphertext message.
    ///
    /// # Errors
    /// Returns [`CryptoError::DecryptionFailed`] for replays, unknown
    /// peer keys without a KEM ciphertext, and AEAD failures;
    /// [`CryptoError::MaxSkipExceeded`] if the message is too far
    /// ahead of the receiving chain.
    ///
    /// # Panics
    /// Panics only if a stored skipped key disappears between lookup
    /// and removal, which cannot happen under `&mut` state access.
    pub fn decrypt(
        state: &mut RatchetState,
        message: &RatchetMessage,
        associated_data: &[u8],
    ) -> Result<Vec<u8>> {
        let header = &message.header;

        // Out-of-order message from a chain we have already ratcheted
        // past (or skipped within): its key was stored when we skipped.
        if let Some(pos) = state.skipped_keys.iter().position(|k| {
            k.dh_public == header.dh_public && k.message_number == header.message_number
        }) {
            let skipped = state.skipped_keys.remove(pos).unwrap();
            return Self::decrypt_with_key(
                &message.ciphertext,
                &skipped.message_key,
                associated_data,
            );
        }

        // New peer public key: ratchet if the header carries the KEM
        // ciphertext for our current keypair. The very first message
        // arrives on the initial chain without one. A new key without a
        // ciphertext after that cannot be ratcheted to; fail closed.
        if state.peer_dh_public.as_ref() != Some(&header.dh_public) {
            match &header.kem_ciphertext {
                Some(ciphertext) => {
                    Self::ratchet_dh(
                        state,
                        &header.dh_public,
                        ciphertext,
                        header.previous_chain_length,
                    )?;
                }
                None if state.peer_dh_public.is_none() => {
                    state.peer_dh_public = Some(header.dh_public.clone());
                }
                None => return Err(CryptoError::DecryptionFailed),
            }
        }

        if header.message_number < state.recv_message_number {
            // Already received (replay) or skipped key already consumed.
            return Err(CryptoError::DecryptionFailed);
        }

        // Skip forward to this message, storing passed-over keys.
        Self::skip_message_keys(state, &header.dh_public, header.message_number)?;

        // Derive message key for this message
        let (next_chain_key, message_key) = Self::chain_key_next(&state.recv_chain_key);
        state.recv_chain_key = next_chain_key;
        state.recv_message_number += 1;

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
        let plaintext = cipher
            .decrypt(
                nonce,
                chacha20poly1305::aead::Payload {
                    msg: encrypted,
                    aad: associated_data,
                },
            )
            .map_err(|_| CryptoError::DecryptionFailed)?;

        Ok(plaintext)
    }
}

/// Message header for Double Ratchet
#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct RatchetHeader {
    /// Sender's current hybrid KEM public key.
    pub dh_public: HybridKemPublicKey,
    /// KEM ciphertext encapsulating the ratchet shared secret to the
    /// recipient's previous public key. Present only on the first
    /// message of a new sending chain (a sending ratchet step).
    #[serde(default)]
    pub kem_ciphertext: Option<HybridKemCiphertext>,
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
        let shared_secret = HybridKemSharedSecret([42u8; sizes::CHACHA20POLY1305_KEY]);
        let mut alice_state = DoubleRatchet::initialize(&shared_secret, true).unwrap();
        let mut bob_state = DoubleRatchet::initialize(&shared_secret, false).unwrap();

        // Alice generates DH keypair for first message
        let alice_dh = HybridKem::generate().unwrap();
        alice_state.next_dh_ratchet = Some(alice_dh);

        // Alice encrypts
        let plaintext = b"Hello, Bob!";
        let aad = b"message-1";
        let msg = DoubleRatchet::encrypt(&mut alice_state, plaintext, aad).unwrap();

        // Bob decrypts (initial chain, learns Alice's public key)
        let decrypted = DoubleRatchet::decrypt(&mut bob_state, &msg, aad).unwrap();
        assert_eq!(decrypted, plaintext);

        // Bob replies - generates his own DH keypair
        let bob_dh = HybridKem::generate().unwrap();
        bob_state.next_dh_ratchet = Some(bob_dh);

        let reply = DoubleRatchet::encrypt(&mut bob_state, b"Hi Alice!", aad).unwrap();

        // Alice decrypts (receiving ratchet step via the header ciphertext)
        let decrypted_reply = DoubleRatchet::decrypt(&mut alice_state, &reply, aad).unwrap();
        assert_eq!(decrypted_reply, b"Hi Alice!");
    }

    #[test]
    fn double_ratchet_out_of_order() {
        let shared_secret = HybridKemSharedSecret([42u8; sizes::CHACHA20POLY1305_KEY]);
        let mut alice_state = DoubleRatchet::initialize(&shared_secret, true).unwrap();
        let mut bob_state = DoubleRatchet::initialize(&shared_secret, false).unwrap();

        let alice_dh = HybridKem::generate().unwrap();
        alice_state.next_dh_ratchet = Some(alice_dh);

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
        let shared_secret = HybridKemSharedSecret([42u8; sizes::CHACHA20POLY1305_KEY]);
        let state = DoubleRatchet::initialize(&shared_secret, true).unwrap();

        let serialized = serde_json::to_vec(&state).unwrap();
        let deserialized: RatchetState = serde_json::from_slice(&serialized).unwrap();

        assert_eq!(state.root_key, deserialized.root_key);
        assert_eq!(state.send_chain_key, deserialized.send_chain_key);
        assert_eq!(state.recv_chain_key, deserialized.recv_chain_key);
    }
}
