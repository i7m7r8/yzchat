//! Noise Protocol Framework for yzchat
//!
//! Standard Noise pattern: `Noise_IK_25519_ChaChaPoly_BLAKE2s` for the
//! transport handshake, layered with the hybrid KEM/signatures at the
//! application level for quantum resistance.
//!
//! IK means the initiator must already know the responder's static
//! public key (e.g. from its identity/pre-key bundle); the initiator's
//! static key is transmitted encrypted in the first message. The
//! previous version of this module never supplied the remote public
//! key, so building an initiator always failed, and its
//! `NoiseSession::initiate`/`respond` constructors simulated a loopback
//! handshake that could never complete. Sessions are now built from a
//! completed [`NoiseHandshakeState`].

use crate::{sizes, CryptoError, Result};
use anyhow::Context;
use snow::{Builder, HandshakeState, TransportState};
use std::fmt;

/// Noise protocol name (standard, recognized by snow)
const NOISE_PROTOCOL: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";

/// Maximum Noise message size (protocol limit is 65535 bytes).
const MAX_MESSAGE_LEN: usize = 65535;

/// Noise handshake state machine
pub struct NoiseHandshakeState {
    handshake: HandshakeState,
    role: HandshakeRole,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeRole {
    Initiator,
    Responder,
}

impl NoiseHandshakeState {
    /// Create new handshake as initiator. `remote_static_pk` is the
    /// responder's X25519 static public key, which the IK pattern
    /// requires the initiator to know in advance.
    ///
    /// # Errors
    /// Returns [`CryptoError::NoiseError`] if the handshake state
    /// cannot be built (e.g. invalid key lengths).
    pub fn new_initiator(local_static_sk: &[u8; 32], remote_static_pk: &[u8; 32]) -> Result<Self> {
        let builder = Builder::new(NOISE_PROTOCOL.parse().map_err(CryptoError::NoiseError)?);
        let handshake = builder
            .local_private_key(local_static_sk)?
            .remote_public_key(remote_static_pk)?
            .build_initiator()?;

        Ok(Self {
            handshake,
            role: HandshakeRole::Initiator,
        })
    }

    /// Create new handshake as responder
    ///
    /// # Errors
    /// Returns [`CryptoError::NoiseError`] if the handshake state
    /// cannot be built (e.g. invalid key length).
    pub fn new_responder(local_static_sk: &[u8; 32]) -> Result<Self> {
        let builder = Builder::new(NOISE_PROTOCOL.parse().map_err(CryptoError::NoiseError)?);
        let handshake = builder
            .local_private_key(local_static_sk)?
            .build_responder()?;

        Ok(Self {
            handshake,
            role: HandshakeRole::Responder,
        })
    }

    /// Write next handshake message
    ///
    /// # Errors
    /// Returns [`CryptoError::NoiseError`] if it is not this side's
    /// turn to write or the payload is too large.
    pub fn write_message(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; MAX_MESSAGE_LEN];
        let len = self.handshake.write_message(payload, &mut buf)?;
        buf.truncate(len);
        Ok(buf)
    }

    /// Read next handshake message
    ///
    /// # Errors
    /// Returns [`CryptoError::NoiseError`] if the message is malformed
    /// or fails authentication.
    pub fn read_message(&mut self, message: &[u8]) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; MAX_MESSAGE_LEN];
        let len = self.handshake.read_message(message, &mut buf)?;
        buf.truncate(len);
        Ok(buf)
    }

    /// Whether the handshake has completed and transport mode is ready.
    #[must_use]
    pub fn is_handshake_finished(&self) -> bool {
        self.handshake.is_handshake_finished()
    }

    /// Complete handshake and get transport
    ///
    /// # Errors
    /// Returns [`CryptoError::NoiseError`] if the handshake has not
    /// finished.
    pub fn into_transport(self) -> Result<NoiseTransport> {
        let transport = self.handshake.into_transport_mode()?;
        Ok(NoiseTransport { transport })
    }
}

impl fmt::Debug for NoiseHandshakeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseHandshakeState")
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

/// Noise transport for encrypted messaging
pub struct NoiseTransport {
    transport: TransportState,
}

impl NoiseTransport {
    /// Encrypt a message
    ///
    /// # Errors
    /// Returns an error if the plaintext exceeds the Noise message
    /// size limit.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut ciphertext = vec![0u8; plaintext.len() + sizes::CHACHA20POLY1305_TAG];
        let len = self
            .transport
            .write_message(plaintext, &mut ciphertext)
            .context("Noise encrypt failed")?;
        ciphertext.truncate(len);
        Ok(ciphertext)
    }

    /// Decrypt a message
    ///
    /// # Errors
    /// Returns an error if the ciphertext is malformed or fails
    /// authentication.
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        let mut plaintext = vec![0u8; ciphertext.len()];
        let len = self
            .transport
            .read_message(ciphertext, &mut plaintext)
            .context("Noise decrypt failed")?;
        plaintext.truncate(len);
        Ok(plaintext)
    }
}

impl fmt::Debug for NoiseTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseTransport").finish_non_exhaustive()
    }
}

/// Noise session for encrypted transport: a completed handshake in
/// transport mode.
pub struct NoiseSession {
    transport: NoiseTransport,
}

impl NoiseSession {
    /// Build a session from a completed handshake.
    ///
    /// # Errors
    /// Returns [`CryptoError::NoiseError`] if the handshake has not
    /// finished.
    pub fn from_handshake(handshake: NoiseHandshakeState) -> Result<Self> {
        Ok(Self {
            transport: handshake.into_transport()?,
        })
    }

    /// Encrypt a plaintext message
    ///
    /// # Errors
    /// Returns an error if the plaintext exceeds the Noise message
    /// size limit.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.transport.encrypt(plaintext)
    }

    /// Decrypt a ciphertext message
    ///
    /// # Errors
    /// Returns an error if the ciphertext is malformed or fails
    /// authentication.
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.transport.decrypt(ciphertext)
    }
}

impl fmt::Debug for NoiseSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseSession").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::{NoiseHandshakeState, NoiseSession};
    use x25519_dalek::{PublicKey, StaticSecret};

    #[test]
    fn ik_handshake_and_transport_roundtrip() {
        let alice_secret = StaticSecret::random();
        let bob_secret = StaticSecret::random();
        let bob_public = PublicKey::from(&bob_secret);

        let mut initiator =
            NoiseHandshakeState::new_initiator(&alice_secret.to_bytes(), &bob_public.to_bytes())
                .expect("initiator should build");
        let mut responder = NoiseHandshakeState::new_responder(&bob_secret.to_bytes())
            .expect("responder should build");

        // IK: -> e, es, s, ss ; <- e, ee, se
        let msg1 = initiator.write_message(b"hello").expect("msg1 write");
        let payload1 = responder.read_message(&msg1).expect("msg1 read");
        assert_eq!(payload1, b"hello");

        let msg2 = responder.write_message(b"world").expect("msg2 write");
        let payload2 = initiator.read_message(&msg2).expect("msg2 read");
        assert_eq!(payload2, b"world");

        assert!(initiator.is_handshake_finished());
        assert!(responder.is_handshake_finished());

        let mut initiator_session =
            NoiseSession::from_handshake(initiator).expect("initiator transport");
        let mut responder_session =
            NoiseSession::from_handshake(responder).expect("responder transport");

        let ciphertext = initiator_session
            .encrypt(b"secret message")
            .expect("encrypt");
        let plaintext = responder_session.decrypt(&ciphertext).expect("decrypt");
        assert_eq!(plaintext, b"secret message");

        let reply = responder_session.encrypt(b"reply").expect("encrypt reply");
        let reply_plain = initiator_session.decrypt(&reply).expect("decrypt reply");
        assert_eq!(reply_plain, b"reply");
    }
}
