//! Experimental Noise protocol helpers for yzchat.
//!
//! These helpers are not an integrated or authenticated peer transport. In
//! particular, the `NoiseSession` convenience constructors below used to
//! simulate handshake traffic locally and must fail closed until they are
//! replaced by a real two-peer handshake with identity binding. This Noise
//! pattern is classical X25519 and does not provide post-quantum protection.

use crate::{sizes, CryptoError, Result};
use anyhow::Context;
use snow::{Builder, HandshakeState, TransportState};
use std::fmt;

/// Noise protocol name (standard, recognized by snow)
const NOISE_PROTOCOL: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";

/// Noise session for encrypted transport
pub struct NoiseSession {
    transport: TransportState,
}

impl NoiseSession {
    /// Initiate a Noise handshake.
    ///
    /// Unavailable until this API can exchange real handshake messages with a
    /// peer and bind the peer's Noise static key to a verified yzchat identity.
    pub async fn initiate(_local_static_sk: &[u8; 32]) -> Result<Self> {
        Err(CryptoError::NoiseTransportUnavailable)
    }

    /// Respond to a Noise handshake.
    ///
    /// Unavailable until this API can exchange real handshake messages with a
    /// peer and bind the peer's Noise static key to a verified yzchat identity.
    pub async fn respond(_local_static_sk: &[u8; 32]) -> Result<Self> {
        Err(CryptoError::NoiseTransportUnavailable)
    }

    /// Encrypt a plaintext message
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut ciphertext = vec![0u8; plaintext.len() + sizes::CHACHA20POLY1305_TAG];
        let len = self
            .transport
            .write_message(plaintext, &mut ciphertext)
            .context("Noise encrypt failed")?;
        ciphertext.truncate(len);
        Ok(ciphertext)
    }

    /// Decrypt a ciphertext message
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
    /// Create new handshake as initiator
    pub fn new_initiator(local_static_sk: &[u8; 32]) -> Result<Self> {
        let builder = Builder::new(NOISE_PROTOCOL.parse().map_err(CryptoError::NoiseError)?);
        let handshake = builder.local_private_key(local_static_sk).build_initiator()?;

        Ok(Self {
            handshake,
            role: HandshakeRole::Initiator,
        })
    }

    /// Create new handshake as responder
    pub fn new_responder(local_static_sk: &[u8; 32]) -> Result<Self> {
        let builder = Builder::new(NOISE_PROTOCOL.parse().map_err(CryptoError::NoiseError)?);
        let handshake = builder.local_private_key(local_static_sk).build_responder()?;

        Ok(Self {
            handshake,
            role: HandshakeRole::Responder,
        })
    }

    /// Write next handshake message
    pub fn write_message(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; 4096];
        let len = self.handshake.write_message(payload, &mut buf)?;
        buf.truncate(len);
        Ok(buf)
    }

    /// Read next handshake message
    pub fn read_message(&mut self, message: &[u8]) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; 4096];
        let len = self.handshake.read_message(message, &mut buf)?;
        buf.truncate(len);
        Ok(buf)
    }

    /// Complete handshake and get transport
    pub fn into_transport(self) -> Result<NoiseTransport> {
        let transport = self.handshake.into_transport_mode()?;
        Ok(NoiseTransport { transport })
    }
}

/// Noise transport for encrypted messaging
pub struct NoiseTransport {
    transport: TransportState,
}

impl NoiseTransport {
    /// Encrypt a message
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

impl fmt::Debug for NoiseSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseSession").finish_non_exhaustive()
    }
}

impl fmt::Debug for NoiseHandshakeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoiseHandshakeState")
            .field("role", &self.role)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::NoiseSession;
    use crate::CryptoError;
    use std::{
        future::Future,
        task::{Context, Poll, Waker},
    };

    // These constructors are immediate fail-closed guards, not network I/O.
    fn poll_ready<F: Future>(future: F) -> F::Output {
        let mut context = Context::from_waker(Waker::noop());
        let mut future = std::pin::pin!(future);
        match future.as_mut().poll(&mut context) {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("fail-closed constructor unexpectedly yielded"),
        }
    }

    #[test]
    fn initiator_does_not_create_a_session_without_a_real_peer_handshake() {
        let key = [0u8; 32];
        let result = poll_ready(NoiseSession::initiate(&key));

        assert!(matches!(result, Err(CryptoError::NoiseTransportUnavailable)));
    }

    #[test]
    fn responder_does_not_create_a_session_without_a_real_peer_handshake() {
        let key = [0u8; 32];
        let result = poll_ready(NoiseSession::respond(&key));

        assert!(matches!(result, Err(CryptoError::NoiseTransportUnavailable)));
    }
}
