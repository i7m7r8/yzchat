//! Noise IK handshake (2 messages, following the IK DH pattern).
//!
//! Message pattern:
//! ```text
//! -> e, es, s, ss
//! <- e, ee, se, s, ss
//! ```
//! `e` = ephemeral DH, `s` = static DH. The initiator must already know
//! the responder's static public key (that is what makes this IK, not XX).
//!
//! Implementation: a chaining key `ck` starts as
//! `BLAKE3(prologue || hybrid_secret)`, where `hybrid_secret` is the
//! shared secret from the hybrid KEM handshake (`kem.rs`) — run that
//! first and pass its secret to the `*_with_kem` functions. `ck` is
//! mixed (`ck = BLAKE3(ck || dh_output)`) after every DH operation, in
//! IK order. Each payload is ChaCha20-Poly1305 encrypted under
//! `HKDF(ck, info)` for that step. Session keys are HKDF-derived from
//! the final chaining key.
//!
//! Honest limits: this follows the IK *pattern* with X25519 +
//! ChaCha20-Poly1305 + BLAKE3/HKDF. It is not a certified `NoiseSocket` /
//! `snow` implementation and it has not been audited. Do not present this
//! as a formally verified Noise implementation.

use rand::rngs::OsRng;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::aead::{decrypt, derive_key, encrypt};
use crate::{CryptoError, Result};

/// Session keys established by a completed handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionKeys {
    /// Key for initiator -> responder traffic.
    pub initiator_to_responder: [u8; 32],
    /// Key for responder -> initiator traffic.
    pub responder_to_initiator: [u8; 32],
}

/// Initial chaining key: `BLAKE3(prologue || hybrid_secret)`.
fn initial_chaining_key(prologue: &[u8], hybrid_secret: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(prologue);
    hasher.update(hybrid_secret);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_bytes());
    out
}

fn mix(ck: &[u8; 32], dh: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(ck);
    hasher.update(dh);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_bytes());
    out
}

fn step_key(ck: &[u8; 32], info: &[u8]) -> [u8; 32] {
    derive_key(ck, b"", info)
}

fn session_keys(ck: &[u8; 32]) -> SessionKeys {
    SessionKeys {
        initiator_to_responder: derive_key(ck, b"", b"yzchat session i->r v1"),
        responder_to_initiator: derive_key(ck, b"", b"yzchat session r->i v1"),
    }
}

/// First handshake message: ephemeral public + encrypted initiator static.
#[derive(Clone, Debug)]
pub struct HandshakeMessage1 {
    /// Ephemeral public key (32 bytes).
    pub ephemeral_public: [u8; 32],
    /// AEAD-encrypted initiator static public key.
    pub encrypted_static: Vec<u8>,
}

/// Second handshake message: ephemeral public + encrypted responder static.
#[derive(Clone, Debug)]
pub struct HandshakeMessage2 {
    /// Ephemeral public key (32 bytes).
    pub ephemeral_public: [u8; 32],
    /// AEAD-encrypted responder static public key.
    pub encrypted_static: Vec<u8>,
}

/// Initiator-side handshake state (between message 1 and message 2).
pub struct InitiatorHandshake {
    ephemeral_secret: StaticSecret,
    static_secret: StaticSecret,
    responder_static_public: [u8; 32],
    chaining_key: [u8; 32],
    transcript: Vec<u8>,
}

/// Start an IK handshake as initiator, mixing the hybrid KEM shared
/// secret into the initial chaining key
/// (`BLAKE3(prologue || hybrid_secret)`).
///
/// `responder_static_public` must be known in advance (IK).
/// `hybrid_secret` is the 32-byte shared secret from the hybrid KEM
/// handshake in `kem.rs`; both sides must pass the same secret.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn initiator_start_with_kem(
    static_secret: StaticSecret,
    responder_static_public: [u8; 32],
    prologue: &[u8],
    hybrid_secret: &[u8; 32],
) -> Result<(HandshakeMessage1, InitiatorHandshake)> {
    let static_public = *PublicKey::from(&static_secret).as_bytes();
    let ephemeral_secret = StaticSecret::random_from_rng(OsRng);
    let ephemeral_public = *PublicKey::from(&ephemeral_secret).as_bytes();
    let responder_pk = PublicKey::from(responder_static_public);

    let mut ck = initial_chaining_key(prologue, hybrid_secret);
    let mut transcript = prologue.to_vec();
    transcript.extend_from_slice(&ephemeral_public);

    // es
    let es = ephemeral_secret.diffie_hellman(&responder_pk);
    ck = mix(&ck, es.as_bytes());
    let key = step_key(&ck, b"yzchat noise ik msg1 v1");
    let encrypted_static = encrypt(&key, &static_public, &transcript)
        .map_err(|e| CryptoError::Other(format!("handshake message 1 encryption failed: {e}")))?;
    // ss (mixed after encrypting s, per IK order)
    let ss = static_secret.diffie_hellman(&responder_pk);
    ck = mix(&ck, ss.as_bytes());

    let state = InitiatorHandshake {
        ephemeral_secret,
        static_secret,
        responder_static_public,
        chaining_key: ck,
        transcript,
    };
    Ok((
        HandshakeMessage1 {
            ephemeral_public,
            encrypted_static,
        },
        state,
    ))
}

/// Start an IK handshake as initiator.
/// `responder_static_public` must be known in advance (IK).
///
/// This is a convenience wrapper around
/// [`initiator_start_with_kem`] with a zero hybrid secret; callers
/// that have run the hybrid KEM handshake should use
/// [`initiator_start_with_kem`] instead, so the KEM shared secret is
/// mixed into the chaining key.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn initiator_start(
    static_secret: StaticSecret,
    responder_static_public: [u8; 32],
    prologue: &[u8],
) -> Result<(HandshakeMessage1, InitiatorHandshake)> {
    initiator_start_with_kem(static_secret, responder_static_public, prologue, &[0u8; 32])
}

impl InitiatorHandshake {
    /// Process message 2 and derive session keys.
    /// Returns `(session_keys, responder_static_public)`.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn finish(mut self, msg2: &HandshakeMessage2) -> Result<(SessionKeys, [u8; 32])> {
        let responder_ephemeral = PublicKey::from(msg2.ephemeral_public);
        // ee, then se
        let ee = self.ephemeral_secret.diffie_hellman(&responder_ephemeral);
        self.chaining_key = mix(&self.chaining_key, ee.as_bytes());
        let se = self.static_secret.diffie_hellman(&responder_ephemeral);
        self.chaining_key = mix(&self.chaining_key, se.as_bytes());

        let mut transcript = self.transcript.clone();
        transcript.extend_from_slice(&msg2.ephemeral_public);
        let key = step_key(&self.chaining_key, b"yzchat noise ik msg2 v1");
        let payload = decrypt(&key, &msg2.encrypted_static, &transcript).map_err(|e| {
            CryptoError::VerificationFailed(format!("handshake message 2 failed: {e}"))
        })?;
        if payload.len() != 32 || payload != self.responder_static_public {
            return Err(CryptoError::VerificationFailed(
                "responder static key does not match the expected peer".into(),
            ));
        }
        let mut responder_public = [0u8; 32];
        responder_public.copy_from_slice(&payload);
        Ok((session_keys(&self.chaining_key), responder_public))
    }
}

/// Responder-side: process message 1, return
/// `(message_2, session_keys, initiator_static_public)`, mixing the
/// hybrid KEM shared secret into the initial chaining key
/// (`BLAKE3(prologue || hybrid_secret)`).
///
/// `hybrid_secret` is the 32-byte shared secret from the hybrid KEM
/// handshake in `kem.rs`; both sides must pass the same secret.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn responder_respond_with_kem(
    static_secret: &StaticSecret,
    msg1: &HandshakeMessage1,
    prologue: &[u8],
    hybrid_secret: &[u8; 32],
) -> Result<(HandshakeMessage2, SessionKeys, [u8; 32])> {
    let static_public = *PublicKey::from(static_secret).as_bytes();
    let initiator_ephemeral = PublicKey::from(msg1.ephemeral_public);

    let mut ck = initial_chaining_key(prologue, hybrid_secret);
    let mut transcript = prologue.to_vec();
    transcript.extend_from_slice(&msg1.ephemeral_public);

    // es
    let es = static_secret.diffie_hellman(&initiator_ephemeral);
    ck = mix(&ck, es.as_bytes());
    let key = step_key(&ck, b"yzchat noise ik msg1 v1");
    let initiator_static = decrypt(&key, &msg1.encrypted_static, &transcript)
        .map_err(|e| CryptoError::VerificationFailed(format!("handshake message 1 failed: {e}")))?;
    if initiator_static.len() != 32 {
        return Err(CryptoError::VerificationFailed(
            "handshake message 1 static key has wrong length".into(),
        ));
    }
    let mut initiator_public = [0u8; 32];
    initiator_public.copy_from_slice(&initiator_static);
    // ss
    let initiator_pk = PublicKey::from(initiator_public);
    let ss = static_secret.diffie_hellman(&initiator_pk);
    ck = mix(&ck, ss.as_bytes());

    // e, ee, se, then encrypt s
    let ephemeral_secret = StaticSecret::random_from_rng(OsRng);
    let ephemeral_public = *PublicKey::from(&ephemeral_secret).as_bytes();
    let ee = ephemeral_secret.diffie_hellman(&initiator_ephemeral);
    ck = mix(&ck, ee.as_bytes());
    let se = ephemeral_secret.diffie_hellman(&initiator_pk);
    ck = mix(&ck, se.as_bytes());

    transcript.extend_from_slice(&ephemeral_public);
    let key2 = step_key(&ck, b"yzchat noise ik msg2 v1");
    let encrypted_static = encrypt(&key2, &static_public, &transcript)
        .map_err(|e| CryptoError::Other(format!("handshake message 2 encryption failed: {e}")))?;

    Ok((
        HandshakeMessage2 {
            ephemeral_public,
            encrypted_static,
        },
        session_keys(&ck),
        initiator_public,
    ))
}

/// Responder-side: process message 1, return
/// `(message_2, session_keys, initiator_static_public)`.
///
/// This is a convenience wrapper around
/// [`responder_respond_with_kem`] with a zero hybrid secret; callers
/// that have run the hybrid KEM handshake should use
/// [`responder_respond_with_kem`] instead, so the KEM shared secret is
/// mixed into the chaining key.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub fn responder_respond(
    static_secret: &StaticSecret,
    msg1: &HandshakeMessage1,
    prologue: &[u8],
) -> Result<(HandshakeMessage2, SessionKeys, [u8; 32])> {
    responder_respond_with_kem(static_secret, msg1, prologue, &[0u8; 32])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noise_ik_round_trip() {
        let initiator_secret = StaticSecret::random_from_rng(OsRng);
        let responder_secret = StaticSecret::random_from_rng(OsRng);
        let initiator_pub = *PublicKey::from(&initiator_secret).as_bytes();
        let responder_pub = *PublicKey::from(&responder_secret).as_bytes();
        let prologue = b"yzchat noise ik v1";

        let (msg1, state) = initiator_start(initiator_secret, responder_pub, prologue).unwrap();
        let (msg2, keys_r, initiator_seen) =
            responder_respond(&responder_secret, &msg1, prologue).unwrap();
        assert_eq!(initiator_seen, initiator_pub);
        let (keys_i, responder_seen) = state.finish(&msg2).unwrap();
        assert_eq!(responder_seen, responder_pub);
        assert_eq!(keys_i, keys_r);
    }

    #[test]
    fn noise_ik_rejects_tampered_message2() {
        let initiator_secret = StaticSecret::random_from_rng(OsRng);
        let responder_secret = StaticSecret::random_from_rng(OsRng);
        let responder_pub = *PublicKey::from(&responder_secret).as_bytes();
        let prologue = b"yzchat noise ik v1";
        let (msg1, state) = initiator_start(initiator_secret, responder_pub, prologue).unwrap();
        let (mut msg2, _, _) = responder_respond(&responder_secret, &msg1, prologue).unwrap();
        // Flip a byte in the encrypted payload: AEAD must fail.
        let last = msg2.encrypted_static.len() - 1;
        msg2.encrypted_static[last] ^= 1;
        assert!(state.finish(&msg2).is_err());
    }

    #[test]
    fn noise_kem_same_secret_succeeds() {
        let initiator_secret = StaticSecret::random_from_rng(OsRng);
        let responder_secret = StaticSecret::random_from_rng(OsRng);
        let initiator_pub = *PublicKey::from(&initiator_secret).as_bytes();
        let responder_pub = *PublicKey::from(&responder_secret).as_bytes();
        let prologue = b"yzchat noise ik v1";
        let hybrid_secret = [42u8; 32];

        let (msg1, state) =
            initiator_start_with_kem(initiator_secret, responder_pub, prologue, &hybrid_secret)
                .unwrap();
        let (msg2, keys_r, initiator_seen) =
            responder_respond_with_kem(&responder_secret, &msg1, prologue, &hybrid_secret).unwrap();
        assert_eq!(initiator_seen, initiator_pub);
        let (keys_i, responder_seen) = state.finish(&msg2).unwrap();
        assert_eq!(responder_seen, responder_pub);
        assert_eq!(keys_i, keys_r);
    }

    #[test]
    fn noise_kem_mismatched_secret_fails() {
        let initiator_secret = StaticSecret::random_from_rng(OsRng);
        let responder_secret = StaticSecret::random_from_rng(OsRng);
        let responder_pub = *PublicKey::from(&responder_secret).as_bytes();
        let prologue = b"yzchat noise ik v1";

        // Initiator uses secret 1, responder uses secret 2: message 1
        // fails authentication on the responder side.
        let (msg1, _) =
            initiator_start_with_kem(initiator_secret, responder_pub, prologue, &[1u8; 32])
                .unwrap();
        assert!(
            responder_respond_with_kem(&responder_secret, &msg1, prologue, &[2u8; 32]).is_err()
        );

        // The other direction: the responder answers with secret 1, but
        // a different initiator started with secret 9, so message 2
        // fails on the initiator side.
        let (msg2, _, _) =
            responder_respond_with_kem(&responder_secret, &msg1, prologue, &[1u8; 32]).unwrap();
        let initiator_secret2 = StaticSecret::random_from_rng(OsRng);
        let (_, state_b) =
            initiator_start_with_kem(initiator_secret2, responder_pub, prologue, &[9u8; 32])
                .unwrap();
        assert!(state_b.finish(&msg2).is_err());
    }

    #[test]
    fn noise_kem_different_secrets_give_different_keys() {
        let run_handshake = |hybrid_secret: &[u8; 32]| {
            let initiator_secret = StaticSecret::random_from_rng(OsRng);
            let responder_secret = StaticSecret::random_from_rng(OsRng);
            let responder_pub = *PublicKey::from(&responder_secret).as_bytes();
            let prologue = b"yzchat noise ik v1";
            let (msg1, state) =
                initiator_start_with_kem(initiator_secret, responder_pub, prologue, hybrid_secret)
                    .unwrap();
            let (msg2, keys_r, _) =
                responder_respond_with_kem(&responder_secret, &msg1, prologue, hybrid_secret)
                    .unwrap();
            let (keys_i, _) = state.finish(&msg2).unwrap();
            assert_eq!(keys_i, keys_r);
            keys_i
        };
        let keys_a = run_handshake(&[1u8; 32]);
        let keys_b = run_handshake(&[2u8; 32]);
        // The chaining keys differ (and the ephemerals are fresh), so
        // the session keys differ.
        assert_ne!(keys_a, keys_b);
    }
}
