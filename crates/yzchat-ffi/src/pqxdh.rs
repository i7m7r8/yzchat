//! PQXDH-style session establishment (hybrid ML-KEM-768 + X25519).
//!
//! Adapted from Signal's PQXDH to this codebase's primitives: the
//! identity key is a hybrid signing key (ML-DSA-65 + Ed25519), and
//! pre-keys are hybrid KEM keypairs (ML-KEM-768 + X25519), so a
//! single encapsulation covers both the classical and post-quantum
//! legs that PQXDH performs separately.
//!
//! Initiator:
//! 1. Verify the signed pre-key (and chosen one-time pre-key)
//!    signatures against the bundle identity key. Fail closed.
//! 2. Generate an ephemeral hybrid KEM keypair.
//! 3. Encapsulate to the signed pre-key and, when present, to a
//!    one-time pre-key; X25519 DH between the ephemeral secret and
//!    the signed pre-key's X25519 public half binds the ephemeral.
//! 4. `SK = HKDF(SS_spk || SS_opk? || SS_ephemeral)` with both
//!    identities and the ephemeral public key in the info string.
//! 5. Sign the transcript with the identity key; the responder
//!    verifies it before decapsulating anything.
//!
//! The ratchet session is initialized so the initiator's first
//! message encapsulates to the signed pre-key (its
//! `peer_dh_public`), and the responder decapsulates with the signed
//! pre-key keypair (its `next_dh_ratchet`).

use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use yzchat_crypto::hybrid_kem::{
    HybridKem, HybridKemCiphertext, HybridKemKeypair, HybridKemPublicKey,
};
use yzchat_crypto::hybrid_sign::{HybridSign, HybridSignKeypair, HybridSignature};
use yzchat_crypto::ratchet::{DoubleRatchet, RatchetState};
use yzchat_crypto::types::{EncryptionPublicKey, KeyBundle, PreKey, SignedPreKey};
use yzchat_crypto::{domain, sizes, CryptoError};

use crate::core::Error;

/// Wire format of the PQXDH initial message. JSON with the crypto
/// crate's serde types for keys/ciphertexts/signatures.
#[derive(Serialize, Deserialize)]
struct InitialMessage {
    v: u32,
    initiator_identity: Vec<u8>,
    ephemeral_public: HybridKemPublicKey,
    signed_prekey_id: u32,
    one_time_prekey_id: Option<u32>,
    ct_signed_prekey: HybridKemCiphertext,
    ct_one_time_prekey: Option<HybridKemCiphertext>,
    signature: HybridSignature,
}

const INITIAL_MESSAGE_VERSION: u32 = 1;

/// Payload signed by the identity key to bind a pre-key to its
/// owner: `key_id (BE) || public_key_bytes`.
#[must_use]
pub fn prekey_signing_payload(key_id: u32, public_key: &EncryptionPublicKey) -> Vec<u8> {
    let mut payload = Vec::with_capacity(4 + public_key.0.len());
    payload.extend_from_slice(&key_id.to_be_bytes());
    payload.extend_from_slice(&public_key.0);
    payload
}

/// Create a signed pre-key record for a hybrid KEM keypair.
///
/// # Errors
/// Returns a crypto error if signing fails.
pub fn sign_pre_key(
    identity: &HybridSignKeypair,
    key_id: u32,
    keypair: &HybridKemKeypair,
    timestamp: i64,
) -> Result<SignedPreKey, Error> {
    let public_key = EncryptionPublicKey(keypair.public_key_bytes());
    let signature = HybridSign::sign(
        identity,
        &prekey_signing_payload(key_id, &public_key),
        domain::IDENTITY_BINDING,
    )?;
    Ok(SignedPreKey {
        key_id,
        public_key,
        signature,
        timestamp,
    })
}

/// Create a signed one-time pre-key record for a hybrid KEM keypair.
///
/// # Errors
/// Returns a crypto error if signing fails.
pub fn sign_one_time_pre_key(
    identity: &HybridSignKeypair,
    key_id: u32,
    keypair: &HybridKemKeypair,
    timestamp: i64,
) -> Result<PreKey, Error> {
    let public_key = EncryptionPublicKey(keypair.public_key_bytes());
    let signature = HybridSign::sign(
        identity,
        &prekey_signing_payload(key_id, &public_key),
        domain::IDENTITY_BINDING,
    )?;
    Ok(PreKey {
        key_id,
        public_key,
        signature,
        timestamp,
    })
}

fn verify_prekey_signature(
    identity_verify_key: &yzchat_crypto::hybrid_sign::HybridVerifyKey,
    key_id: u32,
    public_key: &EncryptionPublicKey,
    signature: &HybridSignature,
) -> Result<(), Error> {
    HybridSign::verify(
        identity_verify_key,
        &prekey_signing_payload(key_id, public_key),
        signature,
        domain::IDENTITY_BINDING,
    )
    .map_err(|_| Error::InvalidBundle("pre-key signature verification failed".into()))
}

fn x25519_dh(secret: &[u8], public: &[u8]) -> Result<[u8; 32], Error> {
    let secret_bytes: [u8; sizes::X25519_PRIVATE] =
        secret.try_into().map_err(|_| CryptoError::InvalidKeySize {
            expected: sizes::X25519_PRIVATE,
            actual: secret.len(),
        })?;
    let public_bytes: [u8; sizes::X25519_PUBLIC] =
        public.try_into().map_err(|_| CryptoError::InvalidKeySize {
            expected: sizes::X25519_PUBLIC,
            actual: public.len(),
        })?;
    let shared =
        X25519StaticSecret::from(secret_bytes).diffie_hellman(&X25519PublicKey::from(public_bytes));
    if !shared.was_contributory() {
        return Err(Error::InvalidBundle(
            "non-contributory X25519 public key".into(),
        ));
    }
    Ok(shared.to_bytes())
}

fn derive_session_key(
    ss_signed_prekey: &[u8],
    ss_one_time_prekey: Option<&[u8]>,
    ss_ephemeral: &[u8; 32],
    initiator_identity: &[u8],
    responder_identity: &[u8],
    ephemeral_public: &HybridKemPublicKey,
) -> [u8; sizes::CHACHA20POLY1305_KEY] {
    let mut ikm = Vec::with_capacity(96);
    ikm.extend_from_slice(ss_signed_prekey);
    if let Some(ss) = ss_one_time_prekey {
        ikm.extend_from_slice(ss);
    }
    ikm.extend_from_slice(ss_ephemeral);

    let mut info = Vec::new();
    info.extend_from_slice(b"yzchat-pqxdh-v1");
    info.extend_from_slice(initiator_identity);
    info.extend_from_slice(responder_identity);
    info.extend_from_slice(&HybridKem::public_key_to_bytes(ephemeral_public));

    let hkdf = Hkdf::<Sha256>::new(Some(domain::KEY_EXCHANGE), &ikm);
    let mut sk = [0u8; sizes::CHACHA20POLY1305_KEY];
    hkdf.expand(&info, &mut sk)
        .expect("HKDF expand with fixed output size cannot fail");
    sk
}

fn transcript_payload(
    initiator_identity: &[u8],
    responder_identity: &[u8],
    ephemeral_public: &HybridKemPublicKey,
    signed_prekey_id: u32,
    one_time_prekey_id: Option<u32>,
    ct_signed_prekey: &HybridKemCiphertext,
    ct_one_time_prekey: Option<&HybridKemCiphertext>,
) -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(initiator_identity);
    payload.extend_from_slice(responder_identity);
    payload.extend_from_slice(&HybridKem::public_key_to_bytes(ephemeral_public));
    payload.extend_from_slice(&signed_prekey_id.to_be_bytes());
    payload.extend_from_slice(&one_time_prekey_id.unwrap_or(u32::MAX).to_be_bytes());
    payload.extend_from_slice(&HybridKem::ciphertext_to_bytes(ct_signed_prekey));
    if let Some(ct) = ct_one_time_prekey {
        payload.extend_from_slice(&HybridKem::ciphertext_to_bytes(ct));
    }
    payload
}

/// Initiate a PQXDH session from a peer's key bundle.
///
/// Returns the ratchet state and the initial message bytes to
/// deliver to the responder with the first encrypted message.
///
/// # Errors
/// Returns [`Error::InvalidBundle`] if the bundle is malformed or a
/// pre-key signature does not verify, or a crypto error if
/// encapsulation or ratchet initialization fails.
pub fn initiate(
    our_identity: &HybridSignKeypair,
    their_bundle: &KeyBundle,
) -> Result<(RatchetState, Vec<u8>), Error> {
    let responder_identity = their_bundle.identity_key.0.clone();
    if responder_identity.len() != sizes::HYBRID_SIGN_PUBLIC {
        return Err(Error::InvalidBundle(format!(
            "identity key has {} bytes, expected {}",
            responder_identity.len(),
            sizes::HYBRID_SIGN_PUBLIC
        )));
    }
    let identity_verify_key = HybridSign::verify_key_from_bytes(&responder_identity)
        .map_err(|_| Error::InvalidBundle("identity key does not parse".into()))?;

    // Verify signed pre-key before encapsulating to it.
    let signed_prekey = &their_bundle.signed_pre_key;
    verify_prekey_signature(
        &identity_verify_key,
        signed_prekey.key_id,
        &signed_prekey.public_key,
        &signed_prekey.signature,
    )?;
    let signed_prekey_public = HybridKem::public_key_from_bytes(&signed_prekey.public_key.0)
        .map_err(|_| Error::InvalidBundle("signed pre-key does not parse".into()))?;

    // Choose and verify a one-time pre-key when the bundle has one.
    let one_time_prekey = their_bundle.one_time_pre_keys.first();
    let one_time_public = match one_time_prekey {
        Some(opk) => {
            verify_prekey_signature(
                &identity_verify_key,
                opk.key_id,
                &opk.public_key,
                &opk.signature,
            )?;
            Some(
                HybridKem::public_key_from_bytes(&opk.public_key.0)
                    .map_err(|_| Error::InvalidBundle("one-time pre-key does not parse".into()))?,
            )
        }
        None => None,
    };

    let ephemeral = HybridKem::generate()?;
    let ephemeral_public = ephemeral.public_key();

    let (ct_signed_prekey, ss_signed_prekey) = HybridKem::encapsulate(&signed_prekey_public)?;
    let (ct_one_time_prekey, ss_one_time_prekey) = match &one_time_public {
        Some(public) => {
            let (ct, ss) = HybridKem::encapsulate(public)?;
            (Some(ct), Some(ss))
        }
        None => (None, None),
    };
    let ss_ephemeral = x25519_dh(&ephemeral.x25519_sk, &signed_prekey_public.x25519_pk)?;

    let initiator_identity = our_identity.verify_key_bytes();
    let session_key = derive_session_key(
        ss_signed_prekey.as_ref(),
        ss_one_time_prekey.as_ref().map(AsRef::as_ref),
        &ss_ephemeral,
        &initiator_identity,
        &responder_identity,
        &ephemeral_public,
    );

    let one_time_prekey_id = one_time_prekey.map(|opk| opk.key_id);
    let signature = HybridSign::sign(
        our_identity,
        &transcript_payload(
            &initiator_identity,
            &responder_identity,
            &ephemeral_public,
            signed_prekey.key_id,
            one_time_prekey_id,
            &ct_signed_prekey,
            ct_one_time_prekey.as_ref(),
        ),
        domain::KEY_EXCHANGE,
    )?;

    let initial_message = InitialMessage {
        v: INITIAL_MESSAGE_VERSION,
        initiator_identity,
        ephemeral_public,
        signed_prekey_id: signed_prekey.key_id,
        one_time_prekey_id,
        ct_signed_prekey,
        ct_one_time_prekey,
        signature,
    };
    let initial_bytes = serde_json::to_vec(&initial_message)
        .map_err(|e| Error::InvalidMessage(format!("initial message encode: {e}")))?;

    let shared_secret = yzchat_crypto::hybrid_kem::HybridKemSharedSecret(session_key);
    let mut state = DoubleRatchet::initialize(&shared_secret, true)?;
    // First message encapsulates to the signed pre-key; our ratchet
    // keypair is the ephemeral, whose public half the responder
    // learns from the first header.
    state.next_dh_ratchet = Some(ephemeral);
    state.peer_dh_public = Some(signed_prekey_public);
    state.encapsulated_to = None;

    Ok((state, initial_bytes))
}

/// Respond to a PQXDH initial message.
///
/// `signed_prekeys` are the responder's current (and optionally
/// previous) signed pre-key keypairs with their ids;
/// `one_time_prekeys` are the unconsumed one-time pre-key keypairs.
/// Returns the ratchet state, the initiator's authenticated identity
/// key bytes, and the consumed one-time pre-key id (which the caller
/// must delete) when one was used.
///
/// # Errors
/// Returns [`Error::InvalidMessage`] if the initial message is
/// malformed, its signature does not verify, or it references
/// unknown/consumed pre-keys; or a crypto error if decapsulation or
/// ratchet initialization fails.
pub fn respond(
    our_identity: &HybridSignKeypair,
    signed_prekeys: &[(u32, HybridKemKeypair)],
    one_time_prekeys: &[(u32, HybridKemKeypair)],
    initial_message: &[u8],
) -> Result<(RatchetState, Vec<u8>, Option<u32>), Error> {
    let initial: InitialMessage = serde_json::from_slice(initial_message)
        .map_err(|e| Error::InvalidMessage(format!("initial message parse: {e}")))?;
    if initial.v != INITIAL_MESSAGE_VERSION {
        return Err(Error::InvalidMessage(format!(
            "unsupported initial message version {}",
            initial.v
        )));
    }
    if initial.initiator_identity.len() != sizes::HYBRID_SIGN_PUBLIC {
        return Err(Error::InvalidMessage(
            "initiator identity key has wrong size".into(),
        ));
    }
    let initiator_verify_key = HybridSign::verify_key_from_bytes(&initial.initiator_identity)
        .map_err(|_| Error::InvalidMessage("initiator identity key does not parse".into()))?;

    // Authenticate the initiator before decapsulating anything.
    let responder_identity = our_identity.verify_key_bytes();
    HybridSign::verify(
        &initiator_verify_key,
        &transcript_payload(
            &initial.initiator_identity,
            &responder_identity,
            &initial.ephemeral_public,
            initial.signed_prekey_id,
            initial.one_time_prekey_id,
            &initial.ct_signed_prekey,
            initial.ct_one_time_prekey.as_ref(),
        ),
        &initial.signature,
        domain::KEY_EXCHANGE,
    )
    .map_err(|_| Error::InvalidMessage("initial message signature invalid".into()))?;

    let signed_prekey = signed_prekeys
        .iter()
        .find(|(id, _)| *id == initial.signed_prekey_id)
        .map(|(_, keypair)| keypair)
        .ok_or_else(|| {
            Error::InvalidMessage(format!(
                "unknown signed pre-key id {}",
                initial.signed_prekey_id
            ))
        })?;

    let ss_signed_prekey =
        HybridKem::decapsulate(&signed_prekey.secret_key(), &initial.ct_signed_prekey)?;

    let (ss_one_time_prekey, consumed_opk) =
        match (initial.one_time_prekey_id, &initial.ct_one_time_prekey) {
            (Some(opk_id), Some(ct)) => {
                let opk = one_time_prekeys
                    .iter()
                    .find(|(id, _)| *id == opk_id)
                    .map(|(_, keypair)| keypair)
                    .ok_or_else(|| {
                        Error::InvalidMessage(format!(
                            "unknown or consumed one-time pre-key id {opk_id}"
                        ))
                    })?;
                let ss = HybridKem::decapsulate(&opk.secret_key(), ct)?;
                (Some(ss), Some(opk_id))
            }
            (None, None) => (None, None),
            _ => {
                return Err(Error::InvalidMessage(
                    "one-time pre-key id/ciphertext mismatch".into(),
                ))
            }
        };

    let ss_ephemeral = x25519_dh(
        &signed_prekey.x25519_sk,
        &initial.ephemeral_public.x25519_pk,
    )?;

    let session_key = derive_session_key(
        ss_signed_prekey.as_ref(),
        ss_one_time_prekey.as_ref().map(AsRef::as_ref),
        &ss_ephemeral,
        &initial.initiator_identity,
        &responder_identity,
        &initial.ephemeral_public,
    );

    let shared_secret = yzchat_crypto::hybrid_kem::HybridKemSharedSecret(session_key);
    let mut state = DoubleRatchet::initialize(&shared_secret, false)?;
    // The initiator's first message encapsulates to our signed
    // pre-key, so that keypair is our current ratchet keypair.
    state.next_dh_ratchet = Some(signed_prekey.clone());
    state.peer_dh_public = None;
    state.encapsulated_to = None;

    Ok((state, initial.initiator_identity, consumed_opk))
}

/// Stateless variant of [`respond`] for callers that hold the
/// signed pre-key keypair directly instead of an id-keyed store.
/// The given keypair is used for whichever signed pre-key id the
/// initial message references; the transcript signature still binds
/// that id, and decapsulation fails if the keypair is wrong.
///
/// # Errors
/// Same as [`respond`].
pub fn respond_with_keypairs(
    our_identity: &HybridSignKeypair,
    signed_prekey: &HybridKemKeypair,
    one_time_prekeys: &[(u32, HybridKemKeypair)],
    initial_message: &[u8],
) -> Result<(RatchetState, Vec<u8>, Option<u32>), Error> {
    let initial: InitialMessage = serde_json::from_slice(initial_message)
        .map_err(|e| Error::InvalidMessage(format!("initial message parse: {e}")))?;
    respond(
        our_identity,
        &[(initial.signed_prekey_id, signed_prekey.clone())],
        one_time_prekeys,
        initial_message,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use yzchat_crypto::types::IdentityPublicKey;

    fn make_bundle(
        identity: &HybridSignKeypair,
        signed_prekey: &HybridKemKeypair,
        one_time: &[HybridKemKeypair],
    ) -> KeyBundle {
        KeyBundle {
            identity_key: IdentityPublicKey(identity.verify_key_bytes()),
            signed_pre_key: sign_pre_key(identity, 1, signed_prekey, 1000).unwrap(),
            one_time_pre_keys: one_time
                .iter()
                .enumerate()
                .map(|(i, kp)| {
                    sign_one_time_pre_key(identity, u32::try_from(i).unwrap() + 100, kp, 1000)
                        .unwrap()
                })
                .collect(),
            timestamp: 1000,
        }
    }

    #[test]
    fn pqxdh_session_message_roundtrip() {
        let alice_identity = HybridSign::generate().unwrap();
        let bob_identity = HybridSign::generate().unwrap();
        let bob_signed_prekey = HybridKem::generate().unwrap();
        let bob_one_time = HybridKem::generate().unwrap();
        let bundle = make_bundle(
            &bob_identity,
            &bob_signed_prekey,
            std::slice::from_ref(&bob_one_time),
        );

        let (mut alice_state, initial) = initiate(&alice_identity, &bundle).unwrap();
        let (mut bob_state, initiator, consumed) = respond(
            &bob_identity,
            &[(1, bob_signed_prekey)],
            &[(100, bob_one_time)],
            &initial,
        )
        .unwrap();
        assert_eq!(initiator, alice_identity.verify_key_bytes());
        assert_eq!(consumed, Some(100));

        let ad = b"test-ad";
        let msg = DoubleRatchet::encrypt(&mut alice_state, b"hello bob", ad).unwrap();
        let pt = DoubleRatchet::decrypt(&mut bob_state, &msg, ad).unwrap();
        assert_eq!(pt, b"hello bob");

        let reply = DoubleRatchet::encrypt(&mut bob_state, b"hello alice", ad).unwrap();
        let pt = DoubleRatchet::decrypt(&mut alice_state, &reply, ad).unwrap();
        assert_eq!(pt, b"hello alice");

        // Second message on the same chains.
        let msg2 = DoubleRatchet::encrypt(&mut alice_state, b"again", ad).unwrap();
        let pt = DoubleRatchet::decrypt(&mut bob_state, &msg2, ad).unwrap();
        assert_eq!(pt, b"again");
    }

    #[test]
    fn pqxdh_without_one_time_prekey() {
        let alice_identity = HybridSign::generate().unwrap();
        let bob_identity = HybridSign::generate().unwrap();
        let bob_spk = HybridKem::generate().unwrap();
        let bundle = make_bundle(&bob_identity, &bob_spk, &[]);

        let (mut alice_state, initial) = initiate(&alice_identity, &bundle).unwrap();
        let (mut bob_state, _, consumed) =
            respond(&bob_identity, &[(1, bob_spk)], &[], &initial).unwrap();
        assert_eq!(consumed, None);

        let msg = DoubleRatchet::encrypt(&mut alice_state, b"hi", b"ad").unwrap();
        assert_eq!(
            DoubleRatchet::decrypt(&mut bob_state, &msg, b"ad").unwrap(),
            b"hi"
        );
    }

    #[test]
    fn pqxdh_rejects_bad_signed_prekey_signature() {
        let alice_identity = HybridSign::generate().unwrap();
        let bob_identity = HybridSign::generate().unwrap();
        let mallory_identity = HybridSign::generate().unwrap();
        let bob_spk = HybridKem::generate().unwrap();
        // Bundle claims Bob's identity but the pre-key is signed by
        // Mallory: initiation must fail closed.
        let mut bundle = make_bundle(&mallory_identity, &bob_spk, &[]);
        bundle.identity_key = IdentityPublicKey(bob_identity.verify_key_bytes());
        assert!(matches!(
            initiate(&alice_identity, &bundle),
            Err(Error::InvalidBundle(_))
        ));
    }

    #[test]
    fn pqxdh_rejects_tampered_initial_message() {
        let alice_identity = HybridSign::generate().unwrap();
        let bob_identity = HybridSign::generate().unwrap();
        let bob_spk = HybridKem::generate().unwrap();
        let bundle = make_bundle(&bob_identity, &bob_spk, &[]);

        let (_state, initial) = initiate(&alice_identity, &bundle).unwrap();
        // Flip a byte inside the JSON; parse or signature must fail.
        let mut tampered = initial;
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0x01;
        assert!(respond(&bob_identity, &[(1, bob_spk)], &[], &tampered).is_err());
    }
}
