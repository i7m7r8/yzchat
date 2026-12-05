//! Versioned identity-to-Noise static-key bindings for the experimental channel.
//!
//! A signature only proves control of the supplied identity signing key. It does
//! not establish that the key belongs to a person. [`extract_untrusted_identity_candidate`]
//! exposes that self-asserted key only as an untrusted candidate for out-of-band
//! comparison. Callers MUST construct [`OutOfBandIdentityPin`] only from a contact
//! identity they independently verified (for example, by comparing fingerprints
//! in person). This module is not connected to Android contact storage or the
//! app's key enrollment; candidate extraction never enrolls or persists a key.
//!
//! The binding is a fixed, canonical binary transcript with explicit format and
//! algorithm IDs, bounded ASCII scope fields, exact key/signature lengths, and a
//! signature over the identity key, context, device scope, and Noise static key.
//! The signing implementation is yzchat-crypto's existing HybridSign v1
//! wrapper; this module makes no post-quantum or production-readiness claim. Do
//! not substitute algorithms or accept unknown IDs implicitly.

use anyhow::{ensure, Context, Result};
use std::{collections::HashMap, sync::Mutex};
use yzchat_crypto::{sizes, HybridSign, HybridSignKeypair, HybridVerifyKey};

const MAGIC: &[u8; 4] = b"YZNB";
const VERSION: u8 = 1;
const BINDING_ALGORITHM: u8 = 1;
const IDENTITY_ALGORITHM: u8 = 1; // yzchat HybridSign public key encoding
const SIGNATURE_ALGORITHM: u8 = 1; // existing yzchat HybridSign v1, both components required
const SIGNATURE_DOMAIN: &[u8] = b"yzchat/noise-static-key-binding/v1";
/// The only protocol context accepted by this v1 binding implementation.
pub const NOISE_IK_CONTEXT: &str = "yzchat/p2p/noise-ik/25519/v1";
const MAX_CONTEXT_LEN: usize = 128;
const MAX_DEVICE_SCOPE_LEN: usize = 64;
const NOISE_STATIC_KEY_LEN: usize = 32;
const MAX_BINDING_BYTES: usize = 8192;

/// An application/protocol context and a contact device scope.
///
/// Both are restricted to visible ASCII from `[A-Za-z0-9._:/-]` to avoid
/// Unicode normalization and alternate textual encodings.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct BindingScope {
    context: String,
    device: String,
}

impl BindingScope {
    /// Create a canonical v1 scope. The protocol context is fixed; the device
    /// identifier must be nonempty, bounded, and canonical ASCII.
    pub fn new(context: &str, device: &str) -> Result<Self> {
        ensure!(
            context == NOISE_IK_CONTEXT,
            "unsupported Noise binding context"
        );
        validate_scope_value("context", context, MAX_CONTEXT_LEN)?;
        validate_scope_value("device scope", device, MAX_DEVICE_SCOPE_LEN)?;
        Ok(Self {
            context: context.to_owned(),
            device: device.to_owned(),
        })
    }

    /// The exact application/protocol context covered by the signature.
    pub fn context(&self) -> &str {
        &self.context
    }

    /// The exact device scope covered by the signature.
    pub fn device(&self) -> &str {
        &self.device
    }
}

/// A contact identity key explicitly verified out of band by the caller.
///
/// This type does not perform human verification. Its constructor's name and
/// contract are deliberate: never build it from an identity key carried only
/// inside the binding being checked.
#[derive(Clone, Debug)]
pub struct OutOfBandIdentityPin {
    public_key: Vec<u8>,
}

impl OutOfBandIdentityPin {
    /// Pin a hybrid identity verification key after independent, out-of-band
    /// verification. The public key must use the exact supported v1 encoding.
    pub fn from_verified_contact_key(public_key: &[u8]) -> Result<Self> {
        ensure!(
            public_key.len() == sizes::HYBRID_SIGN_PUBLIC,
            "pinned identity key has a non-canonical length"
        );
        HybridSign::verify_key_from_bytes(public_key)
            .context("parsing pinned hybrid identity verification key")?;
        Ok(Self {
            public_key: public_key.to_vec(),
        })
    }

    /// Exact, canonical public key bytes to compare with a binding.
    pub fn public_key_bytes(&self) -> &[u8] {
        &self.public_key
    }
}

/// A Noise static key accepted only after the binding signature and explicit
/// out-of-band identity pin have both been verified.
#[derive(Clone, Debug)]
pub struct VerifiedNoisePeerPin {
    identity_key: Vec<u8>,
    scope: BindingScope,
    noise_static: [u8; NOISE_STATIC_KEY_LEN],
}

impl VerifiedNoisePeerPin {
    /// The exact Noise X25519 static public key approved by the pinned identity.
    pub fn noise_static_public_key(&self) -> &[u8; NOISE_STATIC_KEY_LEN] {
        &self.noise_static
    }

    /// The pinned contact identity that authorized this transport key.
    pub fn identity_public_key(&self) -> &[u8] {
        &self.identity_key
    }

    /// The context and device scope whose binding was verified.
    pub fn scope(&self) -> &BindingScope {
        &self.scope
    }
}

/// A self-asserted identity key extracted from a valid binding, explicitly not trusted.
///
/// The signature proves only that whoever produced this binding controls the
/// included identity signing key. It does not identify a person, verify a
/// contact, prove control of the Noise private key, or authenticate a live
/// connection. Bindings have no expiry and may be replayed. Compare
/// `identity_public_key_bytes` with an independently obtained fingerprint/key
/// out of band before creating any [`OutOfBandIdentityPin`]. No automatic
/// conversion to a verified pin is provided. A caller can still misuse the
/// pin constructor by passing these bytes without independent verification.
/// This value is never persisted by this module.
#[derive(Clone, Debug)]
pub struct UntrustedIdentityCandidate {
    identity_key: Vec<u8>,
    scope: BindingScope,
    noise_static: [u8; NOISE_STATIC_KEY_LEN],
}

impl UntrustedIdentityCandidate {
    /// Self-asserted hybrid identity public key bytes for out-of-band comparison.
    pub fn identity_public_key_bytes(&self) -> &[u8] {
        &self.identity_key
    }

    /// Noise static key covered by the self-asserted identity's valid signature.
    /// This is not approved for use in a session until separately authenticated.
    pub fn noise_static_public_key(&self) -> &[u8; NOISE_STATIC_KEY_LEN] {
        &self.noise_static
    }

    /// Scope asserted by the binding and checked against the caller's expectation.
    pub fn scope(&self) -> &BindingScope {
        &self.scope
    }
}

/// In-memory conflict guard for a contact identity's context/device binding.
///
/// Callers still need durable, authenticated storage for pins across restarts.
/// The key is (pinned identity, context, device); a second valid binding for
/// that tuple with a different Noise key is rejected rather than silently
/// replacing the existing key.
#[derive(Default)]
pub struct BindingPinSet {
    pins: Mutex<HashMap<PinIndex, [u8; NOISE_STATIC_KEY_LEN]>>,
}

#[derive(Eq, Hash, PartialEq)]
struct PinIndex {
    identity_key: Vec<u8>,
    scope: BindingScope,
}

impl BindingPinSet {
    /// Verify against the caller-supplied out-of-band identity pin, exact scope,
    /// and signature; then pin the key or reject a conflicting key.
    pub fn verify_and_pin(
        &self,
        encoded_binding: &[u8],
        identity_pin: &OutOfBandIdentityPin,
        expected_scope: &BindingScope,
    ) -> Result<VerifiedNoisePeerPin> {
        let peer = verify_binding(encoded_binding, identity_pin, expected_scope)?;
        let index = PinIndex {
            identity_key: peer.identity_key.clone(),
            scope: peer.scope.clone(),
        };
        let mut pins = self
            .pins
            .lock()
            .map_err(|_| anyhow::anyhow!("identity binding pin set lock poisoned"))?;
        if let Some(existing) = pins.get(&index) {
            ensure!(
                existing == &peer.noise_static,
                "conflicting Noise static key for pinned identity and scope"
            );
        } else {
            pins.insert(index, peer.noise_static);
        }
        Ok(peer)
    }
}

/// Issue a canonical binding using the identity signing key as proof of
/// possession. The caller is responsible for supplying its actual Noise static
/// public key and managing the corresponding private key securely.
pub fn issue_binding(
    identity_keypair: &HybridSignKeypair,
    scope: &BindingScope,
    noise_static_public_key: &[u8],
) -> Result<Vec<u8>> {
    validate_noise_key(noise_static_public_key)?;
    let identity_public_key = identity_keypair.verify_key_bytes();
    ensure!(
        identity_public_key.len() == sizes::HYBRID_SIGN_PUBLIC,
        "identity keypair produced a non-canonical public key"
    );
    let unsigned = encode_unsigned(&identity_public_key, scope, noise_static_public_key)?;
    let signature = HybridSign::sign(identity_keypair, &unsigned, SIGNATURE_DOMAIN)
        .context("signing identity-to-Noise-key binding")?;

    // HybridSignKeypair exposes its component fields; verify the proof against
    // the encoded public key so a mismatched or malformed keypair cannot issue
    // a binding that appears valid.
    let verify_key = HybridSign::verify_key_from_bytes(&identity_public_key)
        .context("parsing generated identity verification key")?;
    HybridSign::verify(&verify_key, &unsigned, &signature, SIGNATURE_DOMAIN)
        .context("identity keypair proof-of-possession check failed")?;

    let signature_bytes = HybridSign::signature_to_bytes(&signature);
    ensure!(
        signature_bytes.len() == sizes::HYBRID_SIGNATURE,
        "signature has a non-canonical length"
    );
    let mut encoded = unsigned;
    append_field(&mut encoded, &signature_bytes)?;
    ensure!(
        encoded.len() <= MAX_BINDING_BYTES,
        "binding exceeds size limit"
    );
    Ok(encoded)
}

/// Extract a self-asserted identity candidate from a binding after checking its
/// canonical encoding, proof of possession, and exact independently expected scope.
///
/// `expected_scope` must come from the caller's protocol/contact context, not
/// from the untrusted binding. Success is not authentication: the included key
/// is not compared to a verified contact identity, and the result is not a pin.
/// It is only suitable for displaying/comparing an out-of-band fingerprint.
pub fn extract_untrusted_identity_candidate(
    encoded_binding: &[u8],
    expected_scope: &BindingScope,
) -> Result<UntrustedIdentityCandidate> {
    let parsed = decode_binding(encoded_binding)?;
    ensure!(
        parsed.scope == *expected_scope,
        "binding context/device scope mismatch"
    );
    verify_binding_proof(&parsed)?;
    Ok(UntrustedIdentityCandidate {
        identity_key: parsed.identity_key,
        scope: parsed.scope,
        noise_static: parsed.noise_static,
    })
}

/// Verify a binding only against a separately supplied identity pin and exact
/// expected context/device scope. A self-signed identity from the input is
/// never trusted. The returned pin can be used by the Noise channel wrappers.
fn verify_binding(
    encoded_binding: &[u8],
    identity_pin: &OutOfBandIdentityPin,
    expected_scope: &BindingScope,
) -> Result<VerifiedNoisePeerPin> {
    let parsed = decode_binding(encoded_binding)?;
    ensure!(
        parsed.identity_key == identity_pin.public_key,
        "binding identity key does not match out-of-band contact pin"
    );
    ensure!(
        parsed.scope == *expected_scope,
        "binding context/device scope mismatch"
    );
    verify_binding_proof(&parsed)?;
    Ok(VerifiedNoisePeerPin {
        identity_key: parsed.identity_key,
        scope: parsed.scope,
        noise_static: parsed.noise_static,
    })
}

/// Shared signature check; callers must perform their own trust checks first.
fn verify_binding_proof(parsed: &ParsedBinding) -> Result<()> {
    let verify_key: HybridVerifyKey = HybridSign::verify_key_from_bytes(&parsed.identity_key)
        .context("parsing bound hybrid identity verification key")?;
    let unsigned = encode_unsigned(&parsed.identity_key, &parsed.scope, &parsed.noise_static)?;
    HybridSign::verify(&verify_key, &unsigned, &parsed.signature, SIGNATURE_DOMAIN)
        .context("identity-to-Noise-key proof-of-possession verification failed")
}

struct ParsedBinding {
    identity_key: Vec<u8>,
    scope: BindingScope,
    noise_static: [u8; NOISE_STATIC_KEY_LEN],
    signature: yzchat_crypto::HybridSignature,
}

fn decode_binding(bytes: &[u8]) -> Result<ParsedBinding> {
    ensure!(
        bytes.len() <= MAX_BINDING_BYTES,
        "binding exceeds size limit"
    );
    ensure!(bytes.len() >= 8, "truncated identity binding header");
    ensure!(&bytes[..4] == MAGIC, "invalid identity binding magic");
    ensure!(bytes[4] == VERSION, "unsupported identity binding version");
    ensure!(
        bytes[5] == BINDING_ALGORITHM,
        "unsupported identity binding algorithm"
    );
    ensure!(
        bytes[6] == IDENTITY_ALGORITHM,
        "unsupported identity key algorithm"
    );
    ensure!(
        bytes[7] == SIGNATURE_ALGORITHM,
        "unsupported identity signature algorithm"
    );

    let mut offset = 8;
    let identity_key = take_field(bytes, &mut offset, sizes::HYBRID_SIGN_PUBLIC)?;
    let context = take_field(bytes, &mut offset, MAX_CONTEXT_LEN)?;
    let device = take_field(bytes, &mut offset, MAX_DEVICE_SCOPE_LEN)?;
    let noise_static_bytes = take_field(bytes, &mut offset, NOISE_STATIC_KEY_LEN)?;
    let signature_bytes = take_field(bytes, &mut offset, sizes::HYBRID_SIGNATURE)?;
    ensure!(offset == bytes.len(), "trailing bytes in identity binding");
    ensure!(
        identity_key.len() == sizes::HYBRID_SIGN_PUBLIC,
        "identity key has a non-canonical length"
    );
    ensure!(
        signature_bytes.len() == sizes::HYBRID_SIGNATURE,
        "signature has a non-canonical length"
    );
    let scope = BindingScope::new(
        std::str::from_utf8(&context).context("binding context is not UTF-8")?,
        std::str::from_utf8(&device).context("binding device scope is not UTF-8")?,
    )?;
    ensure!(
        noise_static_bytes.len() == NOISE_STATIC_KEY_LEN,
        "Noise static key has a non-canonical length"
    );
    let mut noise_static = [0u8; NOISE_STATIC_KEY_LEN];
    noise_static.copy_from_slice(&noise_static_bytes);
    validate_noise_key(&noise_static)?;
    let signature = HybridSign::signature_from_bytes(&signature_bytes)
        .context("parsing hybrid binding signature")?;
    Ok(ParsedBinding {
        identity_key,
        scope,
        noise_static,
        signature,
    })
}

fn encode_unsigned(
    identity_key: &[u8],
    scope: &BindingScope,
    noise_static: &[u8],
) -> Result<Vec<u8>> {
    ensure!(
        identity_key.len() == sizes::HYBRID_SIGN_PUBLIC,
        "identity key has a non-canonical length"
    );
    validate_noise_key(noise_static)?;
    let mut out = Vec::with_capacity(8 + sizes::HYBRID_SIGN_PUBLIC + 256 + NOISE_STATIC_KEY_LEN);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&[
        VERSION,
        BINDING_ALGORITHM,
        IDENTITY_ALGORITHM,
        SIGNATURE_ALGORITHM,
    ]);
    append_field(&mut out, identity_key)?;
    append_field(&mut out, scope.context.as_bytes())?;
    append_field(&mut out, scope.device.as_bytes())?;
    append_field(&mut out, noise_static)?;
    Ok(out)
}

fn append_field(out: &mut Vec<u8>, field: &[u8]) -> Result<()> {
    let len = u16::try_from(field.len()).context("binding field does not fit u16")?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(field);
    Ok(())
}

fn take_field(bytes: &[u8], offset: &mut usize, maximum: usize) -> Result<Vec<u8>> {
    let len_end = offset
        .checked_add(2)
        .ok_or_else(|| anyhow::anyhow!("binding length offset overflow"))?;
    let len_slice = bytes
        .get(*offset..len_end)
        .context("truncated binding field length")?;
    let len = u16::from_be_bytes([len_slice[0], len_slice[1]]) as usize;
    ensure!(len <= maximum, "binding field exceeds size limit");
    let end = len_end
        .checked_add(len)
        .ok_or_else(|| anyhow::anyhow!("binding field offset overflow"))?;
    let field = bytes.get(len_end..end).context("truncated binding field")?;
    *offset = end;
    Ok(field.to_vec())
}

fn validate_scope_value(name: &str, value: &str, maximum: usize) -> Result<()> {
    ensure!(!value.is_empty(), "{name} must not be empty");
    ensure!(value.len() <= maximum, "{name} exceeds size limit");
    ensure!(
        value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:/-".contains(&byte)),
        "{name} has a non-canonical character"
    );
    Ok(())
}

fn validate_noise_key(key: &[u8]) -> Result<()> {
    ensure!(
        key.len() == NOISE_STATIC_KEY_LEN,
        "Noise static key must be exactly 32 bytes"
    );
    ensure!(
        key.iter().any(|byte| *byte != 0),
        "all-zero Noise static key is invalid"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        extract_untrusted_identity_candidate, issue_binding, verify_binding, BindingPinSet,
        BindingScope, OutOfBandIdentityPin, MAX_BINDING_BYTES,
    };
    use yzchat_crypto::HybridSign;

    const CONTEXT: &str = "yzchat/p2p/noise-ik/25519/v1";
    const DEVICE: &str = "device:alice-phone";

    fn scope() -> BindingScope {
        BindingScope::new(CONTEXT, DEVICE).unwrap()
    }

    fn noise_key(seed: u8) -> [u8; 32] {
        let mut key = [seed; 32];
        if seed == 0 {
            key[0] = 1;
        }
        key
    }

    fn issue_and_pin(
        keypair: &yzchat_crypto::HybridSignKeypair,
        noise: &[u8; 32],
    ) -> (Vec<u8>, OutOfBandIdentityPin) {
        let encoded = issue_binding(keypair, &scope(), noise).unwrap();
        let pin =
            OutOfBandIdentityPin::from_verified_contact_key(&keypair.verify_key_bytes()).unwrap();
        (encoded, pin)
    }

    #[test]
    fn verified_pin_requires_exact_out_of_band_identity_and_scope() {
        let identity = HybridSign::generate().unwrap();
        let encoded = issue_binding(&identity, &scope(), &noise_key(7)).unwrap();
        let pin =
            OutOfBandIdentityPin::from_verified_contact_key(&identity.verify_key_bytes()).unwrap();
        let verified = verify_binding(&encoded, &pin, &scope()).unwrap();
        assert_eq!(verified.noise_static_public_key(), &noise_key(7));
        assert_eq!(verified.scope().context(), CONTEXT);
        assert_eq!(verified.scope().device(), DEVICE);

        let other_identity = HybridSign::generate().unwrap();
        let wrong_pin =
            OutOfBandIdentityPin::from_verified_contact_key(&other_identity.verify_key_bytes())
                .unwrap();
        assert!(verify_binding(&encoded, &wrong_pin, &scope()).is_err());
        assert!(verify_binding(
            &encoded,
            &pin,
            &BindingScope::new(CONTEXT, "device:other-phone").unwrap()
        )
        .is_err());
        assert!(BindingScope::new("yzchat/p2p/noise-ik/25519/v2", DEVICE).is_err());
    }

    #[test]
    fn candidate_extraction_returns_only_an_untrusted_self_assertion() {
        let identity = HybridSign::generate().unwrap();
        let encoded = issue_binding(&identity, &scope(), &noise_key(6)).unwrap();
        let candidate = extract_untrusted_identity_candidate(&encoded, &scope()).unwrap();

        let expected_identity_key = identity.verify_key_bytes();
        assert_eq!(
            candidate.identity_public_key_bytes(),
            expected_identity_key.as_slice()
        );
        assert_eq!(candidate.noise_static_public_key(), &noise_key(6));
        assert_eq!(candidate.scope(), &scope());

        // A valid attacker-controlled candidate must still fail the separately
        // pinned contact identity check; self-signature is not contact trust.
        let contact = HybridSign::generate().unwrap();
        let contact_pin =
            OutOfBandIdentityPin::from_verified_contact_key(&contact.verify_key_bytes()).unwrap();
        let pins = BindingPinSet::default();
        assert!(pins
            .verify_and_pin(&encoded, &contact_pin, &scope())
            .is_err());
        assert!(pins.pins.lock().unwrap().is_empty());
    }

    #[test]
    fn candidate_extraction_rejects_malformed_wrong_scope_and_bad_proof() {
        let identity = HybridSign::generate().unwrap();
        let encoded = issue_binding(&identity, &scope(), &noise_key(5)).unwrap();

        assert!(
            extract_untrusted_identity_candidate(&encoded[..encoded.len() - 1], &scope()).is_err()
        );
        assert!(extract_untrusted_identity_candidate(
            &encoded,
            &BindingScope::new(CONTEXT, "device:other-phone").unwrap()
        )
        .is_err());

        let mut tampered_transcript = encoded.clone();
        let noise_start = 8
            + 2
            + yzchat_crypto::sizes::HYBRID_SIGN_PUBLIC
            + 2
            + CONTEXT.len()
            + 2
            + DEVICE.len()
            + 2;
        tampered_transcript[noise_start] ^= 1;
        assert!(extract_untrusted_identity_candidate(&tampered_transcript, &scope()).is_err());

        let mut wrong_signature = encoded;
        let signature_start = wrong_signature.len() - yzchat_crypto::sizes::HYBRID_SIGNATURE + 2;
        wrong_signature[signature_start] ^= 1;
        assert!(extract_untrusted_identity_candidate(&wrong_signature, &scope()).is_err());
    }

    #[test]
    fn encoding_and_signature_tampering_fail_closed() {
        let identity = HybridSign::generate().unwrap();
        let (encoded, pin) = issue_and_pin(&identity, &noise_key(9));
        assert!(verify_binding(&encoded, &pin, &scope()).is_ok());

        let context_start = 8 + 2 + yzchat_crypto::sizes::HYBRID_SIGN_PUBLIC + 2;
        let noise_key_start = context_start + CONTEXT.len() + 2 + DEVICE.len() + 2;
        let signature_start = noise_key_start + 32 + 2;
        for offset in [8, context_start, noise_key_start, signature_start] {
            let mut tampered = encoded.clone();
            tampered[offset] ^= 1;
            assert!(verify_binding(&tampered, &pin, &scope()).is_err());
        }

        let mut unknown_version = encoded.clone();
        unknown_version[4] = 2;
        assert!(verify_binding(&unknown_version, &pin, &scope()).is_err());
        let mut unknown_binding_algorithm = encoded.clone();
        unknown_binding_algorithm[5] = 2;
        assert!(verify_binding(&unknown_binding_algorithm, &pin, &scope()).is_err());
        let mut unknown_identity_algorithm = encoded.clone();
        unknown_identity_algorithm[6] = 2;
        assert!(verify_binding(&unknown_identity_algorithm, &pin, &scope()).is_err());
        let mut unknown_signature_algorithm = encoded.clone();
        unknown_signature_algorithm[7] = 2;
        assert!(verify_binding(&unknown_signature_algorithm, &pin, &scope()).is_err());
        assert!(verify_binding(&encoded[..encoded.len() - 1], &pin, &scope()).is_err());
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(verify_binding(&trailing, &pin, &scope()).is_err());
        assert!(verify_binding(&vec![0; MAX_BINDING_BYTES + 1], &pin, &scope()).is_err());
    }

    #[test]
    fn alternate_signed_noise_key_conflicts_with_existing_pin() {
        let identity = HybridSign::generate().unwrap();
        let first = issue_binding(&identity, &scope(), &noise_key(3)).unwrap();
        let second = issue_binding(&identity, &scope(), &noise_key(4)).unwrap();
        let pin =
            OutOfBandIdentityPin::from_verified_contact_key(&identity.verify_key_bytes()).unwrap();
        let store = BindingPinSet::default();
        assert_eq!(
            store
                .verify_and_pin(&first, &pin, &scope())
                .unwrap()
                .noise_static_public_key(),
            &noise_key(3)
        );
        let error = store.verify_and_pin(&second, &pin, &scope()).unwrap_err();
        assert!(error.to_string().contains("conflicting Noise static key"));
        assert!(store.verify_and_pin(&first, &pin, &scope()).is_ok());
    }

    #[test]
    fn malformed_noise_key_lengths_are_rejected_without_panicking() {
        let identity = HybridSign::generate().unwrap();
        let (encoded, pin) = issue_and_pin(&identity, &noise_key(8));
        let noise_length_offset =
            8 + 2 + yzchat_crypto::sizes::HYBRID_SIGN_PUBLIC + 2 + CONTEXT.len() + 2 + DEVICE.len();
        let noise_start = noise_length_offset + 2;
        for length in [0usize, 1, 31, 33] {
            let mut malformed = encoded.clone();
            malformed.splice(noise_start..noise_start + 32, vec![8u8; length]);
            malformed[noise_length_offset..noise_start]
                .copy_from_slice(&(length as u16).to_be_bytes());
            let store = BindingPinSet::default();
            let result =
                std::panic::catch_unwind(|| store.verify_and_pin(&malformed, &pin, &scope()));
            assert!(result.is_ok(), "length {length} caused a panic");
            assert!(result.unwrap().is_err(), "length {length} was accepted");
        }
    }

    #[test]
    fn invalid_lengths_and_noncanonical_scopes_are_rejected() {
        assert!(BindingScope::new("", DEVICE).is_err());
        assert!(BindingScope::new(CONTEXT, "device/é").is_err());
        assert!(BindingScope::new(CONTEXT, &"x".repeat(65)).is_err());
        let identity = HybridSign::generate().unwrap();
        assert!(issue_binding(&identity, &scope(), &[1; 31]).is_err());
        assert!(issue_binding(&identity, &scope(), &[0; 32]).is_err());
        assert!(OutOfBandIdentityPin::from_verified_contact_key(&[1; 32]).is_err());
    }
}
