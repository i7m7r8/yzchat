//! Hybrid Signatures: ML-DSA-65 + Ed25519
//!
//! Both signatures must verify for acceptance. Provides defense-in-depth:
//! if either classical or PQ scheme breaks, the other still holds.

use crate::{sizes, CryptoError, Result};
use blake3::Hasher;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use pqcrypto_mldsa::mldsa65;
use pqcrypto_traits::sign::{
    DetachedSignature as PqDetachedSignature, PublicKey as PqPublicKey, SecretKey as PqSecretKey,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Hybrid signing keypair (ML-DSA-65 || Ed25519) - stored as raw bytes.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct HybridSignKeypair {
    pub mldsa_pk: Vec<u8>,
    pub mldsa_sk: Vec<u8>,
    pub ed25519_sk: Vec<u8>,
}

impl fmt::Debug for HybridSignKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridSignKeypair")
            .field("mldsa_pk", &format_args!("{} bytes", self.mldsa_pk.len()))
            .field(
                "ed25519_sk",
                &format_args!("{} bytes", self.ed25519_sk.len()),
            )
            .finish_non_exhaustive()
    }
}

/// Hybrid signature (ML-DSA-65 || Ed25519)
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct HybridSignature {
    pub mldsa_sig: Vec<u8>,
    pub ed25519_sig: Vec<u8>,
}

impl fmt::Debug for HybridSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridSignature")
            .field("mldsa_sig", &format_args!("{} bytes", self.mldsa_sig.len()))
            .field(
                "ed25519_sig",
                &format_args!("{} bytes", self.ed25519_sig.len()),
            )
            .finish_non_exhaustive()
    }
}

/// Hybrid verification key (public keys)
#[derive(Clone, Serialize, Deserialize)]
pub struct HybridVerifyKey {
    pub mldsa_pk: Vec<u8>,
    pub ed25519_pk: Vec<u8>,
}

impl fmt::Debug for HybridVerifyKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridVerifyKey")
            .field("mldsa_pk", &format_args!("{} bytes", self.mldsa_pk.len()))
            .field(
                "ed25519_pk",
                &format_args!("{} bytes", self.ed25519_pk.len()),
            )
            .finish_non_exhaustive()
    }
}

/// Hybrid signature operations
pub struct HybridSign;

impl HybridSign {
    /// Generate a new hybrid signing keypair.
    ///
    /// # Errors
    /// Currently infallible; returns `Result` for API stability if
    /// key generation gains a failure mode.
    pub fn generate() -> Result<HybridSignKeypair> {
        let (sig_public, sig_secret) = mldsa65::keypair();

        // Ed25519 keypair from OS randomness
        let mut ed25519_seed = [0u8; sizes::ED25519_PRIVATE]; // 32-byte seed
        rand::rngs::OsRng.fill_bytes(&mut ed25519_seed);
        let ed25519_sk = SigningKey::from_bytes(&ed25519_seed);

        Ok(HybridSignKeypair {
            mldsa_pk: sig_public.as_bytes().to_vec(),
            mldsa_sk: sig_secret.as_bytes().to_vec(),
            ed25519_sk: ed25519_sk.to_bytes().to_vec(),
        })
    }

    /// Sign a message with both schemes.
    ///
    /// # Errors
    /// Returns a crypto error if either signing key does not parse.
    pub fn sign(
        sk: &HybridSignKeypair,
        message: &[u8],
        domain_tag: &[u8],
    ) -> Result<HybridSignature> {
        // Reconstruct keys from bytes
        let mldsa_sk = mldsa65::SecretKey::from_bytes(&sk.mldsa_sk)
            .map_err(|_| CryptoError::InvalidKeyFormat)?;
        let ed25519_sk =
            SigningKey::try_from(&sk.ed25519_sk[..]).map_err(|_| CryptoError::InvalidKeyFormat)?;

        // Domain-separated hash for each scheme
        let mldsa_msg = Self::domain_separated_hash(message, domain_tag, b"mldsa65");
        let ed25519_msg = Self::domain_separated_hash(message, domain_tag, b"ed25519");

        // ML-DSA-65 signature
        let mldsa_sig = mldsa65::detached_sign(&mldsa_msg, &mldsa_sk);

        // Ed25519 signature (infallible via Signer trait)
        let ed25519_sig = ed25519_sk.sign(&ed25519_msg);

        Ok(HybridSignature {
            mldsa_sig: mldsa_sig.as_bytes().to_vec(),
            ed25519_sig: ed25519_sig.to_bytes().to_vec(),
        })
    }

    /// Verify a hybrid signature (both must verify)
    ///
    /// # Errors
    /// Returns a crypto error if the key, signature or input
    /// bytes are malformed or verification fails.
    pub fn verify(
        vk: &HybridVerifyKey,
        message: &[u8],
        sig: &HybridSignature,
        domain_tag: &[u8],
    ) -> Result<()> {
        // Reconstruct keys from bytes
        let mldsa_pk = mldsa65::PublicKey::from_bytes(&vk.mldsa_pk)
            .map_err(|_| CryptoError::InvalidKeyFormat)?;
        let ed25519_pk = VerifyingKey::try_from(&vk.ed25519_pk[..])
            .map_err(|_| CryptoError::InvalidKeyFormat)?;

        let mldsa_msg = Self::domain_separated_hash(message, domain_tag, b"mldsa65");
        let ed25519_msg = Self::domain_separated_hash(message, domain_tag, b"ed25519");

        let mldsa_sig = mldsa65::DetachedSignature::from_bytes(&sig.mldsa_sig)
            .map_err(|_| CryptoError::InvalidSignatureFormat)?;
        let ed25519_sig = Signature::from_slice(&sig.ed25519_sig)
            .map_err(|_| CryptoError::InvalidSignatureFormat)?;

        // Verify ML-DSA-65
        mldsa65::verify_detached_signature(&mldsa_sig, &mldsa_msg, &mldsa_pk)
            .map_err(|_| CryptoError::SignatureVerificationFailed("ML-DSA-65".into()))?;

        // Verify Ed25519
        ed25519_pk
            .verify(&ed25519_msg, &ed25519_sig)
            .map_err(|_| CryptoError::SignatureVerificationFailed("Ed25519".into()))?;

        Ok(())
    }

    /// Domain-separated hash: BLAKE3(message || domain || scheme)
    fn domain_separated_hash(message: &[u8], domain: &[u8], scheme: &[u8]) -> Vec<u8> {
        let mut hasher = Hasher::new();
        hasher.update(message);
        hasher.update(domain);
        hasher.update(scheme);
        hasher.finalize().as_bytes().to_vec()
    }

    /// Serialize public key to bytes
    #[must_use]
    pub fn verify_key_to_bytes(vk: &HybridVerifyKey) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(sizes::HYBRID_SIGN_PUBLIC);
        bytes.extend_from_slice(&vk.mldsa_pk);
        bytes.extend_from_slice(&vk.ed25519_pk);
        bytes
    }

    /// Deserialize public key from bytes
    ///
    /// # Errors
    /// Returns a crypto error if the key, signature or input
    /// bytes are malformed or verification fails.
    pub fn verify_key_from_bytes(bytes: &[u8]) -> Result<HybridVerifyKey> {
        if bytes.len() != sizes::HYBRID_SIGN_PUBLIC {
            return Err(CryptoError::InvalidKeySize {
                expected: sizes::HYBRID_SIGN_PUBLIC,
                actual: bytes.len(),
            });
        }
        Ok(HybridVerifyKey {
            mldsa_pk: bytes[..sizes::MLDSA65_PUBLIC].to_vec(),
            ed25519_pk: bytes[sizes::MLDSA65_PUBLIC..].to_vec(),
        })
    }

    /// Serialize signature to bytes
    #[must_use]
    pub fn signature_to_bytes(sig: &HybridSignature) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(sizes::HYBRID_SIGNATURE);
        bytes.extend_from_slice(&sig.mldsa_sig);
        bytes.extend_from_slice(&sig.ed25519_sig);
        bytes
    }

    /// Deserialize signature from bytes
    ///
    /// # Errors
    /// Returns a crypto error if the key, signature or input
    /// bytes are malformed or verification fails.
    pub fn signature_from_bytes(bytes: &[u8]) -> Result<HybridSignature> {
        if bytes.len() != sizes::HYBRID_SIGNATURE {
            return Err(CryptoError::InvalidSignatureSize {
                expected: sizes::HYBRID_SIGNATURE,
                actual: bytes.len(),
            });
        }
        Ok(HybridSignature {
            mldsa_sig: bytes[..sizes::MLDSA65_SIGNATURE].to_vec(),
            ed25519_sig: bytes[sizes::MLDSA65_SIGNATURE..].to_vec(),
        })
    }
}

impl HybridSignKeypair {
    /// Get verification key. If the stored Ed25519 secret has an invalid length,
    /// the Ed25519 public component is empty so subsequent verification fails closed.
    #[must_use]
    pub fn verify_key(&self) -> HybridVerifyKey {
        let ed25519_pk = SigningKey::try_from(self.ed25519_sk.as_slice())
            .map_or_default(|signing_key| signing_key.verifying_key().to_bytes().to_vec());

        HybridVerifyKey {
            mldsa_pk: self.mldsa_pk.clone(),
            ed25519_pk,
        }
    }

    /// Export verification key as bytes
    #[must_use]
    pub fn verify_key_bytes(&self) -> Vec<u8> {
        HybridSign::verify_key_to_bytes(&self.verify_key())
    }

    /// Export secret key as bytes (sensitive!)
    #[must_use]
    pub fn secret_key_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(sizes::HYBRID_SIGN_PRIVATE);
        bytes.extend_from_slice(&self.mldsa_sk);
        bytes.extend_from_slice(&self.ed25519_sk);
        bytes
    }

    /// Import from bytes: `pk_bytes` is the ML-DSA-65 public key (as
    /// exported in the first `MLDSA65_PUBLIC` bytes of
    /// [`HybridSign::verify_key_to_bytes`]) and `sk_bytes` is
    /// [`Self::secret_key_bytes`]. The ML-DSA public key cannot be
    /// recovered from the expanded secret key, so it must be supplied;
    /// the previous version silently used the first bytes of the secret
    /// key as the public key, producing a keypair that could never
    /// verify its own signatures.
    ///
    /// # Errors
    /// Returns a crypto error if the key, signature or input
    /// bytes are malformed or verification fails.
    pub fn from_bytes(pk_bytes: &[u8], sk_bytes: &[u8]) -> Result<Self> {
        if pk_bytes.len() != sizes::MLDSA65_PUBLIC {
            return Err(CryptoError::InvalidKeySize {
                expected: sizes::MLDSA65_PUBLIC,
                actual: pk_bytes.len(),
            });
        }
        if sk_bytes.len() != sizes::HYBRID_SIGN_PRIVATE {
            return Err(CryptoError::InvalidKeySize {
                expected: sizes::HYBRID_SIGN_PRIVATE,
                actual: sk_bytes.len(),
            });
        }
        // Validate keys can be reconstructed
        let _mldsa_pk =
            mldsa65::PublicKey::from_bytes(pk_bytes).map_err(|_| CryptoError::InvalidKeyFormat)?;
        let _mldsa_sk = mldsa65::SecretKey::from_bytes(&sk_bytes[..sizes::MLDSA65_PRIVATE])
            .map_err(|_| CryptoError::InvalidKeyFormat)?;
        let _ed25519_sk = SigningKey::try_from(&sk_bytes[sizes::MLDSA65_PRIVATE..])
            .map_err(|_| CryptoError::InvalidKeyFormat)?;

        Ok(Self {
            mldsa_pk: pk_bytes.to_vec(),
            mldsa_sk: sk_bytes[..sizes::MLDSA65_PRIVATE].to_vec(),
            ed25519_sk: sk_bytes[sizes::MLDSA65_PRIVATE..].to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{HybridSign, HybridSignKeypair};
    use crate::sizes;

    #[test]
    fn keypair_bytes_roundtrip() {
        let keypair = HybridSign::generate().expect("key generation should succeed");
        assert_eq!(keypair.mldsa_pk.len(), sizes::MLDSA65_PUBLIC);
        assert_eq!(keypair.mldsa_sk.len(), sizes::MLDSA65_PRIVATE);
        assert_eq!(keypair.secret_key_bytes().len(), sizes::HYBRID_SIGN_PRIVATE);

        let restored =
            HybridSignKeypair::from_bytes(&keypair.mldsa_pk, &keypair.secret_key_bytes())
                .expect("keypair should round-trip through bytes");

        let message = b"roundtrip test";
        let domain = b"yzchat/test/v1";
        let signature =
            HybridSign::sign(&restored, message, domain).expect("signing should succeed");
        assert_eq!(signature.mldsa_sig.len(), sizes::MLDSA65_SIGNATURE);
        HybridSign::verify(&keypair.verify_key(), message, &signature, domain)
            .expect("restored keypair must verify against the original verify key");
    }

    #[test]
    fn generated_verify_key_contains_matching_ed25519_public_key() {
        let keypair = HybridSign::generate().expect("key generation should succeed");
        let message = b"key binding test";
        let domain = b"yzchat/test/v1";
        let signature =
            HybridSign::sign(&keypair, message, domain).expect("signing should succeed");
        let verify_key = keypair.verify_key();

        HybridSign::verify(&verify_key, message, &signature, domain)
            .expect("generated hybrid key must verify its own signature");

        let encoded = keypair.verify_key_bytes();
        let decoded = HybridSign::verify_key_from_bytes(&encoded)
            .expect("generated verification key should round-trip");
        HybridSign::verify(&decoded, message, &signature, domain)
            .expect("round-tripped hybrid key must verify its own signature");
    }

    #[test]
    fn malformed_ed25519_secret_yields_nonverifying_public_component() {
        let mut keypair = HybridSign::generate().expect("key generation should succeed");
        keypair.ed25519_sk.clear();
        let other_keypair = HybridSign::generate().expect("second key generation should succeed");
        let signature = HybridSign::sign(&other_keypair, b"message", b"domain")
            .expect("second key should sign");

        let error = HybridSign::verify(&keypair.verify_key(), b"message", &signature, b"domain")
            .expect_err("invalid key must fail closed");
        assert!(matches!(error, crate::CryptoError::InvalidKeyFormat));
    }
}
