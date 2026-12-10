//! Hybrid Signatures: ML-DSA-65 + Ed25519
//!
//! Both signatures must verify for acceptance. Provides defense-in-depth:
//! if either classical or PQ scheme breaks, the other still holds.

use crate::{sizes, CryptoError, Result};
use blake3::Hasher;
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey, Signature};
use pqcrypto_dilithium::dilithium3;
use pqcrypto_traits::sign::{
    DetachedSignature as PqDetachedSignature, PublicKey as PqPublicKey, SecretKey as PqSecretKey,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const SECRET_EXPORT_MAGIC: &[u8; 4] = b"YZHS";
const SECRET_EXPORT_VERSION: u8 = 1;
const SECRET_EXPORT_HEADER_LEN: usize = SECRET_EXPORT_MAGIC.len() + 1;

/// Hybrid signing keypair (ML-DSA-65 || Ed25519) - stored as raw bytes.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct HybridSignKeypair {
    pub dilithium_pk: Vec<u8>,
    pub dilithium_sk: Vec<u8>,
    pub ed25519_sk: Vec<u8>,
}

impl fmt::Debug for HybridSignKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridSignKeypair")
            .field("dilithium_pk", &format_args!("{} bytes", self.dilithium_pk.len()))
            .field("ed25519_sk", &format_args!("{} bytes", self.ed25519_sk.len()))
            .finish_non_exhaustive()
    }
}

/// Hybrid signature (ML-DSA-65 || Ed25519)
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct HybridSignature {
    pub dilithium_sig: Vec<u8>,
    pub ed25519_sig: Vec<u8>,
}

impl fmt::Debug for HybridSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridSignature")
            .field("dilithium_sig", &format_args!("{} bytes", self.dilithium_sig.len()))
            .field("ed25519_sig", &format_args!("{} bytes", self.ed25519_sig.len()))
            .finish_non_exhaustive()
    }
}

/// Hybrid verification key (public keys)
#[derive(Clone, Serialize, Deserialize)]
pub struct HybridVerifyKey {
    pub dilithium_pk: Vec<u8>,
    pub ed25519_pk: Vec<u8>,
}

impl fmt::Debug for HybridVerifyKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridVerifyKey")
            .field("dilithium_pk", &format_args!("{} bytes", self.dilithium_pk.len()))
            .field("ed25519_pk", &format_args!("{} bytes", self.ed25519_pk.len()))
            .finish_non_exhaustive()
    }
}

/// Hybrid signature operations
pub struct HybridSign;

impl HybridSign {
    /// Generate a new hybrid signing keypair
    pub fn generate() -> Result<HybridSignKeypair> {
        let (dilithium_pk, dilithium_sk) = dilithium3::keypair();

        // Ed25519 keypair from OS randomness
        let mut ed25519_seed = [0u8; sizes::ED25519_SEED];
        rand::rngs::OsRng.fill_bytes(&mut ed25519_seed);
        let ed25519_sk = SigningKey::from(ed25519_seed);

        Ok(HybridSignKeypair {
            dilithium_pk: dilithium_pk.as_bytes().to_vec(),
            dilithium_sk: dilithium_sk.as_bytes().to_vec(),
            ed25519_sk: ed25519_sk.to_bytes().to_vec(),
        })
    }

    /// Sign a message with both schemes
    pub fn sign(
        sk: &HybridSignKeypair,
        message: &[u8],
        domain_tag: &[u8],
    ) -> Result<HybridSignature> {
        // Keypair fields are public for API compatibility, so callers can mutate them.
        // Refuse to sign unless the serialized public and secret ML-DSA keys still match.
        validate_dilithium_keypair(&sk.dilithium_pk, &sk.dilithium_sk)?;

        // Reconstruct keys from bytes
        let dilithium_sk =
            dilithium3::SecretKey::from_bytes(&sk.dilithium_sk)
                .map_err(|_| CryptoError::InvalidKeyFormat)?;
        let ed25519_sk = SigningKey::try_from(&sk.ed25519_sk[..])
            .map_err(|_| CryptoError::InvalidKeyFormat)?;

        // Domain-separated hash for each scheme
        let dilithium_msg = Self::domain_separated_hash(message, domain_tag, b"dilithium3");
        let ed25519_msg = Self::domain_separated_hash(message, domain_tag, b"ed25519");

        // ML-DSA-65 signature
        let dilithium_sig = dilithium3::detached_sign(&dilithium_msg, &dilithium_sk);

        // Ed25519 signature (infallible via Signer trait)
        let ed25519_sig = ed25519_sk.sign(&ed25519_msg);

        Ok(HybridSignature {
            dilithium_sig: dilithium_sig.as_bytes().to_vec(),
            ed25519_sig: ed25519_sig.to_bytes().to_vec(),
        })
    }

    /// Verify a hybrid signature (both must verify)
    pub fn verify(
        vk: &HybridVerifyKey,
        message: &[u8],
        sig: &HybridSignature,
        domain_tag: &[u8],
    ) -> Result<()> {
        // Reconstruct keys from bytes
        let dilithium_pk =
            dilithium3::PublicKey::from_bytes(&vk.dilithium_pk)
                .map_err(|_| CryptoError::InvalidKeyFormat)?;
        let ed25519_pk =
            VerifyingKey::try_from(&vk.ed25519_pk[..])
                .map_err(|_| CryptoError::InvalidKeyFormat)?;

        let dilithium_msg = Self::domain_separated_hash(message, domain_tag, b"dilithium3");
        let ed25519_msg = Self::domain_separated_hash(message, domain_tag, b"ed25519");

        let dilithium_sig =
            dilithium3::DetachedSignature::from_bytes(&sig.dilithium_sig)
                .map_err(|_| CryptoError::InvalidSignatureFormat)?;
        let ed25519_sig =
            Signature::from_slice(&sig.ed25519_sig)
                .map_err(|_| CryptoError::InvalidSignatureFormat)?;

        // Verify ML-DSA-65
        dilithium3::verify_detached_signature(&dilithium_sig, &dilithium_msg, &dilithium_pk)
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
    pub fn verify_key_to_bytes(vk: &HybridVerifyKey) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(sizes::HYBRID_SIGN_PUBLIC);
        bytes.extend_from_slice(&vk.dilithium_pk);
        bytes.extend_from_slice(&vk.ed25519_pk);
        bytes
    }

    /// Deserialize public key from bytes
    pub fn verify_key_from_bytes(bytes: &[u8]) -> Result<HybridVerifyKey> {
        if bytes.len() != sizes::HYBRID_SIGN_PUBLIC {
            return Err(CryptoError::InvalidKeySize {
                expected: sizes::HYBRID_SIGN_PUBLIC,
                actual: bytes.len(),
            });
        }
        Ok(HybridVerifyKey {
            dilithium_pk: bytes[..sizes::DILITHIUM3_PUBLIC].to_vec(),
            ed25519_pk: bytes[sizes::DILITHIUM3_PUBLIC..].to_vec(),
        })
    }

    /// Serialize signature to bytes
    pub fn signature_to_bytes(sig: &HybridSignature) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(sizes::HYBRID_SIGNATURE);
        bytes.extend_from_slice(&sig.dilithium_sig);
        bytes.extend_from_slice(&sig.ed25519_sig);
        bytes
    }

    /// Deserialize signature from bytes
    pub fn signature_from_bytes(bytes: &[u8]) -> Result<HybridSignature> {
        if bytes.len() != sizes::HYBRID_SIGNATURE {
            return Err(CryptoError::InvalidSignatureSize {
                expected: sizes::HYBRID_SIGNATURE,
                actual: bytes.len(),
            });
        }
        Ok(HybridSignature {
            dilithium_sig: bytes[..sizes::DILITHIUM3_SIGNATURE].to_vec(),
            ed25519_sig: bytes[sizes::DILITHIUM3_SIGNATURE..].to_vec(),
        })
    }
}

impl HybridSignKeypair {
    /// Get verification key. If the stored Ed25519 secret has an invalid length,
    /// the Ed25519 public component is empty so subsequent verification fails closed.
    pub fn verify_key(&self) -> HybridVerifyKey {
        let ed25519_pk = SigningKey::try_from(self.ed25519_sk.as_slice())
            .map(|signing_key| signing_key.verifying_key().to_bytes().to_vec())
            .unwrap_or_default();

        HybridVerifyKey {
            dilithium_pk: self.dilithium_pk.clone(),
            ed25519_pk,
        }
    }

    /// Export verification key as bytes
    pub fn verify_key_bytes(&self) -> Vec<u8> {
        HybridSign::verify_key_to_bytes(&self.verify_key())
    }

    /// Export a versioned hybrid key bundle (sensitive!). The public ML-DSA key
    /// is included so imports can verify that it matches the secret key. The
    /// returned buffer is zeroized when dropped.
    pub fn secret_key_bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        if self.dilithium_pk.len() != sizes::DILITHIUM3_PUBLIC {
            return Err(CryptoError::InvalidKeySize {
                expected: sizes::DILITHIUM3_PUBLIC,
                actual: self.dilithium_pk.len(),
            });
        }
        if self.dilithium_sk.len() != sizes::DILITHIUM3_PRIVATE {
            return Err(CryptoError::InvalidKeySize {
                expected: sizes::DILITHIUM3_PRIVATE,
                actual: self.dilithium_sk.len(),
            });
        }
        if self.ed25519_sk.len() != sizes::ED25519_SEED {
            return Err(CryptoError::InvalidKeySize {
                expected: sizes::ED25519_SEED,
                actual: self.ed25519_sk.len(),
            });
        }
        validate_dilithium_keypair(&self.dilithium_pk, &self.dilithium_sk)?;
        SigningKey::try_from(self.ed25519_sk.as_slice())
            .map_err(|_| CryptoError::InvalidKeyFormat)?;

        let mut bytes = Zeroizing::new(Vec::with_capacity(sizes::HYBRID_SIGN_SECRET_EXPORT));
        bytes.extend_from_slice(SECRET_EXPORT_MAGIC);
        bytes.push(SECRET_EXPORT_VERSION);
        bytes.extend_from_slice(&self.dilithium_pk);
        bytes.extend_from_slice(&self.dilithium_sk);
        bytes.extend_from_slice(&self.ed25519_sk);
        Ok(bytes)
    }

    /// Import a versioned hybrid key bundle. Legacy unversioned exports are
    /// rejected because they omit the public key needed to validate key binding.
    pub fn from_bytes(sk_bytes: &[u8]) -> Result<Self> {
        if sk_bytes.len() != sizes::HYBRID_SIGN_SECRET_EXPORT {
            return Err(CryptoError::InvalidKeySize {
                expected: sizes::HYBRID_SIGN_SECRET_EXPORT,
                actual: sk_bytes.len(),
            });
        }
        if &sk_bytes[..SECRET_EXPORT_MAGIC.len()] != SECRET_EXPORT_MAGIC
            || sk_bytes[SECRET_EXPORT_MAGIC.len()] != SECRET_EXPORT_VERSION
        {
            return Err(CryptoError::InvalidKeyFormat);
        }

        let pk_start = SECRET_EXPORT_HEADER_LEN;
        let pk_end = pk_start + sizes::DILITHIUM3_PUBLIC;
        let sk_end = pk_end + sizes::DILITHIUM3_PRIVATE;
        let dilithium_pk = &sk_bytes[pk_start..pk_end];
        let dilithium_sk = &sk_bytes[pk_end..sk_end];
        let ed25519_sk = &sk_bytes[sk_end..];

        // Validate borrowed input before allocating owned secret buffers.
        validate_dilithium_keypair(dilithium_pk, dilithium_sk)?;
        SigningKey::try_from(ed25519_sk).map_err(|_| CryptoError::InvalidKeyFormat)?;

        Ok(Self {
            dilithium_pk: dilithium_pk.to_vec(),
            dilithium_sk: dilithium_sk.to_vec(),
            ed25519_sk: ed25519_sk.to_vec(),
        })
    }
}

/// Prove the serialized ML-DSA public key corresponds to its secret key.
/// pqcrypto exposes signing and verification, but no safe public-key derivation.
fn validate_dilithium_keypair(public_key: &[u8], secret_key: &[u8]) -> Result<()> {
    let public_key =
        dilithium3::PublicKey::from_bytes(public_key).map_err(|_| CryptoError::InvalidKeyFormat)?;
    let secret_key =
        dilithium3::SecretKey::from_bytes(secret_key).map_err(|_| CryptoError::InvalidKeyFormat)?;
    let probe = b"yzchat/hybrid-sign-key-binding/v1";
    let signature = dilithium3::detached_sign(probe, &secret_key);
    dilithium3::verify_detached_signature(&signature, probe, &public_key)
        .map_err(|_| CryptoError::InvalidKeyFormat)
}

#[cfg(test)]
mod tests {
    use super::HybridSign;

    #[test]
    fn generated_verify_key_contains_matching_ed25519_public_key() {
        let keypair = HybridSign::generate().expect("key generation should succeed");
        let message = b"key binding test";
        let domain = b"yzchat/test/v1";
        let signature = HybridSign::sign(&keypair, message, domain)
            .expect("signing should succeed");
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
