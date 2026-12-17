//! Hybrid Signatures: ML-DSA-65 + Ed25519
//!
//! Both signatures must verify for acceptance. Provides defense-in-depth:
//! if either classical or PQ scheme breaks, the other still holds.
//!
//! ML-DSA is `RustCrypto`'s `ml-dsa` crate (FIPS 204). The stored
//! ML-DSA secret is the 32-byte seed, not the expanded 4032-byte
//! secret key the previous `pqcrypto-mldsa` implementation stored;
//! public keys (1952 B) and signatures (3309 B) are the standard
//! FIPS 204 encodings and unchanged. Domain separation: the
//! caller's domain tag is passed as the FIPS 204 context string
//! (`ctx`, at most 255 bytes) for ML-DSA, and folded into the
//! BLAKE3 pre-hash for Ed25519, which has no context parameter.

use crate::{sizes, CryptoError, Result};
use blake3::Hasher;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use ml_dsa::{
    Generate, KeyExport, Keypair, MlDsa65, Signature as MlDsaSignature,
    SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey,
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
        // ML-DSA-65 keypair (OS RNG); the secret is stored as its
        // 32-byte seed.
        let sig_secret = MlDsaSigningKey::<MlDsa65>::generate();
        let sig_public = sig_secret.verifying_key();

        // Ed25519 keypair from OS randomness
        let mut ed25519_seed = [0u8; sizes::ED25519_PRIVATE]; // 32-byte seed
        rand::rngs::OsRng.fill_bytes(&mut ed25519_seed);
        let ed25519_sk = SigningKey::from_bytes(&ed25519_seed);

        Ok(HybridSignKeypair {
            mldsa_pk: sig_public.to_bytes().to_vec(),
            mldsa_sk: sig_secret.to_bytes().to_vec(),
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
        if domain_tag.len() > 255 {
            return Err(CryptoError::Other(anyhow::anyhow!(
                "domain tag exceeds the 255-byte FIPS 204 context limit"
            )));
        }
        // Reconstruct keys from bytes: the ML-DSA secret is the
        // 32-byte seed, expanded back into the signing key.
        let mldsa_seed: [u8; sizes::MLDSA65_PRIVATE] = sk
            .mldsa_sk
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyFormat)?;
        let mldsa_sk = MlDsaSigningKey::<MlDsa65>::from_seed(&mldsa_seed.into());
        let ed25519_sk =
            SigningKey::try_from(&sk.ed25519_sk[..]).map_err(|_| CryptoError::InvalidKeyFormat)?;

        // Ed25519 has no context parameter, so its domain separation
        // stays in the pre-hash; ML-DSA takes the domain tag as the
        // FIPS 204 context string and signs the message directly.
        let ed25519_msg = Self::domain_separated_hash(message, domain_tag, b"ed25519");

        // ML-DSA-65 signature, hedged (randomized) variant with OS
        // randomness, as FIPS 204 recommends.
        let mut rng = getrandom::SysRng;
        let mldsa_sig = mldsa_sk
            .expanded_key()
            .sign_randomized(message, domain_tag, &mut rng)
            .map_err(|_| CryptoError::Other(anyhow::anyhow!("ML-DSA-65 signing failed")))?;

        // Ed25519 signature (infallible via Signer trait)
        let ed25519_sig = ed25519_sk.sign(&ed25519_msg);

        Ok(HybridSignature {
            mldsa_sig: mldsa_sig.encode().to_vec(),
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
        if domain_tag.len() > 255 {
            return Err(CryptoError::Other(anyhow::anyhow!(
                "domain tag exceeds the 255-byte FIPS 204 context limit"
            )));
        }
        // Reconstruct keys from bytes
        let mldsa_pk_bytes: [u8; sizes::MLDSA65_PUBLIC] = vk
            .mldsa_pk
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyFormat)?;
        let mldsa_pk = MlDsaVerifyingKey::<MlDsa65>::decode(&mldsa_pk_bytes.into());
        let ed25519_pk = VerifyingKey::try_from(&vk.ed25519_pk[..])
            .map_err(|_| CryptoError::InvalidKeyFormat)?;

        let ed25519_msg = Self::domain_separated_hash(message, domain_tag, b"ed25519");

        let mldsa_sig = MlDsaSignature::<MlDsa65>::try_from(sig.mldsa_sig.as_slice())
            .map_err(|_| CryptoError::InvalidSignatureFormat)?;
        let ed25519_sig = Signature::from_slice(&sig.ed25519_sig)
            .map_err(|_| CryptoError::InvalidSignatureFormat)?;

        // Verify ML-DSA-65 under the same context string. The
        // ml-dsa verifier rejects non-conforming signatures (the
        // check pqcrypto-mldsa's avx2 path lacked, RUSTSEC-2026-0586).
        if !mldsa_pk.verify_with_context(message, domain_tag, &mldsa_sig) {
            return Err(CryptoError::SignatureVerificationFailed("ML-DSA-65".into()));
        }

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
    /// [`Self::secret_key_bytes`] (ML-DSA seed || Ed25519 seed). The
    /// public key is cross-checked against the one derived from the
    /// ML-DSA seed, so a mismatched pair is rejected instead of
    /// producing a keypair that can never verify its own signatures.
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
        // Validate keys can be reconstructed and that the supplied
        // ML-DSA public key matches the seed.
        let mldsa_seed: [u8; sizes::MLDSA65_PRIVATE] = sk_bytes[..sizes::MLDSA65_PRIVATE]
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyFormat)?;
        let mldsa_sk = MlDsaSigningKey::<MlDsa65>::from_seed(&mldsa_seed.into());
        if mldsa_sk.verifying_key().to_bytes().as_slice() != pk_bytes {
            return Err(CryptoError::InvalidKeyFormat);
        }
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
    fn tampered_signature_rejected() {
        let keypair = HybridSign::generate().expect("key generation should succeed");
        let message = b"tamper test";
        let domain = b"yzchat/test/v1";
        let mut signature =
            HybridSign::sign(&keypair, message, domain).expect("signing should succeed");
        signature.mldsa_sig[100] ^= 0x01;
        assert!(
            HybridSign::verify(&keypair.verify_key(), message, &signature, domain).is_err(),
            "tampered ML-DSA signature must not verify"
        );

        let mut signature =
            HybridSign::sign(&keypair, message, domain).expect("signing should succeed");
        signature.ed25519_sig[0] ^= 0x01;
        assert!(
            HybridSign::verify(&keypair.verify_key(), message, &signature, domain).is_err(),
            "tampered Ed25519 signature must not verify"
        );
    }

    #[test]
    fn wrong_domain_and_wrong_key_rejected() {
        let keypair = HybridSign::generate().expect("key generation should succeed");
        let other = HybridSign::generate().expect("key generation should succeed");
        let signature =
            HybridSign::sign(&keypair, b"message", b"yzchat/test/v1").expect("signing succeeds");
        assert!(
            HybridSign::verify(
                &keypair.verify_key(),
                b"message",
                &signature,
                b"yzchat/other/v1"
            )
            .is_err(),
            "signature must not verify under a different domain tag"
        );
        assert!(
            HybridSign::verify(
                &other.verify_key(),
                b"message",
                &signature,
                b"yzchat/test/v1"
            )
            .is_err(),
            "signature must not verify under a different key"
        );
    }

    #[test]
    fn oversized_domain_tag_rejected() {
        let keypair = HybridSign::generate().expect("key generation should succeed");
        let domain = vec![b'x'; 256];
        assert!(HybridSign::sign(&keypair, b"message", &domain).is_err());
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
