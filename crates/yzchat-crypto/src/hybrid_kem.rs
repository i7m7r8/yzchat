//! Hybrid KEM: ML-KEM-768 + X25519 (NIST SP 800-208 compliant)
//!
//! Combines classical X25519 ECDH with ML-KEM-768 for quantum resistance.
//! The shared secret is HKDF(ML-KEM-SS || X25519-SS, salt, info).
//!
//! ML-KEM is `RustCrypto`'s `ml-kem` crate (FIPS 203). The stored
//! ML-KEM secret is the 64-byte seed, not the expanded 2400-byte
//! decapsulation key the previous `pqcrypto-mlkem` implementation
//! stored; public keys (1184 B) and ciphertexts (1088 B) are the
//! standard FIPS 203 encodings and unchanged.

use crate::{domain, sizes, CryptoError, Result};
use hkdf::Hkdf;
use ml_kem::{
    kem::{Decapsulate, Encapsulate, Kem, KeyExport},
    ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey},
    MlKem768,
};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fmt;
use x25519_dalek::{
    EphemeralSecret, PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret,
};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Hybrid KEM keypair (ML-KEM-768 || X25519) - stored as raw bytes.
#[derive(Clone, Serialize, Deserialize)]
pub struct HybridKemKeypair {
    pub mlkem_pk: Vec<u8>,
    pub mlkem_sk: Vec<u8>,
    pub x25519_pk: Vec<u8>,
    pub x25519_sk: Vec<u8>,
}

impl fmt::Debug for HybridKemKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridKemKeypair")
            .field("mlkem_pk", &format_args!("{} bytes", self.mlkem_pk.len()))
            .field("x25519_pk", &format_args!("{} bytes", self.x25519_pk.len()))
            .finish_non_exhaustive()
    }
}

/// Hybrid KEM ciphertext (ML-KEM-CT || X25519-ephemeral-PK)
#[derive(Clone, Serialize, Deserialize)]
pub struct HybridKemCiphertext {
    pub mlkem_ct: Vec<u8>,
    pub x25519_ephemeral_pk: Vec<u8>,
}

impl fmt::Debug for HybridKemCiphertext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridKemCiphertext")
            .field("mlkem_ct", &format_args!("{} bytes", self.mlkem_ct.len()))
            .field(
                "x25519_ephemeral_pk",
                &format_args!("{} bytes", self.x25519_ephemeral_pk.len()),
            )
            .finish_non_exhaustive()
    }
}

/// Hybrid KEM shared secret (32 bytes)
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct HybridKemSharedSecret(pub [u8; sizes::CHACHA20POLY1305_KEY]);

impl fmt::Debug for HybridKemSharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridKemSharedSecret")
            .field("len", &self.0.len())
            .finish_non_exhaustive()
    }
}

impl AsRef<[u8]> for HybridKemSharedSecret {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Hybrid KEM public key component (for encapsulation)
#[derive(Clone, Serialize, Deserialize)]
pub struct HybridKemPublicKey {
    pub mlkem_pk: Vec<u8>,
    pub x25519_pk: Vec<u8>,
}

impl fmt::Debug for HybridKemPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridKemPublicKey")
            .field("mlkem_pk", &format_args!("{} bytes", self.mlkem_pk.len()))
            .field("x25519_pk", &format_args!("{} bytes", self.x25519_pk.len()))
            .finish_non_exhaustive()
    }
}

impl PartialEq for HybridKemPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.mlkem_pk == other.mlkem_pk && self.x25519_pk == other.x25519_pk
    }
}

impl Eq for HybridKemPublicKey {}

/// Hybrid KEM secret key component (for decapsulation)
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct HybridKemSecretKey {
    pub mlkem_sk: Vec<u8>,
    pub x25519_sk: Vec<u8>,
}

/// Hybrid KEM operations
pub struct HybridKem;

impl HybridKem {
    /// Generate a new hybrid keypair.
    ///
    /// # Errors
    /// Currently infallible; returns `Result` for API stability if
    /// key generation gains a failure mode.
    pub fn generate() -> Result<HybridKemKeypair> {
        // ML-KEM-768 keypair (OS RNG via the `getrandom` feature);
        // the secret is stored as its 64-byte seed.
        let (kem_secret, kem_public) = MlKem768::generate_keypair();

        // X25519 keypair (OS RNG via getrandom)
        let dh_secret = X25519StaticSecret::random();
        let dh_public = X25519PublicKey::from(&dh_secret);

        Ok(HybridKemKeypair {
            mlkem_pk: kem_public.to_bytes().to_vec(),
            mlkem_sk: kem_secret.to_bytes().to_vec(),
            x25519_pk: dh_public.to_bytes().to_vec(),
            x25519_sk: dh_secret.to_bytes().to_vec(),
        })
    }

    /// Encapsulate to a recipient's public key, producing ciphertext and shared secret.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidKeyFormat`] if the public key
    /// bytes do not parse, or a crypto error if secret combination
    /// fails.
    pub fn encapsulate(
        pk: &HybridKemPublicKey,
    ) -> Result<(HybridKemCiphertext, HybridKemSharedSecret)> {
        // Reconstruct ML-KEM public key from bytes. `EncapsulationKey::new`
        // performs the FIPS 203 encapsulation-key input check (modulus
        // check), rejecting non-canonical encodings.
        let kem_public_bytes: [u8; sizes::MLKEM768_PUBLIC] = pk
            .mlkem_pk
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyFormat)?;
        let kem_public = EncapsulationKey::new(&kem_public_bytes.into())
            .map_err(|_| CryptoError::InvalidKeyFormat)?;
        let x25519_arr: [u8; 32] = pk
            .x25519_pk
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyFormat)?;
        let dh_public = X25519PublicKey::from(x25519_arr);

        // ML-KEM encapsulation (OS RNG via the `getrandom` feature)
        let (kem_ciphertext, kem_shared) = kem_public.encapsulate();

        // X25519 ephemeral key generation + DH
        let eph_secret = EphemeralSecret::random();
        let eph_public = X25519PublicKey::from(&eph_secret);
        let dh_shared = eph_secret.diffie_hellman(&dh_public);

        // Combine shared secrets via HKDF
        let combined_ss = Self::combine_shared_secrets(
            kem_shared.as_slice(),
            dh_shared.as_bytes(),
            domain::KEY_EXCHANGE,
        )?;

        Ok((
            HybridKemCiphertext {
                mlkem_ct: kem_ciphertext.to_vec(),
                x25519_ephemeral_pk: eph_public.to_bytes().to_vec(),
            },
            combined_ss,
        ))
    }

    /// Decapsulate using private key, recovering shared secret.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidKeyFormat`] or
    /// [`CryptoError::InvalidCiphertextFormat`] if the key or
    /// ciphertext bytes do not parse, or a crypto error if secret
    /// combination fails.
    pub fn decapsulate(
        sk: &HybridKemSecretKey,
        ct: &HybridKemCiphertext,
    ) -> Result<HybridKemSharedSecret> {
        // Reconstruct keys from bytes: the ML-KEM secret is the
        // 64-byte seed, expanded back into the decapsulation key.
        let kem_seed: [u8; sizes::MLKEM768_PRIVATE] = sk
            .mlkem_sk
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyFormat)?;
        let kem_secret = DecapsulationKey::from_seed(kem_seed.into());
        let kem_ciphertext: Ciphertext = ct
            .mlkem_ct
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidCiphertextFormat)?;
        let x25519_arr: [u8; 32] = sk
            .x25519_sk
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidKeyFormat)?;
        let dh_secret = X25519StaticSecret::from(x25519_arr);
        let x25519_arr: [u8; 32] = ct
            .x25519_ephemeral_pk
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidCiphertextFormat)?;
        let eph_public = X25519PublicKey::from(x25519_arr);

        // ML-KEM decapsulation. FIPS 203 decapsulation never fails:
        // a wrong key or tampered ciphertext yields an implicit-
        // rejection secret that simply will not match the sender's.
        let kem_shared = kem_secret.decapsulate(&kem_ciphertext);

        // X25519 DH
        let dh_shared = dh_secret.diffie_hellman(&eph_public);

        // Combine
        Self::combine_shared_secrets(
            kem_shared.as_slice(),
            dh_shared.as_bytes(),
            domain::KEY_EXCHANGE,
        )
    }

    /// Combine two shared secrets using HKDF-SHA256
    fn combine_shared_secrets(
        mlkem_ss: &[u8],
        x25519_ss: &[u8],
        domain: &[u8],
    ) -> Result<HybridKemSharedSecret> {
        let mut combined = Vec::with_capacity(mlkem_ss.len() + x25519_ss.len());
        combined.extend_from_slice(mlkem_ss);
        combined.extend_from_slice(x25519_ss);

        let hkdf = Hkdf::<Sha256>::new(Some(domain), &combined);
        let mut okm = [0u8; sizes::CHACHA20POLY1305_KEY];
        hkdf.expand(b"yzchat-hybrid-kem-v1", &mut okm)
            .map_err(|_| CryptoError::Other(anyhow::anyhow!("hkdf expand failed")))?;

        Ok(HybridKemSharedSecret(okm))
    }

    /// Serialize public key to bytes (ML-KEM || X25519)
    #[must_use]
    pub fn public_key_to_bytes(pk: &HybridKemPublicKey) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(sizes::HYBRID_KEM_PUBLIC);
        bytes.extend_from_slice(&pk.mlkem_pk);
        bytes.extend_from_slice(&pk.x25519_pk);
        bytes
    }

    /// Deserialize public key from bytes
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidKeySize`] if `bytes` is not
    /// exactly the serialized public key length.
    pub fn public_key_from_bytes(bytes: &[u8]) -> Result<HybridKemPublicKey> {
        if bytes.len() != sizes::HYBRID_KEM_PUBLIC {
            return Err(CryptoError::InvalidKeySize {
                expected: sizes::HYBRID_KEM_PUBLIC,
                actual: bytes.len(),
            });
        }
        Ok(HybridKemPublicKey {
            mlkem_pk: bytes[..sizes::MLKEM768_PUBLIC].to_vec(),
            x25519_pk: bytes[sizes::MLKEM768_PUBLIC..].to_vec(),
        })
    }

    /// Serialize secret key to bytes
    #[must_use]
    pub fn secret_key_to_bytes(sk: &HybridKemSecretKey) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(sizes::HYBRID_KEM_PRIVATE);
        bytes.extend_from_slice(&sk.mlkem_sk);
        bytes.extend_from_slice(&sk.x25519_sk);
        bytes
    }

    /// Deserialize secret key from bytes
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidKeySize`] if `bytes` is not
    /// exactly the serialized secret key length.
    pub fn secret_key_from_bytes(bytes: &[u8]) -> Result<HybridKemSecretKey> {
        if bytes.len() != sizes::HYBRID_KEM_PRIVATE {
            return Err(CryptoError::InvalidKeySize {
                expected: sizes::HYBRID_KEM_PRIVATE,
                actual: bytes.len(),
            });
        }
        Ok(HybridKemSecretKey {
            mlkem_sk: bytes[..sizes::MLKEM768_PRIVATE].to_vec(),
            x25519_sk: bytes[sizes::MLKEM768_PRIVATE..].to_vec(),
        })
    }

    /// Serialize ciphertext to bytes
    #[must_use]
    pub fn ciphertext_to_bytes(ct: &HybridKemCiphertext) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(sizes::HYBRID_KEM_CIPHERTEXT);
        bytes.extend_from_slice(&ct.mlkem_ct);
        bytes.extend_from_slice(&ct.x25519_ephemeral_pk);
        bytes
    }

    /// Deserialize ciphertext from bytes
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidKeySize`] if `bytes` is not
    /// exactly the serialized ciphertext length.
    pub fn ciphertext_from_bytes(bytes: &[u8]) -> Result<HybridKemCiphertext> {
        if bytes.len() != sizes::HYBRID_KEM_CIPHERTEXT {
            return Err(CryptoError::InvalidCiphertextSize {
                expected: sizes::HYBRID_KEM_CIPHERTEXT,
                actual: bytes.len(),
            });
        }
        Ok(HybridKemCiphertext {
            mlkem_ct: bytes[..sizes::MLKEM768_CIPHERTEXT].to_vec(),
            x25519_ephemeral_pk: bytes[sizes::MLKEM768_CIPHERTEXT..].to_vec(),
        })
    }
}

impl HybridKemKeypair {
    /// Get public key for encapsulation
    #[must_use]
    pub fn public_key(&self) -> HybridKemPublicKey {
        HybridKemPublicKey {
            mlkem_pk: self.mlkem_pk.clone(),
            x25519_pk: self.x25519_pk.clone(),
        }
    }

    /// Get secret key for decapsulation
    #[must_use]
    pub fn secret_key(&self) -> HybridKemSecretKey {
        HybridKemSecretKey {
            mlkem_sk: self.mlkem_sk.clone(),
            x25519_sk: self.x25519_sk.clone(),
        }
    }

    /// Export public key as bytes
    #[must_use]
    pub fn public_key_bytes(&self) -> Vec<u8> {
        HybridKem::public_key_to_bytes(&self.public_key())
    }

    /// Export secret key as bytes (sensitive!)
    #[must_use]
    pub fn secret_key_bytes(&self) -> Vec<u8> {
        HybridKem::secret_key_to_bytes(&self.secret_key())
    }

    /// Import from bytes
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidKeySize`] if either input has
    /// the wrong length.
    pub fn from_bytes(pk_bytes: &[u8], sk_bytes: &[u8]) -> Result<Self> {
        let pk = HybridKem::public_key_from_bytes(pk_bytes)?;
        let sk = HybridKem::secret_key_from_bytes(sk_bytes)?;

        // `sk` implements Drop (ZeroizeOnDrop), so clone its fields rather
        // than moving them out.
        Ok(Self {
            mlkem_pk: pk.mlkem_pk,
            mlkem_sk: sk.mlkem_sk.clone(),
            x25519_pk: pk.x25519_pk,
            x25519_sk: sk.x25519_sk.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::HybridKem;
    use crate::sizes;

    #[test]
    fn encapsulate_decapsulate_roundtrip() {
        let keypair = HybridKem::generate().expect("key generation should succeed");
        assert_eq!(keypair.mlkem_pk.len(), sizes::MLKEM768_PUBLIC);
        assert_eq!(keypair.mlkem_sk.len(), sizes::MLKEM768_PRIVATE);

        let (ciphertext, sender_secret) =
            HybridKem::encapsulate(&keypair.public_key()).expect("encapsulation should succeed");
        assert_eq!(ciphertext.mlkem_ct.len(), sizes::MLKEM768_CIPHERTEXT);

        let receiver_secret = HybridKem::decapsulate(&keypair.secret_key(), &ciphertext)
            .expect("decapsulation should succeed");
        assert_eq!(sender_secret.as_ref(), receiver_secret.as_ref());
    }

    #[test]
    fn wrong_key_decapsulation_yields_different_secret() {
        let keypair = HybridKem::generate().expect("key generation should succeed");
        let other = HybridKem::generate().expect("key generation should succeed");
        let (ciphertext, sender_secret) =
            HybridKem::encapsulate(&keypair.public_key()).expect("encapsulation should succeed");

        // Implicit rejection: no error, but a different secret.
        let wrong_secret = HybridKem::decapsulate(&other.secret_key(), &ciphertext)
            .expect("decapsulation is infallible under FIPS 203");
        assert_ne!(sender_secret.as_ref(), wrong_secret.as_ref());
    }

    #[test]
    fn tampered_ciphertext_yields_different_secret() {
        let keypair = HybridKem::generate().expect("key generation should succeed");
        let (mut ciphertext, sender_secret) =
            HybridKem::encapsulate(&keypair.public_key()).expect("encapsulation should succeed");
        ciphertext.mlkem_ct[0] ^= 0x01;

        let tampered_secret = HybridKem::decapsulate(&keypair.secret_key(), &ciphertext)
            .expect("decapsulation is infallible under FIPS 203");
        assert_ne!(sender_secret.as_ref(), tampered_secret.as_ref());
    }

    #[test]
    fn noncanonical_public_key_rejected() {
        // All-0xFF is not a canonical FIPS 203 encapsulation key
        // (12-bit coefficients must be < q); the input check that
        // pqcrypto-mlkem lacked (RUSTSEC-2026-0585) must reject it.
        let pk = super::HybridKemPublicKey {
            mlkem_pk: vec![0xFF; sizes::MLKEM768_PUBLIC],
            x25519_pk: vec![0u8; sizes::X25519_PUBLIC],
        };
        assert!(HybridKem::encapsulate(&pk).is_err());
    }

    #[test]
    fn keypair_bytes_roundtrip() {
        let keypair = HybridKem::generate().expect("key generation should succeed");
        let restored = super::HybridKemKeypair::from_bytes(
            &keypair.public_key_bytes(),
            &keypair.secret_key_bytes(),
        )
        .expect("keypair should round-trip through bytes");

        let (ciphertext, sender_secret) =
            HybridKem::encapsulate(&restored.public_key()).expect("encapsulation should succeed");
        let receiver_secret = HybridKem::decapsulate(&restored.secret_key(), &ciphertext)
            .expect("decapsulation should succeed");
        assert_eq!(sender_secret.as_ref(), receiver_secret.as_ref());
    }
}
