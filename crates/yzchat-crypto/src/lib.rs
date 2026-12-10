//! yzchat-crypto: Hybrid Post-Quantum + Classical Cryptography
//!
//! Implements NIST-standardized hybrid key exchange (ML-KEM-768 + X25519)
//! and hybrid signatures (ML-DSA-65 + Ed25519) for quantum-resistant E2EE.

#![forbid(unsafe_code)]
#![allow(missing_docs)]

pub mod error;
pub mod hybrid_kem;
pub mod hybrid_sign;
pub mod noise;
pub mod ratchet;
pub mod ratchet_proptest;
pub mod types;

pub use error::{CryptoError, Result};
pub use hybrid_kem::{
    HybridKem, HybridKemCiphertext, HybridKemKeypair, HybridKemPublicKey,
    HybridKemSecretKey, HybridKemSharedSecret,
};
pub use hybrid_sign::{HybridSign, HybridSignKeypair, HybridSignature, HybridVerifyKey};
pub use noise::{NoiseHandshakeState, NoiseSession, NoiseTransport};
pub use ratchet::{DoubleRatchet, RatchetState};
pub use types::*;

/// Protocol version for crypto negotiation
pub const PROTOCOL_VERSION: u8 = 1;

/// Domain separation tags
pub mod domain {
    pub const KEY_EXCHANGE: &[u8] = b"yzchat/key-exchange/v1";
    pub const MESSAGE_ENCRYPTION: &[u8] = b"yzchat/message-encryption/v1";
    pub const FILE_ENCRYPTION: &[u8] = b"yzchat/file-encryption/v1";
    pub const CALL_SIGNALING: &[u8] = b"yzchat/call-signaling/v1";
    pub const IDENTITY_BINDING: &[u8] = b"yzchat/identity-binding/v1";
    pub const GROUP_HANDSHAKE: &[u8] = b"yzchat/group-handshake/v1";
}

/// Key sizes
pub mod sizes {
    pub const X25519_PUBLIC: usize = 32;
    pub const X25519_PRIVATE: usize = 32;
    pub const X25519_SHARED: usize = 32;
    pub const ED25519_PUBLIC: usize = 32;
    pub const ED25519_PRIVATE: usize = 64;
    /// Seed representation used by `ed25519-dalek::SigningKey`.
    pub const ED25519_SEED: usize = 32;
    pub const ED25519_SIGNATURE: usize = 64;
    pub const KYBER768_PUBLIC: usize = 1184;
    pub const KYBER768_PRIVATE: usize = 2400;
    pub const KYBER768_CIPHERTEXT: usize = 1088;
    pub const KYBER768_SHARED: usize = 32;
    pub const DILITHIUM3_PUBLIC: usize = 1952;
    /// Serialized secret-key length used by pqcrypto-dilithium 0.5's Dilithium3 format.
    /// Keep this fixed for the v1 export format; older Dilithium3 encodings used 4000 bytes.
    pub const DILITHIUM3_PRIVATE: usize = 4032;
    // Fail the build if the dependency's representation changes; that needs a deliberate
    // export-version/compatibility decision rather than silently changing the v1 byte layout.
    const _: () = assert!(DILITHIUM3_PRIVATE == pqcrypto_dilithium::dilithium3::secret_key_bytes());
    pub const DILITHIUM3_SIGNATURE: usize = 3309;
    pub const HYBRID_KEM_PUBLIC: usize = KYBER768_PUBLIC + X25519_PUBLIC;
    pub const HYBRID_KEM_PRIVATE: usize = KYBER768_PRIVATE + X25519_PRIVATE;
    pub const HYBRID_KEM_CIPHERTEXT: usize = KYBER768_CIPHERTEXT + X25519_PUBLIC;
    pub const HYBRID_SIGN_PUBLIC: usize = DILITHIUM3_PUBLIC + ED25519_PUBLIC;
    /// Private material stored by the hybrid signing keypair (ML-DSA secret + Ed25519 seed).
    pub const HYBRID_SIGN_PRIVATE: usize = DILITHIUM3_PRIVATE + ED25519_SEED;
    /// Versioned export length: magic/version, ML-DSA public key, and both secrets.
    pub const HYBRID_SIGN_SECRET_EXPORT: usize = 5 + DILITHIUM3_PUBLIC + HYBRID_SIGN_PRIVATE;
    pub const HYBRID_SIGNATURE: usize = DILITHIUM3_SIGNATURE + ED25519_SIGNATURE;
    pub const CHACHA20POLY1305_KEY: usize = 32;
    pub const CHACHA20POLY1305_NONCE: usize = 12;
    pub const CHACHA20POLY1305_TAG: usize = 16;
    pub const AES256GCM_KEY: usize = 32;
    pub const AES256GCM_NONCE: usize = 12;
    pub const AES256GCM_TAG: usize = 16;
}

/// Generate secure random bytes using the OS RNG.
pub fn random_bytes(buf: &mut [u8]) {
    use rand::RngCore;
    rand::rngs::OsRng.fill_bytes(buf);
}

/// Constant-time equality check.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.ct_eq(b).into()
}
