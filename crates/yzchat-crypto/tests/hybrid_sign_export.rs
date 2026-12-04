use yzchat_crypto::{sizes, CryptoError, HybridSign, HybridSignKeypair};

#[test]
fn versioned_secret_export_round_trips_and_verifies() {
    let keypair = HybridSign::generate().expect("key generation should succeed");
    assert_eq!(keypair.dilithium_sk.len(), 4032);
    assert_eq!(keypair.dilithium_sk.len(), sizes::DILITHIUM3_PRIVATE);
    let encoded = keypair.secret_key_bytes().expect("valid key exports");
    assert_eq!(encoded.len(), sizes::HYBRID_SIGN_SECRET_EXPORT);

    let restored = HybridSignKeypair::from_bytes(&encoded).expect("export imports");
    assert_eq!(restored.verify_key_bytes(), keypair.verify_key_bytes());
    let message = b"round trip";
    let signature = HybridSign::sign(&restored, message, b"yzchat/test/v1")
        .expect("restored key signs");
    HybridSign::verify(
        &keypair.verify_key(),
        message,
        &signature,
        b"yzchat/test/v1",
    )
    .expect("restored key matches original public key");
}

#[test]
fn secret_import_rejects_bad_magic_and_unknown_version() {
    let encoded = HybridSign::generate()
        .expect("key generation should succeed")
        .secret_key_bytes()
        .expect("valid key exports");

    let mut bad_magic = encoded.clone();
    bad_magic[0] ^= 1;
    assert!(matches!(
        HybridSignKeypair::from_bytes(&bad_magic),
        Err(CryptoError::InvalidKeyFormat)
    ));

    let mut unknown_version = encoded;
    unknown_version[4] = 2;
    assert!(matches!(
        HybridSignKeypair::from_bytes(&unknown_version),
        Err(CryptoError::InvalidKeyFormat)
    ));
}

#[test]
fn secret_import_rejects_mismatched_dilithium_public_and_secret_keys() {
    let mut encoded = HybridSign::generate()
        .expect("key generation should succeed")
        .secret_key_bytes()
        .expect("valid key exports");
    encoded[5] ^= 1; // first byte of the serialized public key

    assert!(matches!(
        HybridSignKeypair::from_bytes(&encoded),
        Err(CryptoError::InvalidKeyFormat)
    ));
}

#[test]
fn secret_export_rejects_inconsistent_public_and_secret_keys() {
    let mut keypair = HybridSign::generate().expect("key generation should succeed");
    keypair.dilithium_pk[0] ^= 1;
    assert!(matches!(
        keypair.secret_key_bytes(),
        Err(CryptoError::InvalidKeyFormat)
    ));
}

#[test]
fn signing_rejects_inconsistent_dilithium_public_and_secret_keys() {
    let mut keypair = HybridSign::generate().expect("key generation should succeed");
    keypair.dilithium_pk[0] ^= 1;

    assert!(matches!(
        HybridSign::sign(&keypair, b"message", b"yzchat/test/v1"),
        Err(CryptoError::InvalidKeyFormat)
    ));
}
