//! Experimental, display-only identity fingerprints matching the Android v1 prototype.
//!
//! This module computes a candidate fingerprint for a caller to compare out of
//! band. A matching fingerprint is not itself proof of identity, key possession,
//! peer authentication, or a live session. In particular, this API has no
//! trusted/verified result, does not enroll a key, and does not persist anything.
//! The fixed test vector is deterministic test data, not a valid key.
//!
//! v1 hashes the exact canonical hybrid signing public-key bytes
//! (`Dilithium3 public || Ed25519 public`) with the specified domain separator.
//! It checks the encoded length but does not validate key structure. The
//! fingerprint covers only the identity key, not a device, binding scope,
//! Noise key, or session. Identical keys therefore have the same fingerprint
//! across devices and contexts.

use anyhow::{ensure, Result};
use sha2::{Digest, Sha256};

/// Exact v1 raw hybrid public-key length: 1,952 Dilithium3 + 32 Ed25519 bytes.
pub const IDENTITY_PUBLIC_KEY_BYTES: usize = 1_984;
const DOMAIN_SEPARATOR: &[u8] = b"yzchat identity fingerprint v1\0";
const HEX: &[u8; 16] = b"0123456789ABCDEF";

/// Compute the v1 display fingerprint for an untrusted candidate public key.
///
/// The output is uppercase SHA-256 hex grouped into sixteen 4-character
/// chunks. Use it only for explicit out-of-band comparison. Comparing this
/// value does not authenticate the key or mark a contact/session verified.
/// Only the exact raw canonical-length encoding is accepted; the bytes are not
/// otherwise structurally validated.
pub fn candidate_identity_fingerprint(public_key_bytes: &[u8]) -> Result<String> {
    ensure!(
        public_key_bytes.len() == IDENTITY_PUBLIC_KEY_BYTES,
        "identity public key must be exactly {IDENTITY_PUBLIC_KEY_BYTES} bytes"
    );

    let digest = Sha256::new()
        .chain_update(DOMAIN_SEPARATOR)
        .chain_update(public_key_bytes)
        .finalize();

    let mut encoded = [0u8; 64];
    for (index, byte) in digest.iter().enumerate() {
        encoded[index * 2] = HEX[(byte >> 4) as usize];
        encoded[index * 2 + 1] = HEX[(byte & 0x0f) as usize];
    }

    let mut display = String::with_capacity(79);
    for (index, group) in encoded.chunks_exact(4).enumerate() {
        if index != 0 {
            display.push(' ');
        }
        // Every byte comes from the ASCII HEX table above.
        display.push_str(std::str::from_utf8(group).expect("uppercase hex is ASCII"));
    }
    Ok(display)
}

/// Decode the Android prototype's unseparated hexadecimal public-key format.
///
/// Uppercase and lowercase ASCII hex are accepted. Whitespace, separators,
/// non-ASCII characters, and any length other than exactly 3,968 characters
/// are rejected. Returned bytes are not otherwise validated as a key.
pub fn parse_identity_public_key_hex(encoded: &str) -> Result<Vec<u8>> {
    ensure!(
        encoded.len() == IDENTITY_PUBLIC_KEY_BYTES * 2,
        "identity public key hex must be exactly {} characters",
        IDENTITY_PUBLIC_KEY_BYTES * 2
    );

    let mut decoded = Vec::with_capacity(IDENTITY_PUBLIC_KEY_BYTES);
    for pair in encoded.as_bytes().chunks_exact(2) {
        let high = hex_nibble(pair[0]).ok_or_else(|| {
            anyhow::anyhow!("identity public key hex contains a non-hex character")
        })?;
        let low = hex_nibble(pair[1]).ok_or_else(|| {
            anyhow::anyhow!("identity public key hex contains a non-hex character")
        })?;
        decoded.push((high << 4) | low);
    }
    Ok(decoded)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        candidate_identity_fingerprint, parse_identity_public_key_hex, IDENTITY_PUBLIC_KEY_BYTES,
    };

    fn vector_key() -> Vec<u8> {
        (0..IDENTITY_PUBLIC_KEY_BYTES)
            .map(|index| index as u8)
            .collect()
    }

    fn encode_hex(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        let mut encoded = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            encoded.push(HEX[(byte >> 4) as usize] as char);
            encoded.push(HEX[(byte & 0x0f) as usize] as char);
        }
        encoded
    }

    #[test]
    fn matches_android_v1_documented_golden_vector() {
        let key = vector_key();
        assert_eq!(key.len(), 1_984);
        assert_eq!(
            candidate_identity_fingerprint(&key).unwrap(),
            "38A7 7B01 AF46 6C46 5F67 B25C 9B03 BF9A F7AE 8DC5 435C C5A2 58EE 380D BD3C 0B7E"
        );
    }

    #[test]
    fn distinct_candidate_keys_have_distinct_fingerprints() {
        let first = vector_key();
        let mut second = first.clone();
        *second.last_mut().unwrap() ^= 1;
        assert_ne!(
            candidate_identity_fingerprint(&first).unwrap(),
            candidate_identity_fingerprint(&second).unwrap()
        );
    }

    #[test]
    fn a_verified_signature_candidate_uses_exactly_the_issuer_identity_key() {
        use crate::identity_binding::{
            extract_untrusted_identity_candidate, issue_binding, BindingScope, NOISE_IK_CONTEXT,
        };
        use yzchat_crypto::HybridSign;

        let issuer = HybridSign::generate().unwrap();
        let scope = BindingScope::new(NOISE_IK_CONTEXT, "device:test").unwrap();
        let encoded = issue_binding(&issuer, &scope, &[1u8; 32]).unwrap();
        let candidate = extract_untrusted_identity_candidate(&encoded, &scope).unwrap();
        assert_eq!(
            candidate_identity_fingerprint(candidate.identity_public_key_bytes()).unwrap(),
            candidate_identity_fingerprint(&issuer.verify_key_bytes()).unwrap()
        );
    }

    #[test]
    fn fingerprint_rejects_short_and_long_raw_inputs() {
        for length in [IDENTITY_PUBLIC_KEY_BYTES - 1, IDENTITY_PUBLIC_KEY_BYTES + 1] {
            assert!(candidate_identity_fingerprint(&vec![0; length]).is_err());
        }
    }

    #[test]
    fn parses_upper_and_lower_hex_to_same_candidate_bytes() {
        let key = vector_key();
        let upper = encode_hex(&key);
        let lower = upper.to_ascii_lowercase();
        let parsed_upper = parse_identity_public_key_hex(&upper).unwrap();
        let parsed_lower = parse_identity_public_key_hex(&lower).unwrap();

        assert_eq!(parsed_upper, key);
        assert_eq!(parsed_lower, key);
        assert_eq!(
            candidate_identity_fingerprint(&parsed_upper).unwrap(),
            candidate_identity_fingerprint(&parsed_lower).unwrap()
        );
    }

    #[test]
    fn hex_parser_rejects_bad_lengths_and_non_hex_ascii_or_unicode() {
        let valid = encode_hex(&vector_key());
        for malformed in [
            String::new(),
            valid[..valid.len() - 1].to_owned(),
            format!("{valid}0"),
        ] {
            assert!(parse_identity_public_key_hex(&malformed).is_err());
        }

        for invalid_byte in [b'G', b' ', b':', b'\t'] {
            let mut bad_ascii = valid.clone().into_bytes();
            bad_ascii[0] = invalid_byte;
            assert!(
                parse_identity_public_key_hex(std::str::from_utf8(&bad_ascii).unwrap()).is_err()
            );
        }

        // Keep the byte length exact while ensuring a non-ASCII sequence is rejected.
        let mut bad_unicode = valid.into_bytes();
        bad_unicode.splice(0..2, "é".as_bytes().iter().copied());
        let bad_unicode = String::from_utf8(bad_unicode).unwrap();
        assert_eq!(bad_unicode.len(), IDENTITY_PUBLIC_KEY_BYTES * 2);
        assert!(parse_identity_public_key_hex(&bad_unicode).is_err());
    }
}
