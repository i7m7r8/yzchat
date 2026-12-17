//! Fuzz target for RatchetMessage parsing

#![no_main]

use libfuzzer_sys::fuzz_target;
use yzchat_crypto::ratchet::RatchetMessage;
use yzchat_crypto::sizes;

fuzz_target!(|data: &[u8]| {
    // Try to deserialize as JSON (our wire format)
    if let Ok(msg) = serde_json::from_slice::<RatchetMessage>(data) {
        // Validate sizes
        if msg.ciphertext.len() < sizes::CHACHA20POLY1305_NONCE + sizes::CHACHA20POLY1305_TAG {
            return;
        }
        if msg.header.message_number == u32::MAX {
            return;
        }
        // Header validation
        if msg.header.dh_public.mlkem_pk.len() != sizes::MLKEM768_PUBLIC
            || msg.header.dh_public.x25519_pk.len() != sizes::X25519_PUBLIC
        {
            return;
        }
        if let Some(ct) = &msg.header.kem_ciphertext {
            if ct.mlkem_ct.len() != sizes::MLKEM768_CIPHERTEXT
                || ct.x25519_ephemeral_pk.len() != sizes::X25519_PUBLIC
            {
                return;
            }
        }
    }
});
