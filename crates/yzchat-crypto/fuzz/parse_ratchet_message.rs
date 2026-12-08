//! Fuzz target for RatchetMessage parsing

#![no_main]

use libfuzzer_sys::fuzz_target;
use yzchat_crypto::{ratchet::RatchetMessage, CryptoError};

fuzz_target!(|data: &[u8]| {
    // Try to deserialize as JSON (our wire format)
    if let Ok(msg) = serde_json::from_slice::<RatchetMessage>(data) {
        // Validate sizes
        if msg.ciphertext.len() < 28 { // nonce (12) + tag (16)
            return;
        }
        if msg.header.message_number == u32::MAX {
            return;
        }
        // Header validation
        if msg.header.dh_public.kyber_pk.len() != 1184 ||
           msg.header.dh_public.x25519_pk.len() != 32 {
            return;
        }
    }
});
