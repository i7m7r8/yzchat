//! Fuzz target for Noise handshake

#![no_main]

use libfuzzer_sys::fuzz_target;
use yzchat_crypto::noise::{NoiseHandshakeState, NoiseHandshakeRole, Result};
use yzchat_crypto::sizes;

fuzz_target!(|data: &[u8]| {
    if data.len() < sizes::X25519_PRIVATE {
        return;
    }
    
    let static_sk: [u8; sizes::X25519_PRIVATE] = data[..sizes::X25519_PRIVATE].try_into().unwrap();
    
    // Test initiator
    let _ = NoiseHandshakeState::new(&static_sk, NoiseHandshakeRole::Initiator);
    
    // Test responder
    let _ = NoiseHandshakeState::new(&static_sk, NoiseHandshakeRole::Responder);
});
