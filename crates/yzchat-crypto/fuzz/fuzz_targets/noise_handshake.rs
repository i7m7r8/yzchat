//! Fuzz target for Noise handshake

#![no_main]

use libfuzzer_sys::fuzz_target;
use yzchat_crypto::noise::NoiseHandshakeState;
use yzchat_crypto::sizes;

fuzz_target!(|data: &[u8]| {
    if data.len() < sizes::X25519_PRIVATE {
        return;
    }

    let static_sk: [u8; sizes::X25519_PRIVATE] =
        data[..sizes::X25519_PRIVATE].try_into().unwrap();
    let rest = &data[sizes::X25519_PRIVATE..];

    // Initiator: write the first handshake message, then feed the fuzz
    // input back as the responder's reply.
    if let Ok(mut initiator) = NoiseHandshakeState::new_initiator(&static_sk, &static_sk) {
        let _ = initiator.write_message(rest);
        let _ = initiator.read_message(rest);
    }

    // Responder: feed the fuzz input as the initiator's first message.
    if let Ok(mut responder) = NoiseHandshakeState::new_responder(&static_sk) {
        let _ = responder.read_message(rest);
        let _ = responder.write_message(rest);
    }
});
