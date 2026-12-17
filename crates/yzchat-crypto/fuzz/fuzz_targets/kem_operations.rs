//! Fuzz target for KEM operations

#![no_main]

use libfuzzer_sys::fuzz_target;
use yzchat_crypto::{hybrid_kem::HybridKem, sizes};

fuzz_target!(|data: &[u8]| {
    if data.len() < sizes::HYBRID_KEM_PUBLIC {
        return;
    }
    
    let pk_bytes = &data[..sizes::HYBRID_KEM_PUBLIC];
    let pk = match HybridKem::public_key_from_bytes(pk_bytes) {
        Ok(pk) => pk,
        Err(_) => return,
    };
    
    // Test encapsulation
    let _ = HybridKem::encapsulate(&pk);
    
    // Test decapsulation with generated keypair
    if let Ok(keypair) = HybridKem::generate() {
        let sk = keypair.secret_key();
        if let Ok((ct, _)) = HybridKem::encapsulate(&pk) {
            let _ = HybridKem::decapsulate(&sk, &ct);
        }
    }
});
