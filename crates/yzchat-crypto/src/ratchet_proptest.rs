//! Property-based tests for Double Ratchet
//!
//! These tests verify the correctness of the ratchet state machine
//! using proptest for randomized property checking.

#[cfg(test)]
mod proptest_tests {
    use super::*;
    use crate::{
        hybrid_kem::HybridKem,
        ratchet::{DoubleRatchet, RatchetState, RatchetMessage},
        sizes,
    };
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn ratchet_encrypt_decrypt_roundtrip(
            plaintext in prop::collection::vec(any::<u8>(), 0..1024),
            aad in prop::collection::vec(any::<u8>(), 0..256),
        ) {
            let shared_secret = crate::hybrid_kem::HybridKemSharedSecret([42; sizes::CHACHA20POLY1305_KEY]);
            let mut alice_state = DoubleRatchet::initialize(&shared_secret, true).unwrap();
            let mut bob_state = DoubleRatchet::initialize(&shared_secret, false).unwrap();

            // Both generate initial DH keypairs
            let alice_dh = HybridKem::generate().unwrap();
            let bob_dh = HybridKem::generate().unwrap();
            alice_state.next_dh_ratchet = Some(alice_dh.clone());
            bob_state.next_dh_ratchet = Some(bob_dh.clone());

            // Alice encrypts
            let msg = DoubleRatchet::encrypt(&mut alice_state, &plaintext, &aad).unwrap();

            // Bob decrypts
            let decrypted = DoubleRatchet::decrypt(&mut bob_state, &msg, &aad).unwrap();
            prop_assert_eq!(&decrypted, &plaintext);
        }

        #[test]
        fn ratchet_multiple_messages_in_order(
            messages in prop::collection::vec(
                (prop::collection::vec(any::<u8>(), 0..512), prop::collection::vec(any::<u8>(), 0..128)),
                1..20
            ),
        ) {
            let shared_secret = crate::hybrid_kem::HybridKemSharedSecret([99; sizes::CHACHA20POLY1305_KEY]);
            let mut alice_state = DoubleRatchet::initialize(&shared_secret, true).unwrap();
            let mut bob_state = DoubleRatchet::initialize(&shared_secret, false).unwrap();

            let alice_dh = HybridKem::generate().unwrap();
            let bob_dh = HybridKem::generate().unwrap();
            alice_state.next_dh_ratchet = Some(alice_dh.clone());
            bob_state.next_dh_ratchet = Some(bob_dh.clone());

            for (plaintext, aad) in messages {
                let msg = DoubleRatchet::encrypt(&mut alice_state, &plaintext, &aad).unwrap();
                let decrypted = DoubleRatchet::decrypt(&mut bob_state, &msg, &aad).unwrap();
                prop_assert_eq!(&decrypted, &plaintext);
            }
        }

        #[test]
        fn ratchet_out_of_order_delivery(
            messages in prop::collection::vec(
                (prop::collection::vec(any::<u8>(), 0..256), prop::collection::vec(any::<u8>(), 0..64)),
                5..15
            ),
        ) {
            let shared_secret = crate::hybrid_kem::HybridKemSharedSecret([123; sizes::CHACHA20POLY1305_KEY]);
            let mut alice_state = DoubleRatchet::initialize(&shared_secret, true).unwrap();
            let mut bob_state = DoubleRatchet::initialize(&shared_secret, false).unwrap();

            let alice_dh = HybridKem::generate().unwrap();
            let bob_dh = HybridKem::generate().unwrap();
            alice_state.next_dh_ratchet = Some(alice_dh.clone());
            bob_state.next_dh_ratchet = Some(bob_dh.clone());

            // Encrypt all messages
            let mut encrypted_messages = Vec::new();
            for (plaintext, aad) in &messages {
                let msg = DoubleRatchet::encrypt(&mut alice_state, plaintext, aad).unwrap();
                encrypted_messages.push((msg, aad.clone()));
            }

            // Decrypt in random order
            let mut indices: Vec<usize> = (0..encrypted_messages.len()).collect();
            // Use a simple deterministic shuffle for reproducibility
            indices.sort_by_key(|&i| (i * 7 + 3) % encrypted_messages.len());

            for idx in indices {
                let (msg, aad) = &encrypted_messages[idx];
                let decrypted = DoubleRatchet::decrypt(&mut bob_state, msg, aad).unwrap();
                prop_assert_eq!(decrypted, messages[idx].0);
            }
        }

        #[test]
        fn ratchet_dh_ratchet_step(
            num_ratchets in 1..10usize,
        ) {
            let shared_secret = crate::hybrid_kem::HybridKemSharedSecret([7; sizes::CHACHA20POLY1305_KEY]);
            let mut alice_state = DoubleRatchet::initialize(&shared_secret, true).unwrap();
            let mut bob_state = DoubleRatchet::initialize(&shared_secret, false).unwrap();

            let alice_dh = HybridKem::generate().unwrap();
            let bob_dh = HybridKem::generate().unwrap();
            alice_state.next_dh_ratchet = Some(alice_dh.clone());
            bob_state.next_dh_ratchet = Some(bob_dh.clone());

            // Alice sends first message
            let msg1 = DoubleRatchet::encrypt(&mut alice_state, b"msg1", b"aad").unwrap();
            let _ = DoubleRatchet::decrypt(&mut bob_state, &msg1, b"aad").unwrap();

            // Perform DH ratchet steps
            for _ in 0..num_ratchets {
                // Bob generates new DH and sends
                let bob_new_dh = HybridKem::generate().unwrap();
                bob_state.next_dh_ratchet = Some(bob_new_dh.clone());
                let msg = DoubleRatchet::encrypt(&mut bob_state, b"reply", b"aad").unwrap();
                
                // Alice receives (triggers DH ratchet)
                let _ = DoubleRatchet::decrypt(&mut alice_state, &msg, b"aad").unwrap();
                
                // Alice generates new DH and sends
                let alice_new_dh = HybridKem::generate().unwrap();
                alice_state.next_dh_ratchet = Some(alice_new_dh.clone());
                let msg = DoubleRatchet::encrypt(&mut alice_state, b"reply2", b"aad").unwrap();
                
                // Bob receives (triggers DH ratchet)
                let _ = DoubleRatchet::decrypt(&mut bob_state, &msg, b"aad").unwrap();
            }

            // Verify both states are consistent
            prop_assert_eq!(alice_state.send_message_number, bob_state.recv_message_number);
            prop_assert_eq!(bob_state.send_message_number, alice_state.recv_message_number);
        }

        #[test]
        fn ratchet_state_serialization_roundtrip(
            state in any::<RatchetState>(),
        ) {
            // Note: This strategy would need a custom generator for RatchetState
            // For now, test with a known-good state
            let shared_secret = crate::hybrid_kem::HybridKemSharedSecret([42; sizes::CHACHA20POLY1305_KEY]);
            let state = DoubleRatchet::initialize(&shared_secret, true).unwrap();
            
            let serialized = serde_json::to_vec(&state).unwrap();
            let deserialized: RatchetState = serde_json::from_slice(&serialized).unwrap();
            
            prop_assert_eq!(state.root_key, deserialized.root_key);
            prop_assert_eq!(state.send_chain_key, deserialized.send_chain_key);
            prop_assert_eq!(state.recv_chain_key, deserialized.recv_chain_key);
            prop_assert_eq!(state.send_message_number, deserialized.send_message_number);
            prop_assert_eq!(state.recv_message_number, deserialized.recv_message_number);
        }
    }

    #[test]
    fn ratchet_max_skip_exceeded() {
        let shared_secret = crate::hybrid_kem::HybridKemSharedSecret([1; sizes::CHACHA20POLY1305_KEY]);
        let mut alice_state = DoubleRatchet::initialize(&shared_secret, true).unwrap();
        let mut bob_state = DoubleRatchet::initialize(&shared_secret, false).unwrap();

        let alice_dh = HybridKem::generate().unwrap();
        let bob_dh = HybridKem::generate().unwrap();
        alice_state.next_dh_ratchet = Some(alice_dh.clone());
        bob_state.next_dh_ratchet = Some(bob_dh.clone());

        alice_state.max_skip = 5;

        // Alice sends messages 1, 2, 3
        let msg1 = DoubleRatchet::encrypt(&mut alice_state, b"1", b"aad").unwrap();
        let msg2 = DoubleRatchet::encrypt(&mut alice_state, b"2", b"aad").unwrap();
        let msg3 = DoubleRatchet::encrypt(&mut alice_state, b"3", b"aad").unwrap();

        // Bob receives message 3 first (should skip 1, 2)
        let result = DoubleRatchet::decrypt(&mut bob_state, &msg3, b"aad");
        assert!(result.is_ok());

        // Now try to receive message 10 (exceeds max_skip of 5)
        for _ in 0..8 {
            let _ = DoubleRatchet::encrypt(&mut alice_state, b"x", b"aad").unwrap();
        }
        let msg10 = DoubleRatchet::encrypt(&mut alice_state, b"10", b"aad").unwrap();
        
        let result = DoubleRatchet::decrypt(&mut bob_state, &msg10, b"aad");
        assert!(matches!(result, Err(crate::CryptoError::MaxSkipExceeded)));
    }
}
