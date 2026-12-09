use super::*;
use crate::{
    contact_trust::{DurableContactTrustStore, PersistedVerifiedNoisePeerPin},
    identity_binding::{issue_binding, BindingScope, OutOfBandIdentityPin, NOISE_IK_CONTEXT},
};
use std::{
    fs,
    net::{TcpListener, TcpStream},
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    thread,
};

static TRUST_TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestTrustDir(PathBuf);
impl Drop for TestTrustDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn keypair() -> snow::Keypair {
    let params = NOISE_PROTOCOL.parse().unwrap();
    Builder::new(params).generate_keypair().unwrap()
}

fn stream_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let client = TcpStream::connect(address).unwrap();
    let (server, _) = listener.accept().unwrap();
    (client, server)
}

fn private(keypair: &snow::Keypair) -> [u8; 32] {
    keypair.private.as_slice().try_into().unwrap()
}

fn public(keypair: &snow::Keypair) -> [u8; 32] {
    keypair.public.as_slice().try_into().unwrap()
}

fn verified_peer_pin(
    identity: &yzchat_crypto::HybridSignKeypair,
    noise_key: &[u8; 32],
    device: &str,
) -> (TestTrustDir, PersistedVerifiedNoisePeerPin) {
    let scope = BindingScope::new(NOISE_IK_CONTEXT, device).unwrap();
    let binding = issue_binding(identity, &scope, noise_key).unwrap();
    let identity_pin =
        OutOfBandIdentityPin::from_verified_contact_key(&identity.verify_key_bytes()).unwrap();
    let dir = std::env::temp_dir().join(format!(
        "yzchat-channel-trust-{}-{}",
        std::process::id(),
        TRUST_TEST_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&dir).unwrap();
    let guard = TestTrustDir(dir.clone());
    let store = DurableContactTrustStore::create(dir.join("trust.json")).unwrap();
    let pin = store
        .enroll_verified_binding("test-contact", &binding, &identity_pin, &scope)
        .unwrap();
    (guard, pin)
}

#[test]
fn verified_channel_entry_points_reject_wrong_expected_contact() {
    let peer = keypair();
    let identity = yzchat_crypto::HybridSign::generate().unwrap();
    let peer_public = public(&peer);
    let (_trust_dir, pin) = verified_peer_pin(&identity, &peer_public, "device:peer");

    let (client, _server) = stream_pair();
    assert!(AuthenticatedChannel::initiate_for_verified_peer(
        client,
        &[3u8; 32],
        "different-contact",
        &pin,
    )
    .is_err());

    let (_client, server) = stream_pair();
    assert!(AuthenticatedChannel::accept_for_verified_peer(
        server,
        &[4u8; 32],
        "different-contact",
        &pin,
    )
    .is_err());
}

#[test]
fn pinned_two_peer_noise_ik_exchanges_only_encrypted_records() {
    let alice = keypair();
    let bob = keypair();
    let alice_identity = yzchat_crypto::HybridSign::generate().unwrap();
    let bob_identity = yzchat_crypto::HybridSign::generate().unwrap();
    let alice_public = public(&alice);
    let bob_public = public(&bob);
    let (_alice_trust, alice_pin) =
        verified_peer_pin(&alice_identity, &alice_public, "device:alice");
    let (_bob_trust, bob_pin) = verified_peer_pin(&bob_identity, &bob_public, "device:bob");
    let (client_stream, server_stream) = stream_pair();
    let alice_public_vec = alice.public.clone();

    let responder = thread::spawn(move || {
        let mut channel = AuthenticatedChannel::accept_for_verified_peer(
            server_stream,
            &private(&bob),
            "test-contact",
            &alice_pin,
        )?;
        assert_eq!(channel.remote_static(), alice_public_vec);
        assert_eq!(channel.receive_record()?, b"request over Noise");
        channel.send_record(b"authenticated response")?;
        Ok::<_, anyhow::Error>(())
    });

    let mut initiator = AuthenticatedChannel::initiate_for_verified_peer(
        client_stream,
        &private(&alice),
        "test-contact",
        &bob_pin,
    )
    .unwrap();
    assert_eq!(initiator.remote_static(), bob_public);
    initiator.send_record(b"request over Noise").unwrap();
    assert_eq!(
        initiator.receive_record().unwrap(),
        b"authenticated response"
    );
    responder.join().unwrap().unwrap();
}

#[test]
fn initiator_rejects_responder_that_does_not_match_pin() {
    let alice = keypair();
    let bob = keypair();
    let mallory = keypair();
    let (client_stream, server_stream) = stream_pair();
    let alice_public = alice.public.clone();
    let wrong_pinned_public = mallory.public.clone();

    let responder = thread::spawn(move || {
        AuthenticatedChannel::accept(
            server_stream,
            &private(&bob),
            alice_public.as_slice().try_into().unwrap(),
        )
    });

    let initiator_result = AuthenticatedChannel::initiate(
        client_stream,
        &private(&alice),
        wrong_pinned_public.as_slice().try_into().unwrap(),
    );
    assert!(initiator_result.is_err());
    assert!(responder.join().unwrap().is_err());
}

#[test]
fn responder_rejects_unpinned_initiator_before_returning_channel() {
    let alice = keypair();
    let bob = keypair();
    let mallory = keypair();
    let (client_stream, server_stream) = stream_pair();
    let bob_public = bob.public.clone();
    let untrusted_public = mallory.public.clone();

    let responder = thread::spawn(move || {
        AuthenticatedChannel::accept(
            server_stream,
            &private(&bob),
            untrusted_public.as_slice().try_into().unwrap(),
        )
        .err()
        .map(|error| error.to_string())
    });

    let initiator_result = AuthenticatedChannel::initiate(
        client_stream,
        &private(&alice),
        bob_public.as_slice().try_into().unwrap(),
    );
    assert!(initiator_result.is_err());
    let responder_error = responder
        .join()
        .unwrap()
        .expect("untrusted key was accepted");
    assert!(responder_error.contains("did not match pinned key"));
}

#[test]
fn replayed_ik_first_message_never_completes_responder_liveness() {
    let alice = keypair();
    let bob = keypair();
    let params = NOISE_PROTOCOL.parse().unwrap();
    let mut initiator = Builder::new(params)
        .local_private_key(&private(&alice))
        .remote_public_key(&public(&bob))
        .build_initiator()
        .unwrap();
    let mut first_message = [0u8; MAX_HANDSHAKE_FRAME];
    let first_len = initiator.write_message(&[], &mut first_message).unwrap();
    let replay = first_message[..first_len].to_vec();

    // Replay the exact same valid IK message on separate connections. The
    // responder sends its Noise response and encrypted challenge, but must
    // time out instead of returning an authenticated channel to the replayer.
    for _ in 0..2 {
        let (mut replay_stream, responder_stream) = stream_pair();
        let expected_alice = public(&alice);
        let bob_private = private(&bob);
        let responder = thread::spawn(move || {
            AuthenticatedChannel::accept_with_deadline(
                responder_stream,
                &bob_private,
                &expected_alice,
                Duration::from_millis(150),
            )
        });
        write_frame(&mut replay_stream, &replay, Duration::from_secs(1)).unwrap();
        let _noise_response = read_frame(
            &mut replay_stream,
            MAX_HANDSHAKE_FRAME,
            Duration::from_secs(1),
        )
        .unwrap();
        let _encrypted_challenge =
            read_frame(&mut replay_stream, MAX_RECORD_FRAME, Duration::from_secs(1)).unwrap();
        let error = responder
            .join()
            .unwrap()
            .err()
            .expect("replay passed liveness check");
        let error_chain = format!("{error:#}");
        assert!(
            error_chain.contains("I/O deadline exceeded"),
            "unexpected replay rejection: {error_chain}"
        );
    }
}

#[test]
fn stalled_partial_frame_header_hits_one_deadline() {
    let (mut sender, mut receiver) = stream_pair();
    sender.write_all(&[0, 0]).unwrap();
    let started = Instant::now();
    let error = read_frame(
        &mut receiver,
        MAX_HANDSHAKE_FRAME,
        Duration::from_millis(60),
    )
    .unwrap_err();
    assert!(error.to_string().contains("reading frame length"));
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[test]
fn stalled_partial_frame_body_hits_one_deadline() {
    let (mut sender, mut receiver) = stream_pair();
    sender.write_all(&[0, 0, 0, 4, b'x']).unwrap();
    let started = Instant::now();
    let error = read_frame(
        &mut receiver,
        MAX_HANDSHAKE_FRAME,
        Duration::from_millis(60),
    )
    .unwrap_err();
    assert!(error.to_string().contains("reading frame body"));
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[test]
fn reordered_records_reject_and_poison_channel() {
    let alice = keypair();
    let bob = keypair();
    let (client_stream, server_stream) = stream_pair();
    let alice_public = alice.public.clone();
    let bob_public = bob.public.clone();

    let responder = thread::spawn(move || {
        let mut channel = AuthenticatedChannel::accept(
            server_stream,
            &private(&bob),
            alice_public.as_slice().try_into().unwrap(),
        )?;
        assert!(channel.receive_record().is_err());
        let closed = channel.receive_record().unwrap_err();
        assert!(closed.to_string().contains("closed after an I/O error"));
        Ok::<_, anyhow::Error>(())
    });

    let mut initiator = AuthenticatedChannel::initiate(
        client_stream,
        &private(&alice),
        bob_public.as_slice().try_into().unwrap(),
    )
    .unwrap();
    let mut first = vec![0u8; 64];
    let first_len = initiator
        .transport
        .write_message(b"first", &mut first)
        .unwrap();
    first.truncate(first_len);
    let mut second = vec![0u8; 64];
    let second_len = initiator
        .transport
        .write_message(b"second", &mut second)
        .unwrap();
    second.truncate(second_len);
    write_frame(&mut initiator.stream, &second, initiator.io_deadline).unwrap();
    write_frame(&mut initiator.stream, &first, initiator.io_deadline).unwrap();
    responder.join().unwrap().unwrap();
}

#[test]
fn tampered_record_returns_authentication_error_without_plaintext() {
    let alice = keypair();
    let bob = keypair();
    let (client_stream, server_stream) = stream_pair();
    let alice_public = alice.public.clone();
    let bob_public = bob.public.clone();

    let responder = thread::spawn(move || {
        let mut channel = AuthenticatedChannel::accept(
            server_stream,
            &private(&bob),
            alice_public.as_slice().try_into().unwrap(),
        )?;
        channel.receive_record()
    });
    let mut initiator = AuthenticatedChannel::initiate(
        client_stream,
        &private(&alice),
        bob_public.as_slice().try_into().unwrap(),
    )
    .unwrap();

    let mut ciphertext = vec![0u8; 64];
    let len = initiator
        .transport
        .write_message(b"never released", &mut ciphertext)
        .unwrap();
    ciphertext.truncate(len);
    let last = ciphertext.len() - 1;
    ciphertext[last] ^= 0x80;
    write_frame(&mut initiator.stream, &ciphertext, initiator.io_deadline).unwrap();

    let result = responder.join().unwrap();
    assert!(result.is_err(), "tampered record produced plaintext");
}

#[test]
fn rejects_oversized_records_before_writing() {
    let alice = keypair();
    let bob = keypair();
    let (client_stream, server_stream) = stream_pair();
    let alice_public = alice.public.clone();
    let bob_public = bob.public.clone();
    let responder = thread::spawn(move || {
        AuthenticatedChannel::accept(
            server_stream,
            &private(&bob),
            alice_public.as_slice().try_into().unwrap(),
        )
    });
    let mut initiator = AuthenticatedChannel::initiate(
        client_stream,
        &private(&alice),
        bob_public.as_slice().try_into().unwrap(),
    )
    .unwrap();
    responder.join().unwrap().unwrap();
    let too_large = vec![0u8; MAX_RECORD_FRAME - TAG_LEN + 1];
    assert!(initiator.send_record(&too_large).is_err());
}

#[test]
fn rejects_oversized_frame_length_without_allocating_body() {
    let (mut sender, mut receiver) = stream_pair();
    sender
        .write_all(&((MAX_HANDSHAKE_FRAME + 1) as u32).to_be_bytes())
        .unwrap();
    let result = read_frame(&mut receiver, MAX_HANDSHAKE_FRAME, Duration::from_secs(1));
    assert!(result.unwrap_err().to_string().contains("exceeds limit"));
}
