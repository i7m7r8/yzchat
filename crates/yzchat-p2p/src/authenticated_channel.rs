//! Bounded authenticated encrypted records over an already-established TCP stream.
//!
//! This transport is intentionally not connected to [`crate::P2PManager`]: there
//! is no app enrollment UI/FFI, routing/discovery, or delivery path. The separate
//! [`crate::contact_trust::DurableContactTrustStore`] supports explicit local
//! enrollment after out-of-band identity verification, but does not support
//! rotation/revocation or defend its file against malicious modification or
//! rollback. Noise IK here is classical (no post-quantum protection), and there
//! are no application message semantics or ratchet. The caller must supply a
//! securely provisioned local static key and a peer token returned by durable
//! trust verification. Frames and blocking framed I/O are bounded, but this is
//! not a production DoS strategy or production-ready messaging protocol.

use crate::contact_trust::PersistedVerifiedNoisePeerPin;
use anyhow::{ensure, Context, Result};
use rand::RngCore;
use snow::{Builder, HandshakeState, TransportState};
use std::{
    io::{self, Read, Write},
    net::TcpStream,
    time::{Duration, Instant},
};

const NOISE_PROTOCOL: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
const MAX_HANDSHAKE_FRAME: usize = 1024;
const MAX_RECORD_FRAME: usize = 64 * 1024;
const TAG_LEN: usize = 16;
const IO_DEADLINE: Duration = Duration::from_secs(10);
const LIVENESS_LABEL: &[u8] = b"yzchat authenticated-channel liveness v1:";
const CHALLENGE_LEN: usize = 32;

/// A stream whose blocking operations can be limited by a socket timeout.
/// The prototype deliberately supports only standard TCP streams, so callers
/// cannot accidentally pass a generic `Read + Write` implementation with no
/// enforceable deadline contract.
pub(super) trait DeadlineIo: Read + Write {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()>;
}

impl DeadlineIo for TcpStream {
    fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, timeout)
    }

    fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_write_timeout(self, timeout)
    }
}

/// An encrypted Noise transport over an already-established TCP byte stream.
///
/// `initiate` pins the responder's static public key. `accept` pins the
/// initiator's key and does not return until an encrypted fresh-challenge
/// response proves the initiator is live and possesses the session keys.
/// Frames and each complete framed I/O operation are bounded.
pub struct AuthenticatedChannel {
    stream: TcpStream,
    transport: TransportState,
    remote_static: Vec<u8>,
    io_deadline: Duration,
    failed: bool,
}

impl AuthenticatedChannel {
    /// Run Noise IK as initiator, requiring the expected responder static key.
    fn initiate(
        stream: TcpStream,
        local_static_private: &[u8; 32],
        expected_responder_static: &[u8; 32],
    ) -> Result<Self> {
        Self::initiate_with_deadline(
            stream,
            local_static_private,
            expected_responder_static,
            IO_DEADLINE,
        )
    }

    /// Run Noise IK using a peer key previously authorized by a versioned
    /// identity binding and an explicit out-of-band contact identity pin.
    pub fn initiate_for_verified_peer(
        stream: TcpStream,
        local_static_private: &[u8; 32],
        expected_contact_id: &str,
        expected_responder: &PersistedVerifiedNoisePeerPin,
    ) -> Result<Self> {
        ensure!(
            expected_responder.contact_id() == expected_contact_id,
            "verified peer pin belongs to a different expected contact"
        );
        Self::initiate(
            stream,
            local_static_private,
            expected_responder.noise_static_public_key(),
        )
    }

    fn initiate_with_deadline(
        mut stream: TcpStream,
        local_static_private: &[u8; 32],
        expected_responder_static: &[u8; 32],
        io_deadline: Duration,
    ) -> Result<Self> {
        let params = NOISE_PROTOCOL
            .parse()
            .context("invalid Noise protocol name")?;
        let mut handshake = Builder::new(params)
            .local_private_key(local_static_private)
            .remote_public_key(expected_responder_static)
            .build_initiator()
            .context("building Noise IK initiator")?;

        write_handshake_message(&mut stream, &mut handshake, io_deadline)?;
        let response = read_frame(&mut stream, MAX_HANDSHAKE_FRAME, io_deadline)
            .context("reading Noise IK response")?;
        let mut payload = [0u8; MAX_HANDSHAKE_FRAME];
        handshake
            .read_message(&response, &mut payload)
            .context("authenticating Noise IK responder")?;
        ensure!(
            handshake.is_handshake_finished(),
            "Noise IK handshake incomplete"
        );

        let remote_static = handshake
            .get_remote_static()
            .context("Noise IK responder identity missing")?;
        ensure!(
            remote_static == expected_responder_static,
            "Noise IK responder key did not match pinned key"
        );
        let remote_static = remote_static.to_vec();
        let transport = handshake
            .into_transport_mode()
            .context("entering Noise transport mode")?;
        let mut channel = Self {
            stream,
            transport,
            remote_static,
            io_deadline,
            failed: false,
        };

        // The responder's fresh encrypted challenge must be authenticated before
        // it accepts the channel. Answering it also prevents replayed IK message
        // 1 packets from making the responder report a live authenticated peer.
        let challenge = channel.receive_record()?;
        ensure!(
            challenge.len() == LIVENESS_LABEL.len() + CHALLENGE_LEN
                && challenge.starts_with(LIVENESS_LABEL),
            "invalid authenticated-channel liveness challenge"
        );
        let mut response = Vec::with_capacity(challenge.len());
        response.extend_from_slice(LIVENESS_LABEL);
        response.extend_from_slice(&challenge[LIVENESS_LABEL.len()..]);
        channel.send_record(&response)?;
        Ok(channel)
    }

    /// Run Noise IK as responder, rejecting any initiator other than the pinned key.
    fn accept(
        stream: TcpStream,
        local_static_private: &[u8; 32],
        expected_initiator_static: &[u8; 32],
    ) -> Result<Self> {
        Self::accept_with_deadline(
            stream,
            local_static_private,
            expected_initiator_static,
            IO_DEADLINE,
        )
    }

    /// Run Noise IK using a peer key previously authorized by a versioned
    /// identity binding and an explicit out-of-band contact identity pin.
    pub fn accept_for_verified_peer(
        stream: TcpStream,
        local_static_private: &[u8; 32],
        expected_contact_id: &str,
        expected_initiator: &PersistedVerifiedNoisePeerPin,
    ) -> Result<Self> {
        ensure!(
            expected_initiator.contact_id() == expected_contact_id,
            "verified peer pin belongs to a different expected contact"
        );
        Self::accept(
            stream,
            local_static_private,
            expected_initiator.noise_static_public_key(),
        )
    }

    fn accept_with_deadline(
        mut stream: TcpStream,
        local_static_private: &[u8; 32],
        expected_initiator_static: &[u8; 32],
        io_deadline: Duration,
    ) -> Result<Self> {
        let params = NOISE_PROTOCOL
            .parse()
            .context("invalid Noise protocol name")?;
        let mut handshake = Builder::new(params)
            .local_private_key(local_static_private)
            .build_responder()
            .context("building Noise IK responder")?;

        let request = read_frame(&mut stream, MAX_HANDSHAKE_FRAME, io_deadline)
            .context("reading Noise IK initiator message")?;
        let mut payload = [0u8; MAX_HANDSHAKE_FRAME];
        handshake
            .read_message(&request, &mut payload)
            .context("authenticating Noise IK initiator")?;
        let remote_static = handshake
            .get_remote_static()
            .context("Noise IK initiator identity missing")?;
        ensure!(
            remote_static == expected_initiator_static,
            "Noise IK initiator key did not match pinned key"
        );
        let remote_static = remote_static.to_vec();

        // IK's response completes the handshake, but is not proof that the peer
        // currently possesses the ephemeral session key. Require a fresh,
        // encrypted challenge response before returning an accepted channel.
        write_handshake_message(&mut stream, &mut handshake, io_deadline)?;
        ensure!(
            handshake.is_handshake_finished(),
            "Noise IK handshake incomplete"
        );
        let transport = handshake
            .into_transport_mode()
            .context("entering Noise transport mode")?;
        let mut channel = Self {
            stream,
            transport,
            remote_static,
            io_deadline,
            failed: false,
        };
        let mut challenge = [0u8; CHALLENGE_LEN];
        rand::rngs::OsRng
            .try_fill_bytes(&mut challenge)
            .context("generating authenticated-channel liveness challenge")?;
        let mut challenge_record = Vec::with_capacity(LIVENESS_LABEL.len() + CHALLENGE_LEN);
        challenge_record.extend_from_slice(LIVENESS_LABEL);
        challenge_record.extend_from_slice(&challenge);
        channel.send_record(&challenge_record)?;

        let response = channel.receive_record()?;
        ensure!(
            response.len() == LIVENESS_LABEL.len() + CHALLENGE_LEN
                && response.starts_with(LIVENESS_LABEL)
                && response[LIVENESS_LABEL.len()..] == challenge,
            "authenticated-channel liveness confirmation failed"
        );
        Ok(channel)
    }

    /// The authenticated peer's pinned Noise static public key.
    pub fn remote_static(&self) -> &[u8] {
        &self.remote_static
    }

    /// Encrypt and write one bounded record. Any transport/write failure poisons
    /// the channel because Noise counters or stream framing may have advanced.
    pub fn send_record(&mut self, plaintext: &[u8]) -> Result<()> {
        ensure!(
            !self.failed,
            "authenticated channel is closed after an I/O error"
        );
        ensure!(
            plaintext.len() <= MAX_RECORD_FRAME - TAG_LEN,
            "record plaintext exceeds prototype limit"
        );
        let mut ciphertext = vec![0u8; plaintext.len() + TAG_LEN];
        let len = match self.transport.write_message(plaintext, &mut ciphertext) {
            Ok(len) => len,
            Err(error) => {
                self.failed = true;
                return Err(error).context("encrypting Noise record");
            }
        };
        ciphertext.truncate(len);
        if let Err(error) = write_frame(&mut self.stream, &ciphertext, self.io_deadline) {
            self.failed = true;
            return Err(error).context("writing encrypted Noise record");
        }
        Ok(())
    }

    /// Read and authenticate one record. Any malformed, replayed, reordered, or
    /// unauthenticated record poisons the channel and releases no plaintext.
    pub fn receive_record(&mut self) -> Result<Vec<u8>> {
        ensure!(
            !self.failed,
            "authenticated channel is closed after an I/O error"
        );
        let ciphertext = match read_frame(&mut self.stream, MAX_RECORD_FRAME, self.io_deadline) {
            Ok(ciphertext) => ciphertext,
            Err(error) => {
                self.failed = true;
                return Err(error).context("reading encrypted Noise record");
            }
        };
        if ciphertext.len() < TAG_LEN {
            self.failed = true;
            anyhow::bail!("Noise record shorter than authentication tag");
        }
        let mut plaintext = vec![0u8; ciphertext.len() - TAG_LEN];
        let len = match self.transport.read_message(&ciphertext, &mut plaintext) {
            Ok(len) => len,
            Err(error) => {
                self.failed = true;
                return Err(error).context("authenticating/decrypting Noise record");
            }
        };
        plaintext.truncate(len);
        Ok(plaintext)
    }
}

fn write_handshake_message<S: DeadlineIo>(
    stream: &mut S,
    handshake: &mut HandshakeState,
    io_deadline: Duration,
) -> Result<()> {
    let mut message = [0u8; MAX_HANDSHAKE_FRAME];
    let len = handshake
        .write_message(&[], &mut message)
        .context("writing Noise IK handshake message")?;
    write_frame(stream, &message[..len], io_deadline).context("framing Noise IK handshake message")
}

fn deadline_after(timeout: Duration) -> Instant {
    Instant::now() + timeout
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "I/O deadline exceeded"))
}

fn read_exact_until<S: DeadlineIo>(
    stream: &mut S,
    mut buffer: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    while !buffer.is_empty() {
        stream.set_read_timeout(Some(remaining(deadline)?))?;
        match stream.read(buffer) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "stream closed",
                ))
            }
            Ok(read) => buffer = &mut buffer[read..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "I/O deadline exceeded",
                ));
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn write_all_until<S: DeadlineIo>(
    stream: &mut S,
    mut buffer: &[u8],
    deadline: Instant,
) -> io::Result<()> {
    while !buffer.is_empty() {
        stream.set_write_timeout(Some(remaining(deadline)?))?;
        match stream.write(buffer) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "stream write returned zero",
                ))
            }
            Ok(written) => buffer = &buffer[written..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "I/O deadline exceeded",
                ));
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn write_frame<S: DeadlineIo>(stream: &mut S, frame: &[u8], timeout: Duration) -> Result<()> {
    ensure!(!frame.is_empty(), "empty protocol frame rejected");
    ensure!(
        frame.len() <= MAX_RECORD_FRAME,
        "protocol frame exceeds limit"
    );
    let len = u32::try_from(frame.len()).context("frame length does not fit u32")?;
    let deadline = deadline_after(timeout);
    write_all_until(stream, &len.to_be_bytes(), deadline).context("writing frame length")?;
    write_all_until(stream, frame, deadline).context("writing frame body")?;
    stream.set_write_timeout(Some(remaining(deadline)?))?;
    stream.flush().context("flushing frame")?;
    Ok(())
}

fn read_frame<S: DeadlineIo>(stream: &mut S, max_len: usize, timeout: Duration) -> Result<Vec<u8>> {
    let deadline = deadline_after(timeout);
    let mut len_bytes = [0u8; 4];
    read_exact_until(stream, &mut len_bytes, deadline).context("reading frame length")?;
    let len = u32::from_be_bytes(len_bytes) as usize;
    ensure!(len > 0, "empty protocol frame rejected");
    ensure!(len <= max_len, "protocol frame exceeds limit");
    let mut frame = vec![0u8; len];
    read_exact_until(stream, &mut frame, deadline).context("reading frame body")?;
    Ok(frame)
}

#[cfg(test)]
mod tests;
