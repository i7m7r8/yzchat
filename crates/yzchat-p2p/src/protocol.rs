//! The yzchat wire protocol over iroh.
//!
//! One ALPN, one frame format:
//! ```text
//! frame = length_u32_be (payload length, max 16 MiB) || payload
//! payload = JSON envelope (see yzchat-messaging) or raw media bytes,
//!           already end-to-end encrypted by the crypto layer
//! ```
//! The transport itself is also QUIC/TLS encrypted (iroh), so payloads
//! are encrypted twice in v1 — transport encryption plus the
//! application-level Double Ratchet. That is intentional: a relay that
//! forwards QUIC packets cannot read application payloads even if the
//! transport layer were compromised.

use iroh::{
    endpoint::Connection,
    protocol::{AcceptError, ProtocolHandler},
};
use tokio::sync::mpsc;

use crate::{P2pError, Result, MAX_FRAME_BYTES};

/// ALPN identifying the yzchat protocol.
pub const ALPN: &[u8] = b"yzchat/1";

/// An incoming frame received from a peer.
#[derive(Clone, Debug)]
pub struct IncomingFrame {
    /// The peer that sent the frame.
    pub peer: iroh::EndpointId,
    /// Raw frame payload.
    pub payload: Vec<u8>,
}

/// Protocol handler installed in the iroh `Router`. It accepts
/// bidirectional streams, reads length-prefixed frames and forwards
/// them to the application over an mpsc channel.
#[derive(Debug, Clone)]
pub struct YzchatProtocol {
    sender: mpsc::Sender<IncomingFrame>,
}

impl YzchatProtocol {
    /// Create a handler and the receiving end of its frame channel.
    #[must_use]
    pub fn new(buffer: usize) -> (Self, mpsc::Receiver<IncomingFrame>) {
        let (sender, receiver) = mpsc::channel(buffer);
        (Self { sender }, receiver)
    }
}

impl ProtocolHandler for YzchatProtocol {
    async fn accept(&self, connection: Connection) -> std::result::Result<(), AcceptError> {
        let peer = connection.remote_id();
        let (mut send, mut recv) = connection
            .accept_bi()
            .await
            .map_err(|e| AcceptError::from_err(e))?;
        loop {
            let Ok(Some(frame)) = read_frame(&mut recv).await else {
                break; // peer closed the stream or errored
            };
            if self
                .sender
                .send(IncomingFrame {
                    peer,
                    payload: frame,
                })
                .await
                .is_err()
            {
                break; // application dropped the receiver
            }
        }
        let _ = send.finish();
        let _ = connection.closed().await;
        Ok(())
    }
}

/// Read one length-prefixed frame from a stream.
/// Returns `Ok(None)` on clean EOF before any frame bytes.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub async fn read_frame(recv: &mut iroh::endpoint::RecvStream) -> Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match tokio::io::AsyncReadExt::read_exact(&mut *recv, &mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(P2pError::Frame(e.to_string())),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(P2pError::Frame(format!(
            "frame too large: {len} bytes (max {MAX_FRAME_BYTES})"
        )));
    }
    let mut payload = vec![0u8; len];
    tokio::io::AsyncReadExt::read_exact(&mut *recv, &mut payload)
        .await
        .map_err(|e| P2pError::Frame(e.to_string()))?;
    Ok(Some(payload))
}

/// Write one length-prefixed frame to a stream.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub async fn write_frame(send: &mut iroh::endpoint::SendStream, payload: &[u8]) -> Result<()> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(P2pError::Frame(format!(
            "frame too large: {} bytes (max {MAX_FRAME_BYTES})",
            payload.len()
        )));
    }
    let len =
        u32::try_from(payload.len()).map_err(|_| P2pError::Frame("frame too large".into()))?;
    send.write_all(&len.to_be_bytes())
        .await
        .map_err(|e| P2pError::Transport(e.to_string()))?;
    send.write_all(payload)
        .await
        .map_err(|e| P2pError::Transport(e.to_string()))?;
    Ok(())
}
