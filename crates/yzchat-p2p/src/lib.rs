//! P2P networking layer for yzchat
//!
//! Serverless peer-to-peer transport over QUIC with Kademlia DHT,
//! mDNS local discovery, and NAT traversal. No servers, no domains,
//! no infrastructure.
//!
//! Migrated from iroh 0.96 to iroh 1.7: `NodeId` is now `EndpointId`,
//! the endpoint builder takes a preset, address lookup services are
//! separate crates (`iroh-mdns-address-lookup` for mDNS local
//! discovery, `iroh-mainline-address-lookup` for pkarr records on the
//! Mainline DHT — the successors of the old `address-lookup-mdns` and
//! `address-lookup-pkarr-dht` features), and incoming connections are
//! handled by a `ProtocolHandler` struct instead of a closure. The
//! public API of this crate is unchanged.

pub mod error;
pub mod signaling;

use dashmap::DashMap;
use iroh::{
    endpoint::{presets, Connection, VarInt},
    protocol::{AcceptError, ProtocolHandler, Router},
    Endpoint, EndpointId, SecretKey,
};
use iroh_mainline_address_lookup::DhtAddressLookup;
use iroh_mdns_address_lookup::MdnsAddressLookup;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use tokio::sync::{mpsc, RwLock};
use tracing::{debug, info, warn};

pub use error::{Error, Result, SignalingError, SignalingResult};
pub use signaling::{
    CallInfo, CallState, CallType, IceCandidate, SdpType, SessionDescription, SignalingEvent,
    SignalingManager, SignalingMessage,
};

/// Application-layer protocol ALPN for yzchat over the P2P transport.
pub const YZCHAT_ALPN: &[u8] = b"yzchat/1";

/// Handshake banner exchanged on the first stream of a connection.
const HANDSHAKE: &[u8] = b"YZCHAT/1";

/// Maximum accepted incoming message size (16 MiB).
const MAX_MESSAGE_LEN: u32 = 16 * 1024 * 1024;

/// Frame type byte prefixing every length-prefixed payload, so
/// dispatch never has to guess whether a payload is signaling or a
/// chat message by trying to parse it.
const FRAME_SIGNALING: u8 = 0x01;
const FRAME_MESSAGE: u8 = 0x02;

/// A yzchat peer we are connected to.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Peer {
    pub node_id: Vec<u8>,
    pub name: Option<String>,
    pub connected_at: Option<u64>,
}

/// Incoming yzchat message
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IncomingMessage {
    pub from: Vec<u8>,
    pub payload: Vec<u8>,
}

/// P2P events for callbacks
#[derive(Debug, Clone)]
pub enum P2PEvent {
    PeerConnected(Peer),
    PeerDisconnected(Vec<u8>),
    IncomingStream { from: Vec<u8>, stream_id: u64 },
    IncomingMessage(IncomingMessage),
    Signaling(SignalingEvent),
    Error(Error),
}

/// Connection state per peer. Messages travel on fresh bidirectional
/// QUIC streams (one per message), so only the connection handle is
/// stored; the handshake stream is finished after the banner exchange.
struct PeerConnection {
    connection: Connection,
}

/// Shared state handed to the incoming-connection handler.
#[derive(Clone)]
struct HandlerState {
    peers: Arc<DashMap<Vec<u8>, Peer>>,
    connections: Arc<RwLock<HashMap<Vec<u8>, PeerConnection>>>,
    event_tx: Option<mpsc::UnboundedSender<P2PEvent>>,
    signaling: Arc<SignalingManager>,
}

impl fmt::Debug for HandlerState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandlerState").finish_non_exhaustive()
    }
}

/// iroh protocol handler for incoming yzchat connections.
#[derive(Debug)]
struct YzchatProtocol {
    state: HandlerState,
}

impl ProtocolHandler for YzchatProtocol {
    async fn accept(&self, connection: Connection) -> std::result::Result<(), AcceptError> {
        handle_incoming(self.state.clone(), connection).await;
        Ok(())
    }
}

/// P2P manager: handles QUIC transport, peer connections, and message routing.
pub struct P2PManager {
    endpoint: Option<Endpoint>,
    router: Option<Router>,
    secret_key: SecretKey,
    node_id: EndpointId,
    peers: Arc<DashMap<Vec<u8>, Peer>>,
    connections: Arc<RwLock<HashMap<Vec<u8>, PeerConnection>>>,
    event_tx: Option<mpsc::UnboundedSender<P2PEvent>>,
    event_rx: Option<mpsc::UnboundedReceiver<P2PEvent>>,
    signaling: Arc<SignalingManager>,
    signaling_outgoing_rx: Option<mpsc::UnboundedReceiver<(Vec<u8>, SignalingMessage)>>,
    signaling_event_rx: Option<mpsc::UnboundedReceiver<SignalingEvent>>,
    forwarder_tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl P2PManager {
    /// Create a new P2P manager with a random local node id.
    ///
    /// # Errors
    /// Currently infallible; returns `Result` for API stability.
    pub fn new() -> Result<Self> {
        Self::with_secret_key(SecretKey::generate().to_bytes())
    }

    /// Create a new P2P manager with a persisted node secret key, so
    /// the node id is stable across restarts.
    ///
    /// # Errors
    /// Currently infallible; returns `Result` for API stability.
    pub fn with_secret_key(secret_key_bytes: [u8; 32]) -> Result<Self> {
        let secret_key = SecretKey::from_bytes(&secret_key_bytes);
        let node_id = secret_key.public();

        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let mut signaling = SignalingManager::new(node_id.as_bytes().to_vec());
        let signaling_outgoing_rx = signaling.take_outgoing_receiver();
        let signaling_event_rx = signaling.take_event_receiver();

        Ok(Self {
            endpoint: None,
            router: None,
            secret_key,
            node_id,
            peers: Arc::new(DashMap::new()),
            connections: Arc::new(RwLock::new(HashMap::new())),
            event_tx: Some(event_tx),
            event_rx: Some(event_rx),
            signaling: Arc::new(signaling),
            signaling_outgoing_rx,
            signaling_event_rx,
            forwarder_tasks: Vec::new(),
        })
    }

    /// Export the node secret key for persistence. Sensitive: whoever
    /// holds these bytes owns the node identity.
    #[must_use]
    pub fn export_secret_key(&self) -> [u8; 32] {
        self.secret_key.to_bytes()
    }

    /// The manager's local identifier (endpoint id as bytes).
    #[must_use]
    pub fn node_id(&self) -> Vec<u8> {
        self.node_id.as_bytes().to_vec()
    }

    /// Get reference to signaling manager
    #[must_use]
    pub fn signaling(&self) -> Arc<SignalingManager> {
        self.signaling.clone()
    }

    /// Start the P2P endpoint and begin listening.
    ///
    /// # Errors
    /// Returns [`Error::AlreadyStarted`] if already running, or
    /// [`Error::Iroh`] if the endpoint cannot bind.
    pub async fn start(&mut self) -> Result<()> {
        if self.endpoint.is_some() {
            return Err(Error::AlreadyStarted);
        }

        // presets::N0 matches the old iroh 0.96 builder defaults (n0
        // relays + DNS/pkarr address lookup); mDNS local discovery and
        // pkarr-over-Mainline-DHT lookup are added explicitly, as the
        // old address-lookup-mdns / address-lookup-pkarr-dht features did.
        let endpoint = Endpoint::builder(presets::N0)
            .secret_key(self.secret_key.clone())
            .alpns(vec![YZCHAT_ALPN.to_vec()])
            .address_lookup(MdnsAddressLookup::builder())
            .address_lookup(DhtAddressLookup::builder())
            .bind()
            .await
            .map_err(|e| Error::Iroh(e.to_string()))?;

        let handler = YzchatProtocol {
            state: HandlerState {
                peers: self.peers.clone(),
                connections: self.connections.clone(),
                event_tx: self.event_tx.clone(),
                signaling: self.signaling.clone(),
            },
        };
        let router = Router::builder(endpoint.clone())
            .accept(YZCHAT_ALPN, handler)
            .spawn();

        info!(node_id = %self.node_id, "P2P endpoint started");

        self.endpoint = Some(endpoint);
        self.router = Some(router);
        self.spawn_forwarders();

        Ok(())
    }

    /// Spawn the signaling transport and event forwarding tasks once.
    /// They keep running across stop/start cycles: while stopped,
    /// outgoing signaling fails per-message with an error event
    /// instead of queueing silently, and both tasks end when the
    /// manager (and its channel senders) are dropped.
    fn spawn_forwarders(&mut self) {
        if !self.forwarder_tasks.is_empty() {
            return;
        }
        if let Some(mut outgoing_rx) = self.signaling_outgoing_rx.take() {
            let connections = self.connections.clone();
            let event_tx = self.event_tx.clone();
            self.forwarder_tasks.push(tokio::spawn(async move {
                while let Some((peer_id, message)) = outgoing_rx.recv().await {
                    let call_id = message.call_id().to_string();
                    let result = match serde_json::to_vec(&message) {
                        Ok(json) => {
                            send_framed(&connections, &peer_id, FRAME_SIGNALING, &json).await
                        }
                        Err(e) => Err(Error::Serialization(e.to_string())),
                    };
                    if let Err(error) = result {
                        warn!(call_id, error = %error, "Failed to deliver signaling message");
                        if let Some(tx) = &event_tx {
                            let _ = tx.send(P2PEvent::Signaling(SignalingEvent::Error {
                                call_id,
                                error: SignalingError::from(error),
                            }));
                        }
                    }
                }
            }));
        }
        if let Some(mut signaling_event_rx) = self.signaling_event_rx.take() {
            let event_tx = self.event_tx.clone();
            self.forwarder_tasks.push(tokio::spawn(async move {
                while let Some(event) = signaling_event_rx.recv().await {
                    if let Some(tx) = &event_tx {
                        if tx.send(P2PEvent::Signaling(event)).is_err() {
                            break;
                        }
                    }
                }
            }));
        }
    }

    /// Stop the P2P endpoint.
    ///
    /// # Errors
    /// Currently infallible; returns `Result` for API stability.
    pub async fn stop(&mut self) -> Result<()> {
        // Close all connections
        let mut connections = self.connections.write().await;
        for (_, conn) in connections.drain() {
            conn.connection.close(VarInt::from_u32(0), b"shutdown");
        }
        drop(connections);
        self.peers.clear();

        if let Some(router) = self.router.take() {
            let _ = router.shutdown().await;
        }
        if let Some(endpoint) = self.endpoint.take() {
            endpoint.close().await;
        }
        info!("P2P endpoint stopped");
        Ok(())
    }

    /// Check if the manager is running.
    #[must_use]
    pub const fn is_running(&self) -> bool {
        self.endpoint.is_some()
    }

    /// Connect to a peer by endpoint id.
    ///
    /// # Errors
    /// Returns [`Error::NotStarted`] if the endpoint is not running,
    /// or [`Error::ConnectionFailed`] if the peer cannot be reached
    /// or the handshake fails.
    pub async fn connect(&self, peer_node_id: Vec<u8>) -> Result<()> {
        let endpoint = self.endpoint.as_ref().ok_or(Error::NotStarted)?;
        let peer_id_bytes: [u8; 32] = peer_node_id
            .as_slice()
            .try_into()
            .map_err(|_| Error::Other("Invalid peer node ID".into()))?;
        let endpoint_id = EndpointId::from_bytes(&peer_id_bytes)
            .map_err(|_| Error::Other("Invalid peer node ID".into()))?;

        // Connect directly using the endpoint; address lookup (DNS,
        // mDNS, Mainline DHT) resolves the endpoint id to addresses.
        let connection = endpoint
            .connect(endpoint_id, YZCHAT_ALPN)
            .await
            .map_err(|e| Error::ConnectionFailed {
                reason: e.to_string(),
            })?;

        // Open a bidirectional stream for yzchat protocol
        let (mut send, mut recv) =
            connection
                .open_bi()
                .await
                .map_err(|e| Error::ConnectionFailed {
                    reason: e.to_string(),
                })?;

        // Send initial handshake
        send.write_all(HANDSHAKE)
            .await
            .map_err(|e| Error::SendFailed {
                reason: e.to_string(),
            })?;
        send.finish().map_err(|e| Error::SendFailed {
            reason: e.to_string(),
        })?;

        // Read handshake response
        let mut buf = vec![0u8; HANDSHAKE.len()];
        recv.read_exact(&mut buf)
            .await
            .map_err(|e| Error::TransportError {
                reason: e.to_string(),
            })?;

        if buf != HANDSHAKE {
            return Err(Error::ConnectionFailed {
                reason: "Invalid handshake".into(),
            });
        }

        let peer = Peer {
            node_id: peer_node_id.clone(),
            name: None,
            connected_at: Some(now_unix()),
        };
        self.peers.insert(peer_node_id.clone(), peer.clone());

        // Store connection
        let peer_conn = PeerConnection {
            connection: connection.clone(),
        };
        self.connections
            .write()
            .await
            .insert(peer_node_id.clone(), peer_conn);

        if let Some(tx) = &self.event_tx {
            let _ = tx.send(P2PEvent::PeerConnected(peer));
        }

        // Spawn task to handle incoming messages on this connection
        spawn_message_handler(
            connection,
            peer_node_id,
            self.event_tx.clone(),
            self.signaling.clone(),
        );

        Ok(())
    }

    /// Disconnect from a peer.
    ///
    /// # Errors
    /// Returns [`Error::PeerNotFound`] if the peer is not connected.
    pub async fn disconnect(&self, peer_node_id: Vec<u8>) -> Result<()> {
        if self.peers.remove(&peer_node_id).is_some() {
            // Close connection
            let conn = self.connections.write().await.remove(&peer_node_id);
            if let Some(conn) = conn {
                conn.connection.close(VarInt::from_u32(0), b"disconnect");
            }

            if let Some(tx) = &self.event_tx {
                let _ = tx.send(P2PEvent::PeerDisconnected(peer_node_id));
            }
            Ok(())
        } else {
            Err(Error::PeerNotFound)
        }
    }

    /// Check if connected to a peer.
    #[must_use]
    pub fn is_connected(&self, peer_node_id: &[u8]) -> bool {
        self.peers.contains_key(peer_node_id)
    }

    /// List currently connected peer node IDs.
    #[must_use]
    pub fn peers(&self) -> Vec<Vec<u8>> {
        self.peers.iter().map(|entry| entry.key().clone()).collect()
    }

    /// List currently connected peers with connection metadata.
    #[must_use]
    pub fn peer_list(&self) -> Vec<Peer> {
        self.peers
            .iter()
            .map(|entry| entry.value().clone())
            .collect()
    }

    /// Send a message to a connected peer.
    ///
    /// # Errors
    /// Returns [`Error::PeerNotConnected`] if there is no connection
    /// to the peer, or [`Error::SendFailed`] if writing fails.
    pub async fn send(&self, peer_node_id: Vec<u8>, payload: &[u8]) -> Result<()> {
        send_framed(&self.connections, &peer_node_id, FRAME_MESSAGE, payload).await
    }

    /// Send a signaling message to a peer
    ///
    /// # Errors
    /// Returns [`Error::Serialization`] if the message cannot be
    /// serialized, or the errors of [`Self::send`].
    pub async fn send_signaling(
        &self,
        peer_node_id: Vec<u8>,
        message: SignalingMessage,
    ) -> Result<()> {
        let json = serde_json::to_vec(&message).map_err(|e| Error::Serialization(e.to_string()))?;
        send_framed(&self.connections, &peer_node_id, FRAME_SIGNALING, &json).await
    }

    /// Get the event receiver for callbacks.
    pub const fn take_event_receiver(&mut self) -> Option<mpsc::UnboundedReceiver<P2PEvent>> {
        self.event_rx.take()
    }
}

impl Default for P2PManager {
    fn default() -> Self {
        Self::new().expect("P2P manager creation is infallible")
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Write one length-prefixed, frame-typed payload to a peer on a
/// fresh bidirectional QUIC stream. The receiving side accepts
/// streams in its dispatch loop and reads one payload from each.
///
/// # Errors
/// Returns [`Error::PeerNotConnected`] if there is no connection to
/// the peer, or [`Error::SendFailed`] if writing fails.
async fn send_framed(
    connections: &RwLock<HashMap<Vec<u8>, PeerConnection>>,
    peer_node_id: &[u8],
    frame_type: u8,
    payload: &[u8],
) -> Result<()> {
    let framed_len = payload
        .len()
        .checked_add(1)
        .ok_or_else(|| Error::SendFailed {
            reason: "payload too large".into(),
        })?;
    let len = u32::try_from(framed_len).map_err(|_| Error::SendFailed {
        reason: "payload too large".into(),
    })?;
    if len > MAX_MESSAGE_LEN {
        return Err(Error::SendFailed {
            reason: "payload too large".into(),
        });
    }
    // Clone the connection handle so the lock is not held across
    // the network writes.
    let connection = {
        let connections = connections.read().await;
        connections
            .get(peer_node_id)
            .map(|conn| conn.connection.clone())
            .ok_or(Error::PeerNotConnected)?
    };
    let (mut send_stream, _recv_stream) =
        connection.open_bi().await.map_err(|e| Error::SendFailed {
            reason: e.to_string(),
        })?;
    send_stream
        .write_all(&len.to_be_bytes())
        .await
        .map_err(|e| Error::SendFailed {
            reason: e.to_string(),
        })?;
    send_stream
        .write_all(&[frame_type])
        .await
        .map_err(|e| Error::SendFailed {
            reason: e.to_string(),
        })?;
    send_stream
        .write_all(payload)
        .await
        .map_err(|e| Error::SendFailed {
            reason: e.to_string(),
        })?;
    send_stream.finish().map_err(|e| Error::SendFailed {
        reason: e.to_string(),
    })?;
    Ok(())
}

/// Handle one incoming connection: handshake, register the peer, then
/// dispatch length-prefixed messages until the connection closes.
async fn handle_incoming(state: HandlerState, connection: Connection) {
    let remote_node_id = connection.remote_id().as_bytes().to_vec();
    debug!(peer = %connection.remote_id(), "Accepted incoming connection");

    // The initiator opens the first bidirectional stream and writes the
    // handshake banner; reply on the same stream.
    let (mut send, mut recv) = match connection.accept_bi().await {
        Ok(streams) => streams,
        Err(e) => {
            warn!(error = %e, "Failed to accept handshake stream");
            return;
        }
    };

    let mut buf = vec![0u8; HANDSHAKE.len()];
    if let Err(e) = recv.read_exact(&mut buf).await {
        warn!(error = %e, "Failed to read handshake");
        return;
    }
    if buf != HANDSHAKE {
        warn!("Invalid handshake from peer");
        return;
    }
    if let Err(e) = send.write_all(HANDSHAKE).await {
        warn!(error = %e, "Failed to send handshake response");
        return;
    }
    if let Err(e) = send.finish() {
        warn!(error = %e, "Failed to finish handshake stream");
        return;
    }

    let peer = Peer {
        node_id: remote_node_id.clone(),
        name: None,
        connected_at: Some(now_unix()),
    };
    state.peers.insert(remote_node_id.clone(), peer.clone());

    if let Some(tx) = &state.event_tx {
        let _ = tx.send(P2PEvent::PeerConnected(peer));
    }

    // Store connection
    let peer_conn = PeerConnection {
        connection: connection.clone(),
    };
    state
        .connections
        .write()
        .await
        .insert(remote_node_id.clone(), peer_conn);

    // Handle incoming streams
    dispatch_incoming_streams(connection, remote_node_id, state.event_tx, state.signaling).await;
}

/// Spawn a task to handle incoming messages on an outgoing connection.
fn spawn_message_handler(
    connection: Connection,
    peer_node_id: Vec<u8>,
    event_tx: Option<mpsc::UnboundedSender<P2PEvent>>,
    signaling: Arc<SignalingManager>,
) {
    tokio::spawn(async move {
        dispatch_incoming_streams(connection, peer_node_id, event_tx, signaling).await;
    });
}

/// Accept bidirectional streams on a connection and dispatch each
/// length-prefixed message to signaling or the event channel.
async fn dispatch_incoming_streams(
    connection: Connection,
    peer_node_id: Vec<u8>,
    event_tx: Option<mpsc::UnboundedSender<P2PEvent>>,
    signaling: Arc<SignalingManager>,
) {
    loop {
        let Ok((_send, mut recv)) = connection.accept_bi().await else {
            break; // Connection closed
        };

        // Read message length
        let mut len_buf = [0u8; 4];
        if recv.read_exact(&mut len_buf).await.is_err() {
            break;
        }
        let len = u32::from_be_bytes(len_buf);
        if len > MAX_MESSAGE_LEN {
            warn!(len, "Incoming message exceeds size limit, closing");
            break;
        }
        let len = usize::try_from(len).unwrap_or(usize::MAX);

        // Read message payload (frame type byte + body)
        let mut msg_buf = vec![0u8; len];
        if recv.read_exact(&mut msg_buf).await.is_err() {
            break;
        }
        let Some((&frame_type, payload)) = msg_buf.split_first() else {
            warn!("Empty frame from peer, dropping");
            continue;
        };
        let payload = payload.to_vec();

        match frame_type {
            FRAME_SIGNALING => {
                if let Err(e) = signaling
                    .handle_signaling_message(IncomingMessage {
                        from: peer_node_id.clone(),
                        payload,
                    })
                    .await
                {
                    warn!(error = %e, "Failed to handle signaling message");
                }
            }
            FRAME_MESSAGE => {
                if let Some(tx) = &event_tx {
                    let _ = tx.send(P2PEvent::IncomingMessage(IncomingMessage {
                        from: peer_node_id.clone(),
                        payload,
                    }));
                }
            }
            other => {
                warn!(frame_type = other, "Unknown frame type from peer, dropping");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn manager_creation() {
        let manager = P2PManager::new().unwrap();
        assert_eq!(manager.node_id().len(), 32);
        assert!(!manager.is_running());
    }

    #[tokio::test]
    async fn start_stop() {
        let mut manager = P2PManager::new().unwrap();
        manager.start().await.unwrap();
        assert!(manager.is_running());
        manager.stop().await.unwrap();
        assert!(!manager.is_running());
    }

    #[tokio::test]
    async fn secret_key_roundtrip_keeps_node_id() {
        let manager = P2PManager::new().unwrap();
        let restored = P2PManager::with_secret_key(manager.export_secret_key()).unwrap();
        assert_eq!(manager.node_id(), restored.node_id());
    }

    #[tokio::test]
    async fn signaling_initiate_call() {
        let manager = P2PManager::new().unwrap();
        let signaling = manager.signaling();

        let call_id = signaling
            .initiate_call(
                vec![4, 5, 6],
                CallType::Voice,
                "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\n".to_string(),
                vec![],
            )
            .await
            .unwrap();

        let call = signaling.get_call(&call_id).await.unwrap();
        assert_eq!(call.state, CallState::Ringing);
        assert_eq!(call.call_type, CallType::Voice);
    }
}
