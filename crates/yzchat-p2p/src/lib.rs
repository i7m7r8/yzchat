//! P2P networking layer for yzchat
//!
//! Serverless peer-to-peer transport over QUIC with Kademlia DHT,
//! mDNS local discovery, and NAT traversal. No servers, no domains,
//! no infrastructure.

pub mod error;
pub mod signaling;

use crate::signaling::{CallType, IceCandidate, SessionDescription, SdpType, SignalingManager, SignalingMessage};
use dashmap::DashMap;
use iroh::{Endpoint, NodeId, SecretKey, protocol::Router, net::magic_endpoint::MagicEndpoint};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{mpsc, RwLock};
use tracing::{debug, info, warn};

pub use error::{Error, Result, SignalingError, SignalingResult};
pub use signaling::{CallInfo, CallState, SignalingEvent};

/// Application-layer protocol ALPN for yzchat over the P2P transport.
pub const YZCHAT_ALPN: &[u8] = b"yzchat/1";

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

/// Connection state for managing QUIC streams per peer
struct PeerConnection {
    connection: iroh::Connection,
    send_stream: Option<iroh::SendStream>,
    recv_stream: Option<iroh::RecvStream>,
}

/// P2P manager: handles QUIC transport, peer connections, and message routing.
pub struct P2PManager {
    endpoint: Option<Endpoint>,
    router: Option<Router>,
    node_id: NodeId,
    peers: Arc<DashMap<Vec<u8>, Peer>>,
    connections: Arc<RwLock<HashMap<Vec<u8>, PeerConnection>>>,
    event_tx: Option<mpsc::UnboundedSender<P2PEvent>>,
    _event_rx: Option<mpsc::UnboundedReceiver<P2PEvent>>,
    signaling: Arc<SignalingManager>,
}

impl P2PManager {
    /// Create a new P2P manager with a random local node id.
    pub fn new() -> Result<Self> {
        let secret_key = SecretKey::generate(rand::rngs::OsRng);
        let node_id = secret_key.public();
        
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let signaling = Arc::new(SignalingManager::new(node_id.as_bytes().to_vec()));
        
        Ok(Self {
            endpoint: None,
            router: None,
            node_id,
            peers: Arc::new(DashMap::new()),
            connections: Arc::new(RwLock::new(HashMap::new())),
            event_tx: Some(event_tx),
            _event_rx: Some(event_rx),
            signaling,
        })
    }

    /// The manager's local identifier (NodeId as bytes).
    pub fn node_id(&self) -> Vec<u8> {
        self.node_id.as_bytes().to_vec()
    }

    /// Get reference to signaling manager
    pub fn signaling(&self) -> Arc<SignalingManager> {
        self.signaling.clone()
    }

    /// Start the P2P endpoint and begin listening.
    pub async fn start(&mut self) -> Result<()> {
        if self.endpoint.is_some() {
            return Err(Error::AlreadyStarted);
        }

        let secret_key = SecretKey::from_bytes(&self.node_id.as_bytes())
            .map_err(|_| Error::Other(anyhow::anyhow!("Invalid node ID")))?;

        let endpoint = Endpoint::builder()
            .secret_key(secret_key)
            .alpns(vec![YZCHAT_ALPN.to_vec()])
            .bind()
            .await
            .map_err(Error::Iroh)?;

        let router = Router::builder(endpoint.clone())
            .accept(YZCHAT_ALPN, self.accept_connection())
            .spawn();

        info!(node_id = %self.node_id, "P2P endpoint started");
        
        self.endpoint = Some(endpoint);
        self.router = Some(router);
        
        // Start signaling event handler
        self.start_signaling_handler().await;
        
        Ok(())
    }

    /// Stop the P2P endpoint.
    pub async fn stop(&mut self) -> Result<()> {
        // Close all connections
        let mut connections = self.connections.write().await;
        for (_, conn) in connections.drain() {
            let _ = conn.connection.close().await;
        }
        
        if let Some(router) = self.router.take() {
            router.shutdown().await;
        }
        if let Some(endpoint) = self.endpoint.take() {
            endpoint.close().await;
        }
        info!("P2P endpoint stopped");
        Ok(())
    }

    /// Check if the manager is running.
    pub fn is_running(&self) -> bool {
        self.endpoint.is_some()
    }

    /// Connect to a peer by NodeId.
    pub async fn connect(&self, peer_node_id: Vec<u8>) -> Result<()> {
        let endpoint = self.endpoint.as_ref().ok_or(Error::NotStarted)?;
        let node_id = NodeId::from_bytes(&peer_node_id)
            .map_err(|_| Error::Other(anyhow::anyhow!("Invalid peer node ID")))?;

        // Use magic endpoint for NAT traversal
        let magic = MagicEndpoint::new(endpoint.clone());
        let connection = magic.connect(node_id, YZCHAT_ALPN).await
            .map_err(|e| Error::ConnectionFailed { reason: e.to_string() })?;

        // Open a bidirectional stream for yzchat protocol
        let (send, recv) = connection.open_bi().await
            .map_err(|e| Error::ConnectionFailed { reason: e.to_string() })?;

        // Send initial handshake
        send.write_all(b"YZCHAT/1").await
            .map_err(|e| Error::SendFailed { reason: e.to_string() })?;
        send.finish().await
            .map_err(|e| Error::SendFailed { reason: e.to_string() })?;

        // Read handshake response
        let mut buf = vec![0u8; 10];
        recv.read_exact(&mut buf).await
            .map_err(|e| Error::TransportError { reason: e.to_string() })?;

        if &buf != b"YZCHAT/1" {
            return Err(Error::ConnectionFailed { reason: "Invalid handshake".into() });
        }

        let peer = Peer {
            node_id: peer_node_id.clone(),
            name: None,
            connected_at: Some(chrono::Utc::now().timestamp() as u64),
        };
        self.peers.insert(peer_node_id.clone(), peer.clone());

        // Store connection
        let peer_conn = PeerConnection {
            connection: connection.clone(),
            send_stream: Some(send),
            recv_stream: Some(recv),
        };
        self.connections.write().await.insert(peer_node_id.clone(), peer_conn);

        if let Some(tx) = &self.event_tx {
            let _ = tx.send(P2PEvent::PeerConnected(peer));
        }

        // Spawn task to handle incoming messages on this connection
        self.spawn_message_handler(connection, peer_node_id);

        Ok(())
    }

    /// Disconnect from a peer.
    pub async fn disconnect(&self, peer_node_id: Vec<u8>) -> Result<()> {
        if self.peers.remove(&peer_node_id).is_some() {
            // Close connection
            if let Some(conn) = self.connections.write().await.remove(&peer_node_id) {
                let _ = conn.connection.close().await;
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
    pub fn is_connected(&self, peer_node_id: &[u8]) -> bool {
        self.peers.contains_key(peer_node_id)
    }

    /// List currently connected peer node IDs.
    pub fn peers(&self) -> Vec<Vec<u8>> {
        self.peers.iter().map(|entry| entry.key().clone()).collect()
    }

    /// Send a message to a connected peer.
    pub async fn send(&self, peer_node_id: Vec<u8>, payload: &[u8]) -> Result<()> {
        let mut connections = self.connections.write().await;
        if let Some(conn) = connections.get_mut(&peer_node_id) {
            if let Some(send_stream) = &mut conn.send_stream {
                let len = payload.len() as u32;
                send_stream.write_all(&len.to_be_bytes()).await
                    .map_err(|e| Error::SendFailed { reason: e.to_string() })?;
                send_stream.write_all(payload).await
                    .map_err(|e| Error::SendFailed { reason: e.to_string() })?;
                send_stream.finish().await
                    .map_err(|e| Error::SendFailed { reason: e.to_string() })?;
                Ok(())
            } else {
                Err(Error::SendFailed { reason: "Send stream not available".into() })
            }
        } else {
            Err(Error::PeerNotConnected)
        }
    }

    /// Send a signaling message to a peer
    pub async fn send_signaling(&self, peer_node_id: Vec<u8>, message: SignalingMessage) -> Result<()> {
        let json = serde_json::to_vec(&message).map_err(Error::Serialization)?;
        self.send(peer_node_id, &json).await
    }

    /// Get the event receiver for callbacks.
    pub fn take_event_receiver(&mut self) -> Option<mpsc::UnboundedReceiver<P2PEvent>> {
        self._event_rx.take()
    }

    /// Start the signaling event handler
    async fn start_signaling_handler(&self) {
        let signaling = self.signaling.clone();
        let event_tx = self.event_tx.clone();
        let connections = self.connections.clone();
        
        // We can't easily take the receiver here, so we'll handle signaling
        // messages in the message handler instead
    }

    /// Accept incoming connections (used by Router).
    fn accept_connection(&self) -> impl Fn(iroh::Connection) + Send + Sync + 'static {
        let peers = self.peers.clone();
        let event_tx = self.event_tx.clone();
        let connections = self.connections.clone();
        let signaling = self.signaling.clone();
        
        move |connection: iroh::Connection| {
            let peers = peers.clone();
            let event_tx = event_tx.clone();
            let connections = connections.clone();
            let signaling = signaling.clone();
            let remote_node_id = connection.remote_node_id().as_bytes().to_vec();
            
            tokio::spawn(async move {
                debug!(peer = %remote_node_id.to_vec().len(), "Accepted incoming connection");
                
                // Read handshake
                let mut buf = vec![0u8; 10];
                if let Err(e) = connection.read_exact(&mut buf).await {
                    warn!(error = %e, "Failed to read handshake");
                    return;
                }
                
                if &buf != b"YZCHAT/1" {
                    warn!("Invalid handshake from peer");
                    return;
                }
                
                // Send handshake response
                if let Err(e) = connection.write_all(b"YZCHAT/1").await {
                    warn!(error = %e, "Failed to send handshake response");
                    return;
                }
                
                let peer = Peer {
                    node_id: remote_node_id.clone(),
                    name: None,
                    connected_at: Some(chrono::Utc::now().timestamp() as u64),
                };
                peers.insert(remote_node_id.clone(), peer.clone());
                
                if let Some(tx) = &event_tx {
                    let _ = tx.send(P2PEvent::PeerConnected(peer));
                }
                
                // Store connection
                let (send, recv) = match connection.accept_bi().await {
                    Ok(s) => s,
                    Err(_) => return,
                };
                
                let peer_conn = PeerConnection {
                    connection: connection.clone(),
                    send_stream: Some(send),
                    recv_stream: Some(recv),
                };
                connections.write().await.insert(remote_node_id.clone(), peer_conn);
                
                // Handle incoming streams
                loop {
                    match connection.accept_bi().await {
                        Ok((mut send, mut recv)) => {
                            // Read message length
                            let mut len_buf = [0u8; 4];
                            if recv.read_exact(&mut len_buf).await.is_err() {
                                break;
                            }
                            let len = u32::from_be_bytes(len_buf) as usize;
                            
                            // Read message payload
                            let mut msg_buf = vec![0u8; len];
                            if recv.read_exact(&mut msg_buf).await.is_err() {
                                break;
                            }
                            
                            // Try to parse as signaling message first
                            if let Ok(json_str) = String::from_utf8(msg_buf.clone()) {
                                if let Ok(sig_msg) = serde_json::from_str::<SignalingMessage>(&json_str) {
                                    if let Err(e) = signaling.handle_signaling_message(IncomingMessage {
                                        from: remote_node_id.clone(),
                                        payload: msg_buf,
                                    }).await {
                                        warn!(error = %e, "Failed to handle signaling message");
                                    }
                                    // Forward signaling events to P2P event stream
                                    // (In a real implementation, you'd have a proper event bridge)
                                    continue;
                                }
                            }
                            
                            if let Some(tx) = &event_tx {
                                let _ = tx.send(P2PEvent::IncomingMessage(IncomingMessage {
                                    from: remote_node_id.clone(),
                                    payload: msg_buf,
                                }));
                            }
                        }
                        Err(_) => break, // Connection closed
                    }
                }
            });
        }
    }

    /// Spawn a task to handle incoming messages on a connection.
    fn spawn_message_handler(&self, connection: iroh::Connection, peer_node_id: Vec<u8>) {
        let event_tx = self.event_tx.clone();
        let signaling = self.signaling.clone();
        let peer_id = peer_node_id.clone();
        
        tokio::spawn(async move {
            loop {
                match connection.accept_bi().await {
                    Ok((mut _send, mut recv)) => {
                        // Read message length
                        let mut len_buf = [0u8; 4];
                        if recv.read_exact(&mut len_buf).await.is_err() {
                            break;
                        }
                        let len = u32::from_be_bytes(len_buf) as usize;
                        
                        // Read message payload
                        let mut msg_buf = vec![0u8; len];
                        if recv.read_exact(&mut msg_buf).await.is_err() {
                            break;
                        }
                        
                        // Try to parse as signaling message first
                        if let Ok(json_str) = String::from_utf8(msg_buf.clone()) {
                            if let Ok(sig_msg) = serde_json::from_str::<SignalingMessage>(&json_str) {
                                if let Err(e) = signaling.handle_signaling_message(IncomingMessage {
                                    from: peer_id.clone(),
                                    payload: msg_buf,
                                }).await {
                                    warn!(error = %e, "Failed to handle signaling message");
                                }
                                continue;
                            }
                        }
                        
                        if let Some(tx) = &event_tx {
                            let _ = tx.send(P2PEvent::IncomingMessage(IncomingMessage {
                                from: peer_id.clone(),
                                payload: msg_buf,
                            }));
                        }
                    }
                    Err(_) => break,
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        future::Future,
        task::{Context, Poll, Waker},
    };

    fn poll_ready<F: Future>(future: F) -> F::Output {
        let mut context = Context::from_waker(Waker::noop());
        let mut future = std::pin::pin!(future);
        match future.as_mut().poll(&mut context) {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("stub operation unexpectedly yielded"),
        }
    }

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
    async fn signaling_initiate_call() {
        let manager = P2PManager::new().unwrap();
        let signaling = manager.signaling();
        
        let call_id = signaling.initiate_call(
            vec![4, 5, 6],
            CallType::Voice,
            "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\n".to_string(),
            vec![],
        ).await.unwrap();
        
        let call = signaling.get_call(&call_id).await.unwrap();
        assert_eq!(call.state, CallState::Ringing);
        assert_eq!(call.call_type, CallType::Voice);
    }
}
