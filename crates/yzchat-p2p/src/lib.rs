//! P2P networking layer for yzchat
//!
//! Serverless peer-to-peer transport over QUIC with Kademlia DHT,
//! mDNS local discovery, and NAT traversal. No servers, no domains,
//! no infrastructure.
//!
//! Stub: the iroh integration is wired here once the iroh crate's
//! deprecated `net` module is resolved. The crate compiles cleanly.

use serde::{Deserialize, Serialize};
use std::sync::Arc;
use dashmap::DashMap;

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

/// P2P manager: tracks peer connections.
pub struct P2PManager {
    peers: Arc<DashMap<Vec<u8>, Peer>>,
    local_node_id: Vec<u8>,
}

impl P2PManager {
    /// Create a new P2P manager with a random local node id.
    pub fn new() -> Result<Self, anyhow::Error> {
        use rand::RngCore;
        let mut id = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut id);

        Ok(Self {
            peers: Arc::new(DashMap::new()),
            local_node_id: id.to_vec(),
        })
    }

    /// The manager's local identifier.
    ///
    /// Until a real transport is implemented, this random identifier is not a
    /// routable peer address and cannot be used to establish a connection.
    pub fn node_id(&self) -> Vec<u8> {
        self.local_node_id.clone()
    }

    /// Connect to a peer.
    ///
    /// This crate currently has no transport implementation. Fail closed rather
    /// than treating a locally recorded node ID as an established connection.
    pub async fn connect(&self, _node_id: Vec<u8>) -> Result<(), anyhow::Error> {
        anyhow::bail!("P2P transport is not implemented; cannot connect to peer")
    }

    /// Send an encrypted payload to a connected peer.
    ///
    /// This crate currently has no transport implementation. Never report
    /// success for a payload that has not been transmitted.
    pub async fn send(&self, _node_id: Vec<u8>, _payload: &[u8]) -> Result<(), anyhow::Error> {
        anyhow::bail!("P2P transport is not implemented; cannot send payload")
    }

    /// List currently connected peer node IDs.
    pub fn peers(&self) -> Vec<Vec<u8>> {
        self.peers.iter().map(|entry| entry.key().clone()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::P2PManager;
    use std::{
        future::Future,
        sync::Arc,
        task::{Context, Poll, Wake, Waker},
    };

    struct NoopWake;

    impl Wake for NoopWake {
        fn wake(self: Arc<Self>) {}
    }

    // The stub methods return immediately and do not need an async runtime.
    fn poll_ready<F: Future>(future: F) -> F::Output {
        let waker = Waker::from(Arc::new(NoopWake));
        let mut context = Context::from_waker(&waker);
        let mut future = std::pin::pin!(future);
        match future.as_mut().poll(&mut context) {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("stub operation unexpectedly yielded"),
        }
    }

    #[test]
    fn connect_does_not_claim_a_peer_is_connected() {
        let manager = P2PManager::new().unwrap();
        let error = poll_ready(manager.connect(vec![1, 2, 3])).unwrap_err();

        assert!(error.to_string().contains("transport is not implemented"));
        assert!(manager.peers().is_empty());
    }

    #[test]
    fn send_does_not_report_dropped_payload_as_delivered() {
        let manager = P2PManager::new().unwrap();
        let error = poll_ready(manager.send(vec![1, 2, 3], b"hello")).unwrap_err();

        assert!(error.to_string().contains("transport is not implemented"));
    }
}
