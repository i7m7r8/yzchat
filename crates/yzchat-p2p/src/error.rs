//! Error types for yzchat-p2p

use thiserror::Error;

#[derive(Error, Debug)]
pub enum Error {
    #[error("P2P manager not started")]
    NotStarted,

    #[error("P2P manager already started")]
    AlreadyStarted,

    #[error("Connection failed: {reason}")]
    ConnectionFailed { reason: String },

    #[error("Peer not found")]
    PeerNotFound,

    #[error("Peer not connected")]
    PeerNotConnected,

    #[error("Send failed: {reason}")]
    SendFailed { reason: String },

    #[error("Transport error: {reason}")]
    TransportError { reason: String },

    #[error("DHT error: {reason}")]
    DhtError { reason: String },

    #[error("NAT traversal failed: {reason}")]
    NatTraversalFailed { reason: String },

    #[error("Iroh error: {0}")]
    Iroh(#[from] iroh::Error),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("Other error: {0}")]
    Other(#[from] anyhow::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
