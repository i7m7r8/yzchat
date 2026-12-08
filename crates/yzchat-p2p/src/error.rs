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

/// Signaling-specific errors
#[derive(Error, Debug)]
pub enum SignalingError {
    #[error("Signaling not started")]
    NotStarted,

    #[error("Peer not found")]
    PeerNotFound,

    #[error("Invalid state: current={current}, expected={expected}")]
    InvalidState { current: String, expected: String },

    #[error("Serialization error: {reason}")]
    SerializationError { reason: String },

    #[error("Send failed: {reason}")]
    SendFailed { reason: String },

    #[error("Iroh error: {0}")]
    Iroh(#[from] iroh::Error),

    #[error("Other error: {0}")]
    Other(#[from] anyhow::Error),
}

impl From<Error> for SignalingError {
    fn from(err: Error) -> Self {
        match err {
            Error::NotStarted => SignalingError::NotStarted,
            Error::PeerNotFound => SignalingError::PeerNotFound,
            Error::Serialization(e) => SignalingError::SerializationError { reason: e.to_string() },
            Error::SendFailed { reason } => SignalingError::SendFailed { reason },
            Error::Iroh(e) => SignalingError::Iroh(e),
            _ => SignalingError::Other(err.into()),
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;
pub type SignalingResult<T> = std::result::Result<T, SignalingError>;
