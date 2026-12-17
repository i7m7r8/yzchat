//! Error types for yzchat-p2p
//!
//! Payloads are plain strings so the error types are `Clone`, which the
//! event enums (`P2PEvent`, `SignalingEvent`) require. The previous
//! version wrapped `anyhow::Error` / `io::Error` / `serde_json::Error`
//! (none of which are `Clone`) and `iroh::Error` (removed in iroh 1.x),
//! so the crate did not compile.

use thiserror::Error;

#[derive(Error, Debug, Clone)]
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
    Iroh(String),

    #[error("IO error: {0}")]
    Io(String),

    #[error("Serialization error: {0}")]
    Serialization(String),

    #[error("Other error: {0}")]
    Other(String),
}

/// Signaling-specific errors
#[derive(Error, Debug, Clone)]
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
    Iroh(String),

    #[error("Other error: {0}")]
    Other(String),
}

impl From<Error> for SignalingError {
    fn from(err: Error) -> Self {
        match err {
            Error::NotStarted => Self::NotStarted,
            Error::PeerNotFound => Self::PeerNotFound,
            Error::Serialization(reason) => Self::SerializationError { reason },
            Error::SendFailed { reason } => Self::SendFailed { reason },
            Error::Iroh(reason) => Self::Iroh(reason),
            other => Self::Other(other.to_string()),
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;
pub type SignalingResult<T> = std::result::Result<T, SignalingError>;
