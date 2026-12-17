//! Error types for yzchat-media

use thiserror::Error;

#[derive(Error, Debug, Clone)]
pub enum Error {
    #[error("Media manager not initialized")]
    NotInitialized,

    #[error("Encoder error: {reason}")]
    EncoderError { reason: String },

    #[error("Decoder error: {reason}")]
    DecoderError { reason: String },

    #[error("Capture error: {reason}")]
    CaptureError { reason: String },

    #[error("Render error: {reason}")]
    RenderError { reason: String },

    #[error("Unsupported format")]
    UnsupportedFormat,

    #[error("Codec error: {reason}")]
    CodecError { reason: String },

    #[error("Opus error: {0}")]
    Opus(String),

    #[error("IO error: {0}")]
    Io(String),

    #[error("Other error: {0}")]
    Other(String),
}

impl From<opus::Error> for Error {
    fn from(e: opus::Error) -> Self {
        Self::Opus(e.to_string())
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}

impl From<anyhow::Error> for Error {
    fn from(e: anyhow::Error) -> Self {
        Self::Other(format!("{e:#}"))
    }
}

pub type Result<T> = std::result::Result<T, Error>;
