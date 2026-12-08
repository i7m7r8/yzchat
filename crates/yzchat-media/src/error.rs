//! Error types for yzchat-media

use thiserror::Error;

#[derive(Error, Debug)]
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
    Opus(#[from] opus::Error),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Other error: {0}")]
    Other(#[from] anyhow::Error),
}

pub type Result<T> = std::result::Result<T, Error>;
