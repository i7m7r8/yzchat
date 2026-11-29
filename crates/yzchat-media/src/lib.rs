//! Media and calling for yzchat.
//!
//! - Audio: Opus, 48 kHz, via the `opus` crate (`audio.rs`); device
//!   input/output via `cpal` (`AudioDevice`).
//! - Video: up to 4K (3840x2160) at up to 60 fps — the *configuration*
//!   supports it; whether a given device can capture/encode 4K
//!   depends on its camera and hardware encoder, and is not claimed
//!   otherwise. See `video.rs`.
//! - Calls: WebRTC via the `webrtc` crate (0.21, `PeerConnectionBuilder`
//!   API), with signalling carried over the P2P messaging layer —
//!   there is no call server. See `webrtc.rs`.
//! - Capture: real backends behind the `VideoCapture` /
//!   `ScreenCapture` traits — `NokhwaCamera` (nokhwa) for cameras
//!   and `XcapScreen` (xcap) for screens. When no device exists
//!   they return `CaptureError::Unavailable` with the underlying
//!   error text. See `capture.rs`.
//!
//! Call state machine: Idle -> Ringing -> Connecting -> Connected ->
//! Ended, with mute / camera / screen-share toggles at any point
//! after Ringing.

pub mod audio;
pub mod call;
pub mod capture;
pub mod video;
pub mod webrtc;

/// Re-exported so callers can hold a peer connection in shared state.
pub use ::webrtc::peer_connection::PeerConnection;
pub use audio::{
    list_input_devices, list_output_devices, AudioDevice, OpusAudio, AUDIO_FRAME_MILLIS,
    OPUS_SAMPLE_RATE,
};
pub use call::{CallDirection, CallId, CallSession, CallState, MediaKind};
pub use capture::{
    create_camera, create_screen_capture, list_cameras, list_screens, CaptureError, NokhwaCamera,
    ScreenCapture, VideoCapture, XcapScreen,
};
pub use video::{TestPatternSource, VideoConfig, VideoFrame, VideoQuality};
pub use webrtc::{
    add_audio_track, add_video_track, create_answer, create_offer, create_peer_connection,
    create_peer_connection_with_sink, handle_answer, handle_ice_candidate, set_remote_offer,
    CallEventHandler, CallSignaling, RemoteTrackSink, SdpOffer,
};

/// Errors returned by this crate.
#[derive(Debug, thiserror::Error)]
pub enum MediaError {
    /// The underlying media library reported an error.
    #[error("media error: {0}")]
    Media(String),
    /// WebRTC reported an error.
    #[error("webrtc error: {0}")]
    WebRtc(String),
    /// Capture is unavailable on this machine / in this build.
    #[error("capture unavailable: {0}")]
    CaptureUnavailable(String),
    /// No audio device is available, or it could not be opened.
    #[error("audio unavailable: {0}")]
    AudioUnavailable(String),
    /// An invalid call transition or argument.
    #[error("invalid call: {0}")]
    Invalid(String),
}

/// Result type for this crate.
pub type Result<T> = std::result::Result<T, MediaError>;
