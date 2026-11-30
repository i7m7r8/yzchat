//! Media and calling for yzchat.
//!
//! - Audio: Opus, 48 kHz, via the `opus` crate (`audio.rs`); device
//!   input/output via `cpal` (`AudioDevice`, `AudioInput`,
//!   `AudioOutput`) on desktop and via `AAudio` (`android_audio.rs`)
//!   on Android, behind the `MicSource` / `SpeakerSink` traits.
//! - Video: up to 4K (3840x2160) at up to 60 fps — the *configuration*
//!   supports it; whether a given device can capture/encode 4K
//!   depends on its camera and hardware encoder, and is not claimed
//!   otherwise. See `video.rs`.
//! - Calls: WebRTC via the `webrtc` crate (0.21, `PeerConnectionBuilder`
//!   API), with signalling carried over the P2P messaging layer —
//!   there is no call server. ICE uses the public STUN server by
//!   default (NAT discovery only, no media relayed) plus an
//!   optional user-configured TURN relay. See `webrtc.rs`.
//! - Capture: real backends behind the `VideoCapture` /
//!   `ScreenCapture` traits — `NokhwaCamera` (nokhwa) for cameras
//!   and `XcapScreen` (xcap) for screens on desktop;
//!   `AndroidCamera` (native Camera2 NDK API) for cameras on
//!   Android and `ChannelScreenCapture` (`MediaProjection` frames
//!   from `yzchat-app`) for screens on Android. When no device
//!   exists they return `CaptureError::Unavailable` with the
//!   underlying error text. See `capture.rs`.
//! - Call media pipeline (`pipeline.rs`): `MediaPipeline` wires
//!   the microphone (Opus encode -> audio RTP track), the remote
//!   track sink (Opus decode -> speaker), the camera / screen
//!   capture (local preview) and the remote video payloads into
//!   one start/stop unit. Video over the VP8 track is the one
//!   gap: there is no VP8 encoder/decoder in pure Rust in this
//!   tree (no `libvpx` headers on the build machine, no
//!   pure-Rust VP8 codec), so camera frames are captured and
//!   previewed but not yet VP8-encoded onto the track, and remote
//!   VP8 payloads are received and counted but not decoded.
//!
//! Call state machine: Idle -> Ringing -> Connecting -> Connected ->
//! Ended, with mute / camera / screen-share toggles at any point
//! after Ringing. A call that stays Ringing or Connecting past
//! `RING_TIMEOUT_MILLIS` (45 s) must be failed by the app.

pub mod audio;
pub mod call;
pub mod capture;
pub mod pipeline;
pub mod video;
pub mod webrtc;

#[cfg(target_os = "android")]
pub mod android_audio;
#[cfg(target_os = "android")]
pub mod android_camera;

/// Re-exported so callers can hold a peer connection in shared state.
pub use ::webrtc::peer_connection::PeerConnection;
#[cfg(target_os = "android")]
pub use android_camera::AndroidCamera;
pub use audio::{
    create_mic, create_speaker, list_input_devices, list_output_devices, AudioDevice, AudioInput,
    AudioOutput, MicSource, OpusAudio, SpeakerSink, AUDIO_FRAME_MILLIS, OPUS_SAMPLE_RATE,
};
pub use call::{CallDirection, CallId, CallSession, CallState, MediaKind, RING_TIMEOUT_MILLIS};
pub use capture::{
    create_camera, create_camera_back, create_screen_capture, list_cameras, list_screens,
    CaptureError, ChannelScreenCapture, ScreenCapture, ScreenCaptureAdapter, VideoCapture,
};
#[cfg(not(target_os = "android"))]
pub use capture::{NokhwaCamera, XcapScreen};
pub use pipeline::{MediaPipeline, PipelineConfig, ScreenCaptureFactory};
pub use video::{
    yuv420_to_rgba, TestPatternSource, VideoConfig, VideoFrame, VideoQuality, YuvPlane,
};
pub use webrtc::{
    add_audio_track, add_video_track, create_answer, create_offer, create_peer_connection,
    create_peer_connection_configured, create_peer_connection_with_sink, handle_answer,
    handle_ice_candidate, set_remote_offer, CallEventHandler, CallSignaling, IceConfig,
    RemoteTrackSink, SdpOffer, TurnConfig, DEFAULT_STUN_URL,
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
