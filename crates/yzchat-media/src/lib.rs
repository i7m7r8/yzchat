//! Media engine for yzchat: audio/video calls and screenshare
//!
//! Opus audio, AV1/rav1e video, and end-to-end encrypted media frames.
//! Transport is provided by yzchat-p2p (iroh QUIC streams).

pub mod error;

// Anonymous import: rav1e::prelude::Context (the encoder context)
// owns the `Context` name in this module.
use anyhow::Context as _;
use error::{Error, Result};
use rav1e::prelude::*;
use serde::{Deserialize, Serialize};
use tracing::{debug, info};

/// A single Opus-encoded audio frame.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AudioFrame {
    pub sequence: u64,
    pub timestamp: u64,
    pub payload: Vec<u8>,
    pub sample_rate: u32,
    pub channels: u16,
}

/// A single video frame (AV1 encoded via rav1e).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VideoFrame {
    pub sequence: u64,
    pub timestamp: u64,
    pub payload: Vec<u8>,
    pub width: u32,
    pub height: u32,
    pub keyframe: bool,
}

/// A screenshare frame (video with a region hint).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScreenShareFrame {
    pub frame: VideoFrame,
    pub region: Option<Region>,
}

/// Video region (x, y, width, height)
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Region {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// Opus audio encoder/decoder pair for a call.
pub struct AudioCodec {
    encoder: opus::Encoder,
    decoder: opus::Decoder,
    channels: usize,
    sample_rate: u32,
}

impl AudioCodec {
    /// Create an Opus encoder/decoder pair.
    ///
    /// # Errors
    /// Returns an error if `channels_count` is not 1 (mono) or 2
    /// (stereo), or if libopus rejects the sample rate.
    pub fn new(sample_rate: u32, channels_count: u16) -> anyhow::Result<Self> {
        let opus_channels = match channels_count {
            1 => opus::Channels::Mono,
            2 => opus::Channels::Stereo,
            other => anyhow::bail!("unsupported channel count {other}: expected 1 or 2"),
        };
        let channels_count = channels_count as usize;
        let mut encoder = opus::Encoder::new(sample_rate, opus_channels, opus::Application::Audio)
            .context("opus encoder creation failed")?;
        let decoder = opus::Decoder::new(sample_rate, opus_channels)
            .context("opus decoder creation failed")?;

        // Configure for low latency
        encoder.set_bitrate(opus::Bitrate::Bits(64_000)).ok();
        encoder.set_complexity(10).ok();
        encoder.set_signal(opus::Signal::Auto).ok();
        encoder.set_dtx(true).ok();
        encoder.set_inband_fec(true).ok();
        encoder.set_packet_loss_perc(0).ok();

        Ok(Self {
            encoder,
            decoder,
            channels: channels_count,
            sample_rate,
        })
    }

    /// Encode PCM16 samples into an Opus frame.
    ///
    /// # Errors
    /// Returns an error if libopus rejects the frame (e.g. an
    /// unsupported frame size).
    pub fn encode(&mut self, samples: &[i16]) -> anyhow::Result<Vec<u8>> {
        let mut out = vec![0u8; 4096];
        let len = self
            .encoder
            .encode(samples, &mut out)
            .context("opus encode failed")?;
        out.truncate(len);
        debug!(bytes = len, "audio frame encoded");
        Ok(out)
    }

    /// Sample rate this codec was created with.
    #[must_use]
    pub const fn sample_rate(&self) -> u32 {
        self.sample_rate
    }

    /// Channel count this codec was created with (1 or 2).
    #[must_use]
    pub fn channels(&self) -> u16 {
        u16::try_from(self.channels).unwrap_or(2)
    }

    /// Decode an Opus frame into PCM16 samples.
    ///
    /// # Errors
    /// Returns an error if the payload is not a valid Opus packet.
    pub fn decode(&mut self, payload: &[u8]) -> anyhow::Result<Vec<i16>> {
        let max_frames = 960; // 20ms @48k
        let mut out = vec![0i16; max_frames * self.channels];
        let len = self
            .decoder
            .decode(payload, &mut out, false)
            .context("opus decode failed")?;
        out.truncate(len * self.channels);
        Ok(out)
    }
}

/// Rav1e AV1 video encoder.
pub struct VideoEncoder {
    context: Context<u8>,
    width: u32,
    height: u32,
    frame_count: u64,
}

impl VideoEncoder {
    /// Create a new AV1 encoder with the given resolution.
    ///
    /// # Errors
    /// Returns an error if rav1e rejects the encoder configuration.
    pub fn new(width: u32, height: u32, bitrate_kbps: u32) -> anyhow::Result<Self> {
        // Speed preset 6: balanced speed/quality.
        let mut enc = EncoderConfig::with_speed_preset(6);
        enc.width = width as usize;
        enc.height = height as usize;
        enc.bit_depth = 8;
        enc.chroma_sampling = ChromaSampling::Cs420;
        enc.chroma_sample_position = ChromaSamplePosition::Unknown;
        enc.pixel_range = PixelRange::Limited;
        enc.color_description = None;
        enc.mastering_display = None;
        enc.content_light = None;
        enc.still_picture = false;
        enc.tiles = 1;
        enc.tile_rows = 0;
        enc.tile_cols = 0;
        enc.quantizer = 30;
        enc.min_quantizer = 10;
        enc.bitrate = i32::try_from(bitrate_kbps.saturating_mul(1000)).unwrap_or(i32::MAX);
        enc.low_latency = true;
        // Keyframe every ~1s at 30fps.
        enc.min_key_frame_interval = 30;
        enc.max_key_frame_interval = 30;

        let config = Config::new().with_encoder_config(enc);
        let context = config
            .new_context()
            .context("rav1e encoder creation failed")?;

        info!(width, height, bitrate_kbps, "video encoder initialized");

        Ok(Self {
            context,
            width,
            height,
            frame_count: 0,
        })
    }

    /// Encode a YUV420 frame into AV1.
    ///
    /// # Errors
    /// Returns an error if a plane is smaller than the configured
    /// resolution requires, or if rav1e encoding fails.
    pub fn encode(
        &mut self,
        y: &[u8],
        u: &[u8],
        v: &[u8],
        force_keyframe: bool,
    ) -> anyhow::Result<Vec<u8>> {
        let width = self.width as usize;
        let height = self.height as usize;
        let uv_width = width.div_ceil(2);

        let expected_y = width * height;
        let expected_uv = uv_width * height.div_ceil(2);
        anyhow::ensure!(
            y.len() >= expected_y && u.len() >= expected_uv && v.len() >= expected_uv,
            "YUV420 planes too small for {width}x{height}: y={} (need {expected_y}), \
             u={} v={} (need {expected_uv})",
            y.len(),
            u.len(),
            v.len()
        );

        let mut frame = self.context.new_frame();
        frame.planes[0].copy_from_raw_u8(y, width, 1);
        frame.planes[1].copy_from_raw_u8(u, uv_width, 1);
        frame.planes[2].copy_from_raw_u8(v, uv_width, 1);
        for plane in &mut frame.planes {
            plane.pad(width, height);
        }

        if force_keyframe {
            let params = FrameParameters {
                frame_type_override: FrameTypeOverride::Key,
                ..Default::default()
            };
            self.context
                .send_frame((frame, params))
                .context("send frame failed")?;
        } else {
            self.context
                .send_frame(frame)
                .context("send frame failed")?;
        }

        let mut packet_data = Vec::new();
        loop {
            match self.context.receive_packet() {
                Ok(packet) => packet_data.extend_from_slice(&packet.data),
                Err(EncoderStatus::NeedMoreData) => break,
                Err(e) => return Err(e).context("receive packet failed"),
            }
        }

        self.frame_count += 1;
        debug!(
            frame = self.frame_count,
            bytes = packet_data.len(),
            keyframe = force_keyframe,
            "video frame encoded"
        );

        Ok(packet_data)
    }

    #[must_use]
    pub const fn width(&self) -> u32 {
        self.width
    }
    #[must_use]
    pub const fn height(&self) -> u32 {
        self.height
    }
}

/// Media events for callbacks
#[derive(Debug, Clone)]
pub enum MediaEvent {
    AudioFrameReady {
        call_id: String,
        frame: AudioFrame,
    },
    VideoFrameReady {
        call_id: String,
        frame: VideoFrame,
    },
    ScreenShareFrameReady {
        call_id: String,
        frame: ScreenShareFrame,
    },
    AudioFrameDecoded {
        call_id: String,
        samples: Vec<i16>,
    },
    VideoFrameDecoded {
        call_id: String,
        y: Vec<u8>,
        u: Vec<u8>,
        v: Vec<u8>,
    },
    Error {
        call_id: String,
        error: error::Error,
    },
}

/// Media manager: owns audio/video codecs for active calls.
pub struct MediaManager {
    audio_codec: Option<AudioCodec>,
    video_encoder: Option<VideoEncoder>,
    active_calls: std::collections::HashMap<String, CallMediaState>,
}

/// Which camera feeds the video encoder for a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CameraFacing {
    /// Front (selfie) camera.
    Front,
    /// Back camera.
    Back,
}

struct CallMediaState {
    config: CallConfig,
    audio_encoder: Option<AudioCodec>,
    video_encoder: Option<VideoEncoder>,
    video_frame_interval: std::time::Duration,
    last_video_frame: std::time::Instant,
    audio_muted: bool,
    video_muted: bool,
    camera_facing: CameraFacing,
    audio_sequence: u64,
    video_sequence: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CallConfig {
    pub call_id: String,
    pub peer_id: Vec<u8>,
    pub audio_enabled: bool,
    pub video_enabled: bool,
    pub screen_share_enabled: bool,
    pub audio_sample_rate: u32,
    pub audio_channels: u16,
    pub video_width: u32,
    pub video_height: u32,
    pub video_bitrate_kbps: u32,
}

impl MediaManager {
    #[must_use]
    pub fn new() -> Self {
        Self {
            audio_codec: None,
            video_encoder: None,
            active_calls: std::collections::HashMap::new(),
        }
    }

    /// Initialize global audio codec (shared across calls).
    ///
    /// # Errors
    /// Returns an error if the channel count or sample rate is
    /// unsupported.
    pub fn init_audio(&mut self, sample_rate: u32, channels: u16) -> Result<()> {
        self.audio_codec = Some(AudioCodec::new(sample_rate, channels)?);
        Ok(())
    }

    /// Initialize global video encoder (shared across calls).
    ///
    /// # Errors
    /// Returns an error if rav1e rejects the configuration.
    pub fn init_video_encoder(&mut self, width: u32, height: u32, bitrate_kbps: u32) -> Result<()> {
        self.video_encoder = Some(VideoEncoder::new(width, height, bitrate_kbps)?);
        Ok(())
    }

    /// Start media for a call.
    ///
    /// # Errors
    /// Returns an error if the audio or video codec for the call
    /// cannot be created.
    pub fn start_call_media(&mut self, config: CallConfig) -> Result<()> {
        let mut audio_encoder = None;
        let mut video_encoder = None;

        if config.audio_enabled {
            audio_encoder = Some(AudioCodec::new(
                config.audio_sample_rate,
                config.audio_channels,
            )?);
        }

        if config.video_enabled {
            video_encoder = Some(VideoEncoder::new(
                config.video_width,
                config.video_height,
                config.video_bitrate_kbps,
            )?);
        }

        let call_id = config.call_id.clone();
        let state = CallMediaState {
            config,
            audio_encoder,
            video_encoder,
            video_frame_interval: std::time::Duration::from_millis(33), // ~30fps
            last_video_frame: std::time::Instant::now(),
            audio_muted: false,
            video_muted: false,
            camera_facing: CameraFacing::Front,
            audio_sequence: 0,
            video_sequence: 0,
        };

        self.active_calls.insert(call_id.clone(), state);
        info!(call_id = %call_id, "call media started");
        Ok(())
    }

    /// Stop media for a call.
    ///
    /// # Errors
    /// Currently infallible; returns `Result` for API stability.
    pub fn stop_call_media(&mut self, call_id: &str) -> Result<()> {
        self.active_calls.remove(call_id);
        info!(call_id, "call media stopped");
        Ok(())
    }

    /// Encode audio for a call. When the call is audio-muted the
    /// samples are replaced with silence before encoding, so the
    /// peer hears nothing while the stream (and its timing) stays
    /// alive.
    ///
    /// # Errors
    /// Returns an error if the call is unknown, audio is not enabled
    /// for it, or Opus encoding fails.
    pub fn encode_audio(&mut self, call_id: &str, samples: &[i16]) -> Result<AudioFrame> {
        let state = self
            .active_calls
            .get_mut(call_id)
            .ok_or_else(|| Error::Other(format!("call not found: {call_id}")))?;

        let encoder = state
            .audio_encoder
            .as_mut()
            .ok_or_else(|| Error::Other(format!("audio not enabled for call: {call_id}")))?;

        let silence;
        let samples = if state.audio_muted {
            silence = vec![0i16; samples.len()];
            &silence
        } else {
            samples
        };
        let payload = encoder.encode(samples)?;
        let sequence = state.audio_sequence;
        state.audio_sequence = state.audio_sequence.wrapping_add(1);

        Ok(AudioFrame {
            sequence,
            timestamp: now_millis(),
            payload,
            sample_rate: state.config.audio_sample_rate,
            channels: state.config.audio_channels,
        })
    }

    /// Decode audio for a call.
    ///
    /// # Errors
    /// Returns an error if the call is unknown, audio is not enabled
    /// for it, or Opus decoding fails.
    pub fn decode_audio(&mut self, call_id: &str, payload: &[u8]) -> Result<Vec<i16>> {
        let state = self
            .active_calls
            .get_mut(call_id)
            .ok_or_else(|| Error::Other(format!("call not found: {call_id}")))?;

        let encoder = state
            .audio_encoder
            .as_mut()
            .ok_or_else(|| Error::Other(format!("audio not enabled for call: {call_id}")))?;

        encoder.decode(payload).map_err(Error::from)
    }

    /// Encode video for a call. When the call is video-muted a black
    /// frame is encoded instead of the camera planes.
    ///
    /// # Errors
    /// Returns an error if the call is unknown, video is not enabled
    /// for it, the planes are too small, or AV1 encoding fails.
    pub fn encode_video(
        &mut self,
        call_id: &str,
        y: &[u8],
        u: &[u8],
        v: &[u8],
        force_keyframe: bool,
    ) -> Result<VideoFrame> {
        let state = self
            .active_calls
            .get_mut(call_id)
            .ok_or_else(|| Error::Other(format!("call not found: {call_id}")))?;

        let encoder = state
            .video_encoder
            .as_mut()
            .ok_or_else(|| Error::Other(format!("video not enabled for call: {call_id}")))?;

        let (black_y, black_uv);
        let (y, u, v) = if state.video_muted {
            // Limited-range black: Y=16, U=V=128.
            black_y = vec![16u8; y.len()];
            black_uv = vec![128u8; u.len().max(v.len())];
            (
                black_y.as_slice(),
                &black_uv[..u.len()],
                &black_uv[..v.len()],
            )
        } else {
            (y, u, v)
        };
        let payload = encoder.encode(y, u, v, force_keyframe)?;
        let sequence = state.video_sequence;
        state.video_sequence = state.video_sequence.wrapping_add(1);

        Ok(VideoFrame {
            sequence,
            timestamp: now_millis(),
            payload,
            width: state.config.video_width,
            height: state.config.video_height,
            keyframe: force_keyframe,
        })
    }

    /// Check if it's time to send a video frame (rate limiting).
    #[must_use]
    pub fn should_send_video_frame(&self, call_id: &str) -> bool {
        self.active_calls
            .get(call_id)
            .is_some_and(|s| s.last_video_frame.elapsed() >= s.video_frame_interval)
    }

    /// Mark video frame sent (updates rate limiting).
    pub fn mark_video_frame_sent(&mut self, call_id: &str) {
        if let Some(state) = self.active_calls.get_mut(call_id) {
            state.last_video_frame = std::time::Instant::now();
        }
    }

    /// Set audio mute state for a call. Muted calls encode silence;
    /// see [`Self::encode_audio`].
    ///
    /// # Errors
    /// Returns an error if the call is unknown.
    pub fn set_audio_muted(&mut self, call_id: &str, muted: bool) -> Result<()> {
        let state = self
            .active_calls
            .get_mut(call_id)
            .ok_or_else(|| Error::Other(format!("call not found: {call_id}")))?;
        state.audio_muted = muted;
        debug!(call_id, muted, "audio mute changed");
        Ok(())
    }

    /// Whether a call is audio-muted (`None` if the call is unknown).
    #[must_use]
    pub fn is_audio_muted(&self, call_id: &str) -> Option<bool> {
        self.active_calls.get(call_id).map(|s| s.audio_muted)
    }

    /// Set video mute state for a call. Muted calls encode black
    /// frames; see [`Self::encode_video`].
    ///
    /// # Errors
    /// Returns an error if the call is unknown.
    pub fn set_video_muted(&mut self, call_id: &str, muted: bool) -> Result<()> {
        let state = self
            .active_calls
            .get_mut(call_id)
            .ok_or_else(|| Error::Other(format!("call not found: {call_id}")))?;
        state.video_muted = muted;
        debug!(call_id, muted, "video mute changed");
        Ok(())
    }

    /// Whether a call is video-muted (`None` if the call is unknown).
    #[must_use]
    pub fn is_video_muted(&self, call_id: &str) -> Option<bool> {
        self.active_calls.get(call_id).map(|s| s.video_muted)
    }

    /// Switch camera for a call (front/back) and return the new
    /// facing. The platform layer owns actual camera capture; this
    /// records which source the call is using so state stays
    /// consistent across the FFI boundary.
    ///
    /// # Errors
    /// Returns an error if the call is unknown.
    pub fn switch_camera(&mut self, call_id: &str) -> Result<CameraFacing> {
        let state = self
            .active_calls
            .get_mut(call_id)
            .ok_or_else(|| Error::Other(format!("call not found: {call_id}")))?;
        state.camera_facing = match state.camera_facing {
            CameraFacing::Front => CameraFacing::Back,
            CameraFacing::Back => CameraFacing::Front,
        };
        debug!(call_id, facing = ?state.camera_facing, "camera switched");
        Ok(state.camera_facing)
    }

    /// Current camera facing for a call (`None` if unknown).
    #[must_use]
    pub fn camera_facing(&self, call_id: &str) -> Option<CameraFacing> {
        self.active_calls.get(call_id).map(|s| s.camera_facing)
    }

    /// Whether media state exists for a call.
    #[must_use]
    pub fn has_call(&self, call_id: &str) -> bool {
        self.active_calls.contains_key(call_id)
    }

    /// Get mutable reference to global audio codec.
    pub const fn audio_codec(&mut self) -> Option<&mut AudioCodec> {
        self.audio_codec.as_mut()
    }

    /// Get mutable reference to global video encoder.
    pub const fn video_encoder(&mut self) -> Option<&mut VideoEncoder> {
        self.video_encoder.as_mut()
    }
}

impl Default for MediaManager {
    fn default() -> Self {
        Self::new()
    }
}

fn now_millis() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audio_codec_roundtrip() {
        let mut codec = AudioCodec::new(48000, 2).unwrap();
        let samples = vec![0i16; 960 * 2]; // 20ms stereo @48kHz
        let encoded = codec.encode(&samples).unwrap();
        let decoded = codec.decode(&encoded).unwrap();
        assert_eq!(decoded.len(), samples.len());
    }

    #[test]
    fn video_encoder_creation() {
        let encoder = VideoEncoder::new(640, 480, 1000).unwrap();
        assert_eq!(encoder.width(), 640);
        assert_eq!(encoder.height(), 480);
    }

    #[test]
    fn media_manager_lifecycle() {
        let mut manager = MediaManager::new();
        manager.init_audio(48000, 2).unwrap();
        manager.init_video_encoder(640, 480, 1000).unwrap();

        let config = CallConfig {
            call_id: "test-call".into(),
            peer_id: vec![1, 2, 3],
            audio_enabled: true,
            video_enabled: true,
            screen_share_enabled: false,
            audio_sample_rate: 48000,
            audio_channels: 2,
            video_width: 640,
            video_height: 480,
            video_bitrate_kbps: 1000,
        };

        manager.start_call_media(config).unwrap();
        assert!(manager.active_calls.contains_key("test-call"));

        manager.stop_call_media("test-call").unwrap();
        assert!(!manager.active_calls.contains_key("test-call"));
    }

    fn test_config(call_id: &str) -> CallConfig {
        CallConfig {
            call_id: call_id.into(),
            peer_id: vec![1, 2, 3],
            audio_enabled: true,
            video_enabled: true,
            screen_share_enabled: false,
            audio_sample_rate: 48000,
            audio_channels: 2,
            video_width: 640,
            video_height: 480,
            video_bitrate_kbps: 1000,
        }
    }

    #[test]
    fn mute_and_camera_state_are_real() {
        let mut manager = MediaManager::new();
        manager.start_call_media(test_config("call-1")).unwrap();

        assert_eq!(manager.is_audio_muted("call-1"), Some(false));
        manager.set_audio_muted("call-1", true).unwrap();
        assert_eq!(manager.is_audio_muted("call-1"), Some(true));

        // Muted encode produces a valid Opus frame of silence.
        let loud = vec![i16::MAX; 960 * 2];
        let frame = manager.encode_audio("call-1", &loud).unwrap();
        assert_eq!(frame.sequence, 0);
        let decoded = manager.decode_audio("call-1", &frame.payload).unwrap();
        assert!(decoded.iter().all(|s| s.abs() < 100));

        let frame2 = manager.encode_audio("call-1", &loud).unwrap();
        assert_eq!(frame2.sequence, 1);

        assert_eq!(manager.camera_facing("call-1"), Some(CameraFacing::Front));
        assert_eq!(manager.switch_camera("call-1").unwrap(), CameraFacing::Back);
        assert_eq!(
            manager.switch_camera("call-1").unwrap(),
            CameraFacing::Front
        );

        assert!(manager.set_audio_muted("nope", true).is_err());
        assert!(manager.switch_camera("nope").is_err());
        assert_eq!(manager.is_audio_muted("nope"), None);
    }

    #[test]
    fn invalid_channel_count_rejected() {
        assert!(AudioCodec::new(48000, 3).is_err());
        assert!(AudioCodec::new(48000, 0).is_err());
    }
}
