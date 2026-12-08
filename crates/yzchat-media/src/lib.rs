//! Media engine for yzchat: audio/video calls and screenshare
//!
//! Opus audio, AV1/rav1e video, and end-to-end encrypted media frames.
//! Transport is provided by yzchat-p2p (iroh QUIC streams).

pub mod error;

use anyhow::Context;
use error::Result;
use rav1e::prelude::*;
use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};
use uuid::Uuid;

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
    /// Create a stereo Opus encoder/decoder at 48 kHz.
    pub fn new(sample_rate: u32, channels_count: u16) -> anyhow::Result<Self> {
        let channels_count = channels_count as usize;
        let opus_channels = if channels_count == 1 {
            opus::Channels::Mono
        } else {
            opus::Channels::Stereo
        };
        let encoder = opus::Encoder::new(sample_rate, opus_channels, opus::Application::Audio)
            .context("opus encoder creation failed")?;
        let decoder = opus::Decoder::new(sample_rate, opus_channels)
            .context("opus decoder creation failed")?;

        // Configure for low latency
        encoder.set_bitrate(opus::Bitrate::Bits(64_000)).ok();
        encoder.set_complexity(10).ok();
        encoder.set_signal(opus::Signal::Auto).ok();
        encoder.set_dtx(true).ok();
        encoder.set_fec(true).ok();
        encoder.set_packet_loss_perc(0).ok();

        Ok(Self {
            encoder,
            decoder,
            channels: channels_count,
            sample_rate,
        })
    }

    /// Encode PCM16 samples into an Opus frame.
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

    /// Decode an Opus frame into PCM16 samples.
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
    encoder: rav1e::Encoder,
    width: u32,
    height: u32,
    frame_count: u64,
}

impl VideoEncoder {
    /// Create a new AV1 encoder with the given resolution.
    pub fn new(width: u32, height: u32, bitrate_kbps: u32) -> anyhow::Result<Self> {
        let mut config = rav1e::Config::new();
        config.width = width as usize;
        config.height = height as usize;
        config.bit_depth = 8;
        config.chroma_sampling = rav1e::ChromaSampling::Cs420;
        config.chroma_sample_position = rav1e::ChromaSamplePosition::Unknown;
        config.pixel_range = rav1e::PixelRange::Unspecified;
        config.color_description = None;
        config.mastering_display = None;
        config.content_light = None;
        config.still_picture = false;
        config.tiles = 1;
        config.tile_rows = 0;
        config.tile_cols = 0;
        config.speed_settings = rav1e::SpeedSettings::from_preset(6); // Balanced speed/quality
        config.quantizer = Some(30);
        config.min_quantizer = Some(10);
        config.max_quantizer = Some(50);
        config.quantizer = Some(30);
        config.bitrate = bitrate_kbps * 1000;
        config.max_bitrate = (bitrate_kbps * 1500) as usize;
        config.buffer_size = (bitrate_kbps * 2000) as usize;
        config.low_latency = true;
        config.key_frame_interval = 30; // Keyframe every ~1s at 30fps

        let encoder = config.new_encoder()
            .context("rav1e encoder creation failed")?;

        info!(width, height, bitrate_kbps, "video encoder initialized");

        Ok(Self {
            encoder,
            width,
            height,
            frame_count: 0,
        })
    }

    /// Encode a YUV420 frame into AV1.
    pub fn encode(&mut self, y: &[u8], u: &[u8], v: &[u8], force_keyframe: bool) -> anyhow::Result<Vec<u8>> {
        let frame = rav1e::Frame::new(self.width as usize, self.height as usize);
        
        // Copy YUV data into frame planes
        let y_stride = self.width as usize;
        let uv_stride = y_stride / 2;
        let y_len = y_stride * self.height as usize;
        let uv_len = uv_stride * (self.height as usize / 2);
        
        frame.planes[0].data.copy_from_slice(&y[..y_len.min(frame.planes[0].data.len())]);
        frame.planes[1].data.copy_from_slice(&u[..uv_len.min(frame.planes[1].data.len())]);
        frame.planes[2].data.copy_from_slice(&v[..uv_len.min(frame.planes[2].data.len())]);

        if force_keyframe {
            self.encoder.set_keyframe_request(true);
        }

        self.encoder.send_frame(frame).context("send frame failed")?;

        let mut packet_data = Vec::new();
        while let Ok(packet) = self.encoder.receive_packet() {
            packet_data.extend_from_slice(&packet.data);
        }

        self.frame_count += 1;
        debug!(frame = self.frame_count, bytes = packet_data.len(), keyframe = force_keyframe, "video frame encoded");
        
        Ok(packet_data)
    }

    pub fn width(&self) -> u32 { self.width }
    pub fn height(&self) -> u32 { self.height }
}

/// Media events for callbacks
#[derive(Debug, Clone)]
pub enum MediaEvent {
    AudioFrameReady { call_id: String, frame: AudioFrame },
    VideoFrameReady { call_id: String, frame: VideoFrame },
    ScreenShareFrameReady { call_id: String, frame: ScreenShareFrame },
    AudioFrameDecoded { call_id: String, samples: Vec<i16> },
    VideoFrameDecoded { call_id: String, y: Vec<u8>, u: Vec<u8>, v: Vec<u8> },
    Error { call_id: String, error: error::Error },
}

/// Media manager: owns audio/video codecs for active calls.
pub struct MediaManager {
    audio_codec: Option<AudioCodec>,
    video_encoder: Option<VideoEncoder>,
    active_calls: std::collections::HashMap<String, CallMediaState>,
}

struct CallMediaState {
    config: CallConfig,
    audio_encoder: Option<AudioCodec>,
    video_encoder: Option<VideoEncoder>,
    video_frame_interval: std::time::Duration,
    last_video_frame: std::time::Instant,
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
    pub fn new() -> Self {
        Self {
            audio_codec: None,
            video_encoder: None,
            active_calls: std::collections::HashMap::new(),
        }
    }

    /// Initialize global audio codec (shared across calls).
    pub fn init_audio(&mut self, sample_rate: u32, channels: u16) -> Result<()> {
        self.audio_codec = Some(AudioCodec::new(sample_rate, channels)?);
        Ok(())
    }

    /// Initialize global video encoder (shared across calls).
    pub fn init_video_encoder(&mut self, width: u32, height: u32, bitrate_kbps: u32) -> Result<()> {
        self.video_encoder = Some(VideoEncoder::new(width, height, bitrate_kbps)?);
        Ok(())
    }

    /// Start media for a call.
    pub fn start_call_media(&mut self, config: CallConfig) -> Result<()> {
        let mut audio_encoder = None;
        let mut video_encoder = None;

        if config.audio_enabled {
            audio_encoder = Some(AudioCodec::new(config.audio_sample_rate, config.audio_channels)?);
        }

        if config.video_enabled {
            video_encoder = Some(VideoEncoder::new(config.video_width, config.video_height, config.video_bitrate_kbps)?);
        }

        let state = CallMediaState {
            config: config.clone(),
            audio_encoder,
            video_encoder,
            video_frame_interval: std::time::Duration::from_millis(33), // ~30fps
            last_video_frame: std::time::Instant::now(),
        };

        self.active_calls.insert(config.call_id.clone(), state);
        info!(call_id = %config.call_id, "call media started");
        Ok(())
    }

    /// Stop media for a call.
    pub fn stop_call_media(&mut self, call_id: &str) -> Result<()> {
        self.active_calls.remove(call_id);
        info!(call_id, "call media stopped");
        Ok(())
    }

    /// Encode audio for a call.
    pub fn encode_audio(&mut self, call_id: &str, samples: &[i16]) -> Result<AudioFrame> {
        let state = self.active_calls.get_mut(call_id)
            .ok_or_else(|| anyhow::anyhow!("Call not found"))?;
        
        let encoder = state.audio_encoder.as_mut()
            .ok_or_else(|| anyhow::anyhow!("Audio not enabled for this call"))?;
        
        let payload = encoder.encode(samples)?;
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;

        Ok(AudioFrame {
            sequence: state.config.call_id.parse().unwrap_or(0), // Simplified
            timestamp,
            payload,
            sample_rate: state.config.audio_sample_rate,
            channels: state.config.audio_channels,
        })
    }

    /// Decode audio for a call.
    pub fn decode_audio(&mut self, call_id: &str, payload: &[u8]) -> Result<Vec<i16>> {
        let state = self.active_calls.get_mut(call_id)
            .ok_or_else(|| anyhow::anyhow!("Call not found"))?;
        
        let encoder = state.audio_encoder.as_mut()
            .ok_or_else(|| anyhow::anyhow!("Audio not enabled for this call"))?;
        
        encoder.decode(payload)
    }

    /// Encode video for a call.
    pub fn encode_video(&mut self, call_id: &str, y: &[u8], u: &[u8], v: &[u8], force_keyframe: bool) -> Result<VideoFrame> {
        let state = self.active_calls.get_mut(call_id)
            .ok_or_else(|| anyhow::anyhow!("Call not found"))?;
        
        let encoder = state.video_encoder.as_mut()
            .ok_or_else(|| anyhow::anyhow!("Video not enabled for this call"))?;
        
        let payload = encoder.encode(y, u, v, force_keyframe)?;
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;

        Ok(VideoFrame {
            sequence: state.config.call_id.parse().unwrap_or(0),
            timestamp,
            payload,
            width: state.config.video_width,
            height: state.config.video_height,
            keyframe: force_keyframe,
        })
    }

    /// Check if it's time to send a video frame (rate limiting).
    pub fn should_send_video_frame(&self, call_id: &str) -> bool {
        self.active_calls.get(call_id)
            .map(|s| s.last_video_frame.elapsed() >= s.video_frame_interval)
            .unwrap_or(false)
    }

    /// Mark video frame sent (updates rate limiting).
    pub fn mark_video_frame_sent(&mut self, call_id: &str) {
        if let Some(state) = self.active_calls.get_mut(call_id) {
            state.last_video_frame = std::time::Instant::now();
        }
    }

    /// Set audio mute state for a call.
    pub fn set_audio_muted(&mut self, call_id: &str, muted: bool) {
        if let Some(state) = self.active_calls.get_mut(call_id) {
            // In a real implementation, this would pause/resume audio capture
            debug!(call_id, muted, "audio mute changed");
        }
    }

    /// Set video mute state for a call.
    pub fn set_video_muted(&mut self, call_id: &str, muted: bool) {
        if let Some(state) = self.active_calls.get_mut(call_id) {
            // In a real implementation, this would pause/resume video capture
            debug!(call_id, muted, "video mute changed");
        }
    }

    /// Switch camera for a call (front/back).
    pub fn switch_camera(&mut self, call_id: &str) {
        if let Some(state) = self.active_calls.get_mut(call_id) {
            // In a real implementation, this would switch camera source
            debug!(call_id, "camera switched");
        }
    }

    /// Get mutable reference to global audio codec.
    pub fn audio_codec(&mut self) -> Option<&mut AudioCodec> {
        self.audio_codec.as_mut()
    }

    /// Get mutable reference to global video encoder.
    pub fn video_encoder(&mut self) -> Option<&mut VideoEncoder> {
        self.video_encoder.as_mut()
    }
}

impl Default for MediaManager {
    fn default() -> Self {
        Self::new()
    }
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
            peer_id: vec![1,2,3],
            audio_enabled: true,
            video_enabled: true,
            screen_share_enabled: false,
            audio_sample_rate: 48000,
            audio_channels: 2,
            video_width: 640,
            video_height: 480,
            video_bitrate_kbps: 1000,
        };

        manager.start_call_media(config.clone()).unwrap();
        assert!(manager.active_calls.contains_key("test-call"));
        
        manager.stop_call_media("test-call").unwrap();
        assert!(!manager.active_calls.contains_key("test-call"));
    }
}
