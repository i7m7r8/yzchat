//! Call media pipeline: wires the real capture/playback backends
//! into one call's WebRTC tracks.
//!
//! What runs, once started:
//!
//! - Microphone thread: [`MicSource::capture_frame`] (20 ms PCM)
//!   -> resample to 48 kHz stereo -> Opus encode -> one RTP
//!   packet (`payload type 111`, the default-codec Opus PT)
//!   per frame -> `TrackLocalStaticRTP::write_rtp` on the audio
//!   track. Mute skips the encode/send but keeps draining the
//!   microphone so un-muting is instant.
//! - Remote-audio task: the [`RemoteTrackSink`] receiver ->
//!   Opus decode -> resample to the speaker's negotiated format
//!   -> [`SpeakerSink::play_pcm`].
//! - Camera thread: [`VideoCapture`] (or [`ScreenCapture`] while
//!   screen sharing) -> the latest frame is kept as the local
//!   preview ([`MediaPipeline::local_preview_png`], RGBA PNG for
//!   the UI's self-view). Camera-off stops the source; toggling
//!   screen share switches the source.
//! - Remote video: the sink's `"video"` payloads are counted
//!   (frames + bytes) but not decoded — see below.
//!
//! Honest gap: video does not go onto the VP8 track yet. There
//! is no VP8 encoder/decoder in pure Rust in this tree (no
//! `libvpx` headers on the build machine, no pure-Rust VP8
//! codec), so camera frames are captured and previewed but not
//! VP8-encoded, and remote VP8 payloads are received and counted
//! but not decoded into frames. Audio over WebRTC is complete;
//! video transport is blocked on a VP8 codec, not on wiring.
//!
//! When a backend is missing (no microphone, no speaker, no
//! camera), that leg is skipped and the failure is recorded in
//! [`MediaPipeline::last_error`] — the call itself still starts,
//! and the app can show the warning instead of pretending the
//! leg works.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use rtc::rtp::header::Header as RtpHeader;
use rtc::rtp::Packet as RtpPacket;
use webrtc::media_stream::track_local::static_rtp::TrackLocalStaticRTP;
use webrtc::media_stream::track_local::TrackLocal;
use webrtc::media_stream::Track;

use crate::audio::{
    create_mic, create_speaker, MicSource, OpusAudio, SpeakerSink, OPUS_SAMPLE_RATE,
};
use crate::capture::{
    create_camera, create_screen_capture, CaptureError, ScreenCapture, ScreenCaptureAdapter,
    VideoCapture,
};
use crate::video::{VideoConfig, VideoFrame};
use crate::webrtc::RemoteTrackSink;

/// RTP payload type for Opus in the default codec set.
pub const OPUS_PAYLOAD_TYPE: u8 = 111;
/// RTP timestamp step per 20 ms Opus frame at 48 kHz.
pub const OPUS_RTP_TIMESTAMP_STEP: u32 = 960;
// RTP timestamp step per video frame is unused: no VP8 encoder
// exists yet (see the module docs).

/// Factory that builds a screen capturer (Android's
/// `MediaProjection` bridge) when the pipeline switches to screen
/// sharing.
pub type ScreenCaptureFactory =
    Arc<dyn Fn() -> std::result::Result<Box<dyn ScreenCapture>, CaptureError> + Send + Sync>;

/// Configuration for one pipeline.
pub struct PipelineConfig {
    /// Video configuration (quality preset -> capture size/fps).
    pub video: VideoConfig,
    /// Whether the call has video at all (audio-only calls pass
    /// `false` and get no camera thread).
    pub video_enabled: bool,
    /// Factory for the screen capturer, when the app supplies
    /// one (Android's `MediaProjection` bridge). `None` means the
    /// default [`create_screen_capture`] (desktop xcap).
    pub screen_capture_factory: Option<ScreenCaptureFactory>,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            video: VideoConfig::default(),
            video_enabled: true,
            screen_capture_factory: None,
        }
    }
}

/// Live counters for a pipeline.
#[derive(Clone, Copy, Debug, Default)]
pub struct PipelineStats {
    /// Opus RTP packets sent on the audio track.
    pub sent_audio_packets: u64,
    /// Remote audio payloads received and decoded.
    pub remote_audio_frames: u64,
    /// Remote video payloads received (VP8, counted not decoded).
    pub remote_video_frames: u64,
    /// Remote video payload bytes received.
    pub remote_video_bytes: u64,
    /// Whether a microphone was opened.
    pub has_mic: bool,
    /// Whether a speaker was opened.
    pub has_speaker: bool,
}

/// One call's media pipeline. Cheap to share (`Arc`); `stop`
/// is idempotent and the spawned threads exit on their own.
pub struct MediaPipeline {
    stop: Arc<AtomicBool>,
    muted: Arc<AtomicBool>,
    camera_off: Arc<AtomicBool>,
    screen_sharing: Arc<AtomicBool>,
    local_preview: Arc<Mutex<Option<VideoFrame>>>,
    sent_audio_packets: AtomicU64,
    remote_audio_frames: AtomicU64,
    remote_video_frames: AtomicU64,
    remote_video_bytes: AtomicU64,
    has_mic: AtomicBool,
    has_speaker: AtomicBool,
    last_error: Mutex<Option<String>>,
    remote_task: Mutex<Option<tokio::task::AbortHandle>>,
}

impl MediaPipeline {
    /// Start the pipeline for one call: microphone -> `audio_track`,
    /// `sink` -> speaker, camera/screen -> local preview.
    /// `runtime` is the handle the mic thread uses to drive the
    /// async `write_rtp` calls. Missing backends are skipped with
    /// a recorded warning, never faked; the returned pipeline is
    /// usable (and stoppable) even when nothing could be opened.
    pub async fn start(
        runtime: &tokio::runtime::Handle,
        audio_track: Arc<TrackLocalStaticRTP>,
        sink: RemoteTrackSink,
        config: PipelineConfig,
    ) -> Arc<Self> {
        let pipeline = Arc::new(Self {
            stop: Arc::new(AtomicBool::new(false)),
            muted: Arc::new(AtomicBool::new(false)),
            camera_off: Arc::new(AtomicBool::new(false)),
            screen_sharing: Arc::new(AtomicBool::new(false)),
            local_preview: Arc::new(Mutex::new(None)),
            sent_audio_packets: AtomicU64::new(0),
            remote_audio_frames: AtomicU64::new(0),
            remote_video_frames: AtomicU64::new(0),
            remote_video_bytes: AtomicU64::new(0),
            has_mic: AtomicBool::new(false),
            has_speaker: AtomicBool::new(false),
            last_error: Mutex::new(None),
            remote_task: Mutex::new(None),
        });
        let speaker: Option<Arc<dyn SpeakerSink>> = match create_speaker() {
            Ok(speaker) => {
                pipeline.has_speaker.store(true, Ordering::Release);
                Some(Arc::from(speaker))
            }
            Err(error) => {
                pipeline.set_error(format!("no speaker for remote audio: {error}"));
                None
            }
        };
        // Remote-audio task: sink -> Opus decode -> speaker.
        {
            let pipeline = Arc::clone(&pipeline);
            let pipeline_for_task = Arc::clone(&pipeline);
            let speaker = speaker.clone();
            let handle = runtime.spawn(async move {
                remote_audio_loop(pipeline_for_task, sink, speaker).await;
            });
            if let Ok(mut guard) = pipeline.remote_task.lock() {
                *guard = Some(handle.abort_handle());
            };
        }
        // Microphone thread: capture -> Opus encode -> RTP.
        match create_mic() {
            Ok(mic) => {
                pipeline.has_mic.store(true, Ordering::Release);
                let pipeline = Arc::clone(&pipeline);
                let handle = runtime.clone();
                let ssrc = audio_track.ssrcs().await.into_iter().next().unwrap_or(0);
                std::thread::spawn(move || {
                    mic_loop(pipeline, mic, audio_track, ssrc, &handle);
                });
            }
            Err(error) => {
                pipeline.set_error(format!("no microphone for this call: {error}"));
            }
        }
        // Camera / screen thread.
        if config.video_enabled {
            let pipeline = Arc::clone(&pipeline);
            let (width, height, fps) = config.video.quality.dimensions();
            std::thread::spawn(move || {
                video_loop(pipeline, config, width, height, fps);
            });
        }
        pipeline
    }

    /// Stop the pipeline: threads and the remote task exit on
    /// their own; idempotent.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Release);
        if let Ok(guard) = self.remote_task.lock() {
            if let Some(handle) = guard.as_ref() {
                handle.abort();
            }
        }
    }

    /// Whether `stop` has been called.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    /// Mute / unmute the microphone (the mic thread checks this
    /// every frame).
    pub fn set_muted(&self, muted: bool) {
        self.muted.store(muted, Ordering::Release);
    }

    /// Whether the microphone is muted.
    #[must_use]
    pub fn is_muted(&self) -> bool {
        self.muted.load(Ordering::Acquire)
    }

    /// Turn the camera off / on (the video thread stops / restarts
    /// the source).
    pub fn set_camera_off(&self, off: bool) {
        self.camera_off.store(off, Ordering::Release);
    }

    /// Whether the camera is off.
    #[must_use]
    pub fn is_camera_off(&self) -> bool {
        self.camera_off.load(Ordering::Acquire)
    }

    /// Switch the video source between camera and screen share.
    pub fn set_screen_sharing(&self, sharing: bool) {
        self.screen_sharing.store(sharing, Ordering::Release);
    }

    /// Whether screen sharing is on.
    #[must_use]
    pub fn is_screen_sharing(&self) -> bool {
        self.screen_sharing.load(Ordering::Acquire)
    }

    /// The latest local camera/screen frame, if any.
    #[must_use]
    pub fn local_preview(&self) -> Option<VideoFrame> {
        self.local_preview.lock().ok()?.clone()
    }

    /// The latest local frame as a PNG (RGBA8), for the UI's
    /// self-view. `None` when no frame has been captured yet or
    /// encoding fails.
    #[must_use]
    pub fn local_preview_png(&self) -> Option<Vec<u8>> {
        let frame = self.local_preview()?;
        let mut buf = Vec::new();
        let mut encoder = png::Encoder::new(&mut buf, frame.width, frame.height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().ok()?;
        writer.write_image_data(&frame.data).ok()?;
        writer.finish().ok()?;
        Some(buf)
    }

    /// Live counters for this pipeline.
    #[must_use]
    pub fn stats(&self) -> PipelineStats {
        PipelineStats {
            sent_audio_packets: self.sent_audio_packets.load(Ordering::Acquire),
            remote_audio_frames: self.remote_audio_frames.load(Ordering::Acquire),
            remote_video_frames: self.remote_video_frames.load(Ordering::Acquire),
            remote_video_bytes: self.remote_video_bytes.load(Ordering::Acquire),
            has_mic: self.has_mic.load(Ordering::Acquire),
            has_speaker: self.has_speaker.load(Ordering::Acquire),
        }
    }

    /// The latest backend warning, if any (e.g. no microphone).
    /// `None` means every leg that was attempted opened cleanly.
    #[must_use]
    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().ok()?.clone()
    }

    fn set_error(&self, message: String) {
        if let Ok(mut guard) = self.last_error.lock() {
            *guard = Some(message);
        }
    }
}

/// Microphone loop: capture 20 ms frames, resample to 48 kHz
/// stereo, Opus-encode, and write one RTP packet per frame.
/// Runs on a plain thread until `stop` is set; every failure is
/// a 20 ms sleep and a retry, never a hot spin or a fake frame.
//
// The loop owns the mic and the audio track for the thread's
// lifetime (they are moved into the spawned thread), so passing
// them by value is the point, not a needless copy.
#[allow(clippy::needless_pass_by_value)]
fn mic_loop(
    pipeline: Arc<MediaPipeline>,
    mut mic: Box<dyn MicSource>,
    audio_track: Arc<TrackLocalStaticRTP>,
    ssrc: u32,
    runtime: &tokio::runtime::Handle,
) {
    let Ok(mut opus) = OpusAudio::new() else {
        pipeline.set_error("Opus encoder could not be created".to_string());
        return;
    };
    let in_rate = mic.input_sample_rate();
    let in_channels = mic.input_channels();
    let mut sequence: u16 = 0;
    let mut timestamp: u32 = 0;
    while !pipeline.is_stopped() {
        let Ok(frame) = mic.capture_frame() else {
            std::thread::sleep(std::time::Duration::from_millis(20));
            continue;
        };
        if pipeline.is_muted() {
            continue;
        }
        let pcm = resample_to_48k_stereo(&frame, in_rate, in_channels);
        let Ok(packet) = opus.encode_pcm(&pcm) else {
            continue;
        };
        let rtp = RtpPacket {
            header: RtpHeader {
                version: 2,
                padding: false,
                extension: false,
                marker: false,
                payload_type: OPUS_PAYLOAD_TYPE,
                sequence_number: sequence,
                timestamp,
                ssrc,
                csrc: Vec::new(),
                extension_profile: 0,
                extensions: Vec::new(),
                extensions_padding: 0,
            },
            payload: Bytes::from(packet),
        };
        sequence = sequence.wrapping_add(1);
        timestamp = timestamp.wrapping_add(OPUS_RTP_TIMESTAMP_STEP);
        let sent = runtime.block_on(audio_track.write_rtp(rtp)).is_ok();
        if sent {
            pipeline.sent_audio_packets.fetch_add(1, Ordering::Release);
        } else {
            // The track is not bound yet (no remote description)
            // or the call just ended: wait a frame and retry.
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
}

/// Remote-audio loop: sink payloads -> Opus decode -> speaker.
/// Runs on the runtime until `stop` is set or the sink closes.
/// Video payloads are counted, not decoded (no VP8 decoder).
//
// The task owns the sink and the speaker for its lifetime (they
// are moved into the spawned task), so passing them by value is
// the point, not a needless copy.
#[allow(clippy::needless_pass_by_value)]
async fn remote_audio_loop(
    pipeline: Arc<MediaPipeline>,
    sink: RemoteTrackSink,
    speaker: Option<Arc<dyn SpeakerSink>>,
) {
    let Ok(mut opus) = OpusAudio::new() else {
        pipeline.set_error("Opus decoder could not be created".to_string());
        return;
    };
    let (speaker_rate, speaker_channels) = speaker.as_ref().map_or((OPUS_SAMPLE_RATE, 2), |s| {
        (s.output_sample_rate(), s.output_channels())
    });
    while !pipeline.is_stopped() {
        let Some((kind, payload)) = sink.recv().await else {
            return;
        };
        if kind == "video" {
            pipeline.remote_video_frames.fetch_add(1, Ordering::Release);
            pipeline
                .remote_video_bytes
                .fetch_add(payload.len() as u64, Ordering::Release);
            continue;
        }
        if kind != "audio" {
            continue;
        }
        let Ok(pcm) = opus.decode_frame(&payload) else {
            continue;
        };
        pipeline.remote_audio_frames.fetch_add(1, Ordering::Release);
        let Some(speaker) = speaker.as_ref() else {
            continue;
        };
        let pcm = resample_from_48k_stereo(&pcm, speaker_rate, speaker_channels);
        if let Err(error) = speaker.play_pcm(&pcm) {
            pipeline.set_error(format!("speaker playback failed: {error}"));
        }
    }
}

/// Video loop: own the camera (or screen) source, keep the
/// latest frame as the local preview, and switch sources when
/// the flags change. Runs on a plain thread until `stop` is set.
/// A source that fails to open is retried once a second and the
/// failure recorded; the loop never produces a fake frame.
//
// The loop owns the pipeline and the config for the thread's
// lifetime (they are moved into the spawned thread), so passing
// them by value is the point, not a needless copy.
#[allow(clippy::needless_pass_by_value)]
fn video_loop(
    pipeline: Arc<MediaPipeline>,
    config: PipelineConfig,
    width: u32,
    height: u32,
    fps: u32,
) {
    let mut source: Option<Box<dyn VideoCapture>> = None;
    let mut source_is_screen = false;
    let mut last_open_attempt = std::time::Instant::now()
        .checked_sub(std::time::Duration::from_secs(2))
        .unwrap_or_else(std::time::Instant::now);
    while !pipeline.is_stopped() {
        let want_screen = pipeline.is_screen_sharing();
        let want_off = pipeline.is_camera_off() && !want_screen;
        if want_off {
            if let Some(mut source) = source.take() {
                source.stop();
            }
            source_is_screen = false;
            if let Ok(mut preview) = pipeline.local_preview.lock() {
                *preview = None;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
            continue;
        }
        let need_new_source = match source.as_ref() {
            None => true,
            Some(_) => source_is_screen != want_screen,
        };
        if need_new_source {
            if let Some(mut old) = source.take() {
                old.stop();
            }
            source_is_screen = want_screen;
            // Do not hammer a failing device: at most one open
            // attempt per second.
            let since_attempt = last_open_attempt.elapsed();
            if since_attempt < std::time::Duration::from_secs(1) {
                std::thread::sleep(std::time::Duration::from_secs(1).saturating_sub(since_attempt));
            }
            last_open_attempt = std::time::Instant::now();
            let opened: std::result::Result<Box<dyn VideoCapture>, CaptureError> = if want_screen {
                match &config.screen_capture_factory {
                    Some(factory) => factory().map(|capture| {
                        Box::new(ScreenCaptureAdapter::new(capture)) as Box<dyn VideoCapture>
                    }),
                    None => create_screen_capture().map(|capture| {
                        Box::new(ScreenCaptureAdapter::new(capture)) as Box<dyn VideoCapture>
                    }),
                }
            } else {
                create_camera(0)
            };
            match opened.and_then(|mut opened| {
                // `ScreenCaptureAdapter` forwards width/height away
                // and passes only the fps to the screen capturer.
                opened.start(width, height, fps).map(|()| opened)
            }) {
                Ok(opened) => source = Some(opened),
                Err(error) => {
                    pipeline.set_error(format!(
                        "could not open {}: {error}",
                        if want_screen {
                            "screen capture"
                        } else {
                            "camera"
                        }
                    ));
                    std::thread::sleep(std::time::Duration::from_secs(1));
                    continue;
                }
            }
        }
        match source.as_mut().map(|source| source.next_frame()) {
            Some(Ok(Some(frame))) => {
                if let Ok(mut preview) = pipeline.local_preview.lock() {
                    *preview = Some(frame);
                }
            }
            Some(Ok(None)) | None => {
                std::thread::sleep(std::time::Duration::from_millis(u64::from(
                    1000 / fps.max(1),
                )));
            }
            Some(Err(error)) => {
                pipeline.set_error(format!("capture error: {error}"));
                if let Some(mut old) = source.take() {
                    old.stop();
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        }
    }
    if let Some(mut source) = source.take() {
        source.stop();
    }
}

/// Resample interleaved PCM from `in_rate` / `in_channels` to
/// 48 kHz stereo, the Opus format. Mono is duplicated to both
/// channels; more than two channels keep the first two. Linear
/// interpolation; exact (a copy, up to channel mapping) when the
/// input is already 48 kHz stereo.
#[must_use]
pub fn resample_to_48k_stereo(pcm: &[i16], in_rate: u32, in_channels: u16) -> Vec<i16> {
    resample_pcm(pcm, in_rate, in_channels, OPUS_SAMPLE_RATE, 2)
}

/// Resample interleaved 48 kHz stereo PCM to `out_rate` /
/// `out_channels` (the speaker's negotiated format). Stereo to
/// mono averages the channels; mono duplicates.
#[must_use]
pub fn resample_from_48k_stereo(pcm: &[i16], out_rate: u32, out_channels: u16) -> Vec<i16> {
    resample_pcm(pcm, OPUS_SAMPLE_RATE, 2, out_rate, out_channels)
}

/// Resample interleaved PCM between two rates / channel counts.
/// Linear interpolation on fixed-point positions.
fn resample_pcm(
    pcm: &[i16],
    in_rate: u32,
    in_channels: u16,
    out_rate: u32,
    out_channels: u16,
) -> Vec<i16> {
    let in_channels = usize::from(in_channels.max(1));
    let out_channels = usize::from(out_channels.max(1));
    if pcm.is_empty() || in_rate == 0 || out_rate == 0 {
        return Vec::new();
    }
    let frames_in = pcm.len() / in_channels;
    if frames_in == 0 {
        return Vec::new();
    }
    if in_rate == out_rate && in_channels == out_channels {
        return pcm.to_vec();
    }
    let frames_out = usize::try_from(
        u64::try_from(frames_in).unwrap_or(0) * u64::from(out_rate) / u64::from(in_rate),
    )
    .unwrap_or(0);
    let frames_out = frames_out.max(1);
    let mut out = Vec::with_capacity(frames_out.saturating_mul(out_channels));
    for out_frame in 0..frames_out {
        // Fixed-point source position: out_frame * in_rate / out_rate.
        let pos_fp = (u64::try_from(out_frame).unwrap_or(0) * u64::from(in_rate) * 65_536)
            / u64::from(out_rate);
        let index = (pos_fp >> 16) as usize;
        let frac = (pos_fp & 0xFFFF) as i32;
        let index = index.min(frames_in - 1);
        let next = (index + 1).min(frames_in - 1);
        for out_channel in 0..out_channels {
            let sample = if out_channels == 1 && in_channels >= 2 {
                // Stereo -> mono: average the first two channels.
                let left = sample_at(pcm, in_channels, index, 0, next, frac);
                let right = sample_at(pcm, in_channels, index, 1, next, frac);
                (left + right) / 2
            } else {
                let in_channel = out_channel.min(in_channels - 1);
                sample_at(pcm, in_channels, index, in_channel, next, frac)
            };
            out.push(i16::try_from(sample).unwrap_or({
                if sample < 0 {
                    i16::MIN
                } else {
                    i16::MAX
                }
            }));
        }
    }
    out
}

/// One interpolated sample: `pcm` at `frame`/`next`, channel
/// `channel`, fractional position `frac` / 65536.
fn sample_at(
    pcm: &[i16],
    in_channels: usize,
    frame: usize,
    channel: usize,
    next: usize,
    frac: i32,
) -> i32 {
    let a = i32::from(pcm[frame.saturating_mul(in_channels).saturating_add(channel)]);
    let b = i32::from(pcm[next.saturating_mul(in_channels).saturating_add(channel)]);
    a + (b - a) * frac / 65_536
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webrtc::{add_audio_track, create_peer_connection};

    #[test]
    fn resample_passthrough_48k_stereo() {
        let pcm = vec![100i16, -100, 200, -200];
        assert_eq!(resample_to_48k_stereo(&pcm, 48_000, 2), pcm);
    }

    #[test]
    fn resample_mono_duplicates_to_stereo() {
        let pcm = vec![100i16, 200, 300];
        assert_eq!(
            resample_to_48k_stereo(&pcm, 48_000, 1),
            vec![100, 100, 200, 200, 300, 300]
        );
    }

    #[test]
    fn resample_44k_to_48k_keeps_length_ratio_and_tone() {
        // 20 ms of 440 Hz mono at 44.1 kHz = 882 samples.
        let pcm: Vec<i16> = (0..882)
            .map(|n| {
                #[allow(clippy::cast_precision_loss)]
                // `n` is 0..882; the loss is far below the sample
                // scale and this is test data.
                let phase = n as f32 * 440.0 * 2.0 * std::f32::consts::PI / 44_100.0;
                #[allow(clippy::cast_possible_truncation)]
                let sample = (phase.sin() * 12_000.0) as i16;
                sample
            })
            .collect();
        let out = resample_to_48k_stereo(&pcm, 44_100, 1);
        // 20 ms at 48 kHz stereo = 960 frames * 2 channels.
        assert_eq!(out.len(), 960 * 2);
        assert!(out.iter().any(|&s| s.abs() > 5000));
        // Stereo channels agree (mono source duplicated).
        assert_eq!(out[0], out[1]);
    }

    #[test]
    fn resample_stereo_to_mono_averages() {
        let pcm = vec![1000i16, -1000, 2000, -2000];
        assert_eq!(resample_from_48k_stereo(&pcm, 48_000, 1), vec![0, 0]);
    }

    #[test]
    fn resample_empty_stays_empty() {
        assert_eq!(resample_to_48k_stereo(&[], 48_000, 2), [] as [i16; 0]);
        assert_eq!(resample_from_48k_stereo(&[], 48_000, 1), [] as [i16; 0]);
    }

    #[tokio::test]
    async fn pipeline_starts_and_stops_without_devices() {
        // Headless sandbox: no mic/speaker/camera. The pipeline
        // must still start, record the missing backends honestly,
        // and stop cleanly.
        let runtime = tokio::runtime::Handle::current();
        let pc = Box::pin(create_peer_connection(None)).await.unwrap();
        let audio_track = add_audio_track(&pc).await.unwrap();
        let sink = RemoteTrackSink::new();
        let config = PipelineConfig {
            video_enabled: false,
            ..PipelineConfig::default()
        };
        let pipeline = MediaPipeline::start(&runtime, audio_track, sink, config).await;
        assert!(!pipeline.is_stopped());
        pipeline.set_muted(true);
        assert!(pipeline.is_muted());
        pipeline.set_muted(false);
        pipeline.set_camera_off(true);
        assert!(pipeline.is_camera_off());
        pipeline.set_screen_sharing(true);
        assert!(pipeline.is_screen_sharing());
        assert!(pipeline.local_preview_png().is_none());
        pipeline.stop();
        assert!(pipeline.is_stopped());
        pipeline.stop();
        pc.close().await.unwrap();
    }

    #[tokio::test]
    async fn pipeline_counts_remote_audio_and_video() {
        let runtime = tokio::runtime::Handle::current();
        let pc = Box::pin(create_peer_connection(None)).await.unwrap();
        let audio_track = add_audio_track(&pc).await.unwrap();
        let sink = RemoteTrackSink::new();
        let sender = sink.sender();
        let config = PipelineConfig {
            video_enabled: false,
            ..PipelineConfig::default()
        };
        let pipeline = MediaPipeline::start(&runtime, audio_track, sink, config).await;
        // One real Opus packet (20 ms silence) + one video payload.
        let mut opus = OpusAudio::new().unwrap();
        let packet = opus.encode_pcm(&vec![0i16; 960 * 2]).unwrap();
        sender.send(("audio".to_string(), packet)).await.unwrap();
        sender
            .send(("video".to_string(), vec![0u8; 128]))
            .await
            .unwrap();
        let start = std::time::Instant::now();
        while start.elapsed() < std::time::Duration::from_secs(5) {
            let stats = pipeline.stats();
            if stats.remote_audio_frames >= 1 && stats.remote_video_frames >= 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let stats = pipeline.stats();
        assert_eq!(stats.remote_audio_frames, 1);
        assert_eq!(stats.remote_video_frames, 1);
        assert_eq!(stats.remote_video_bytes, 128);
        pipeline.stop();
        pc.close().await.unwrap();
    }
}
