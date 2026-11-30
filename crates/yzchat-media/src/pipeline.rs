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
//!   the UI's self-view). The same frames are also VP8-encoded
//!   and sent on the call's video track as RFC 7741 packets
//!   (`Vp8Encoder` + `Vp8Payloader`, one keyframe every 5 s on
//!   desktop, every 1 s on Android — the pure-Rust encoder on
//!   desktop, the `MediaCodec` hardware encoder on Android).
//!   Camera-off stops the source; toggling screen share
//!   switches the source (and forces a keyframe).
//! - Remote video: the sink's `"video"` payloads are reassembled
//!   into VP8 frames and decoded
//!   ([`MediaPipeline::remote_video_frame`], I420 on desktop,
//!   RGBA on Android, for the UI); a frame that arrives before
//!   any keyframe is counted as needs-keyframe and dropped; a
//!   corrupt frame is counted and dropped — neither ever
//!   produces a fake frame.
//!
//! Honest gap: there is no PLI / FIR signalling yet, so a
//! receiver that loses a keyframe waits for the encoder's
//! periodic keyframe (every 5 s on desktop, every 1 s on
//! Android) instead of asking the sender for one. The remote
//! frame assembler also frames on the VP8 S bit, not the RTP
//! marker bit (the sink does not carry it), so each remote frame
//! is delivered one frame late and the final frame before hangup
//! is dropped. Audio over WebRTC is complete; video transport
//! is real on desktop and on Android.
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

#[cfg(target_os = "android")]
use crate::android_vp8::{
    parse_vp8_keyframe_dimensions, Vp8Decoder, Vp8Encoder, Vp8FrameAssembler, VP8_CLOCK_RATE,
    VP8_PAYLOAD_TYPE, VP8_RTP_MTU,
};
use crate::audio::{
    create_mic, create_speaker, MicSource, OpusAudio, SpeakerSink, OPUS_SAMPLE_RATE,
};
use crate::capture::{
    create_camera, create_screen_capture, CaptureError, ScreenCapture, ScreenCaptureAdapter,
    VideoCapture,
};
#[cfg(target_os = "android")]
use crate::video::rgba_to_i420;
use crate::video::{VideoConfig, VideoFrame};
#[cfg(not(target_os = "android"))]
use crate::vp8::{
    Vp8DecodeError, Vp8Decoder, Vp8Encoder, Vp8FrameAssembler, VP8_CLOCK_RATE, VP8_PAYLOAD_TYPE,
    VP8_RTP_MTU,
};
use crate::webrtc::RemoteTrackSink;

/// RTP payload type for Opus in the default codec set.
pub const OPUS_PAYLOAD_TYPE: u8 = 111;
/// RTP timestamp step per 20 ms Opus frame at 48 kHz.
pub const OPUS_RTP_TIMESTAMP_STEP: u32 = 960;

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
    /// The call's VP8 video track, when one was created. The
    /// camera thread VP8-encodes captured frames onto it (the
    /// pure-Rust encoder on desktop, the `MediaCodec` hardware
    /// encoder on Android). `None` means preview only, never a
    /// fake send.
    pub video_track: Option<Arc<TrackLocalStaticRTP>>,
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
            video_track: None,
            screen_capture_factory: None,
        }
    }
}

/// Live counters for a pipeline.
#[derive(Clone, Copy, Debug, Default)]
pub struct PipelineStats {
    /// Opus RTP packets sent on the audio track.
    pub sent_audio_packets: u64,
    /// VP8 RTP packets sent on the video track.
    pub sent_video_packets: u64,
    /// VP8 frames sent on the video track.
    pub sent_video_frames: u64,
    /// Captured frames dropped because the encoder could not
    /// take them in time (never queued — a drop is a counter,
    /// not a freeze).
    pub video_frames_dropped: u64,
    /// Remote audio payloads received and decoded.
    pub remote_audio_frames: u64,
    /// Remote video payloads received (VP8, counted on arrival).
    pub remote_video_frames: u64,
    /// Remote video payload bytes received.
    pub remote_video_bytes: u64,
    /// Remote VP8 frames reassembled and decoded.
    pub remote_video_decoded: u64,
    /// Remote VP8 frames dropped as corrupt.
    pub remote_video_errors: u64,
    /// Remote VP8 interframes dropped for want of a keyframe.
    pub remote_video_needs_keyframe: u64,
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
    remote_video: Arc<Mutex<Option<VideoFrame>>>,
    sent_audio_packets: AtomicU64,
    sent_video_packets: AtomicU64,
    sent_video_frames: AtomicU64,
    video_frames_dropped: AtomicU64,
    remote_audio_frames: AtomicU64,
    remote_video_frames: AtomicU64,
    remote_video_bytes: AtomicU64,
    remote_video_decoded: AtomicU64,
    remote_video_errors: AtomicU64,
    remote_video_needs_keyframe: AtomicU64,
    has_mic: AtomicBool,
    has_speaker: AtomicBool,
    last_error: Mutex<Option<String>>,
    /// The latest screen-share-specific failure, if any: the
    /// capture could not be opened, or it produced no frames
    /// (the user declined the system screen-capture dialog).
    /// `None` when sharing never failed or is not running. The
    /// app shows this on the call screen while sharing.
    screen_error: Mutex<Option<String>>,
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
            remote_video: Arc::new(Mutex::new(None)),
            sent_audio_packets: AtomicU64::new(0),
            sent_video_packets: AtomicU64::new(0),
            sent_video_frames: AtomicU64::new(0),
            video_frames_dropped: AtomicU64::new(0),
            remote_audio_frames: AtomicU64::new(0),
            remote_video_frames: AtomicU64::new(0),
            remote_video_bytes: AtomicU64::new(0),
            remote_video_decoded: AtomicU64::new(0),
            remote_video_errors: AtomicU64::new(0),
            remote_video_needs_keyframe: AtomicU64::new(0),
            has_mic: AtomicBool::new(false),
            has_speaker: AtomicBool::new(false),
            last_error: Mutex::new(None),
            screen_error: Mutex::new(None),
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
        // Remote-media task: sink -> Opus decode -> speaker, and
        // sink -> VP8 reassemble -> decode -> remote video frame.
        {
            let pipeline = Arc::clone(&pipeline);
            let pipeline_for_task = Arc::clone(&pipeline);
            let speaker = speaker.clone();
            let handle = runtime.spawn(async move {
                remote_media_loop(pipeline_for_task, sink, speaker).await;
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
            // The resolved tier's capture size, not just the
            // named preset: a device-capped tier narrows this
            // below the preset (see `video_send`).
            let (width, height, fps) = config.video.capture_dimensions();
            let handle = runtime.clone();
            std::thread::spawn(move || {
                video_loop(pipeline, config, width, height, fps, &handle);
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

    /// The latest decoded remote video frame, if any: I420 on
    /// desktop, RGBA on Android (the `MediaCodec` decoder outputs
    /// YUV, converted to RGBA for the UI).
    #[must_use]
    pub fn remote_video_frame(&self) -> Option<VideoFrame> {
        self.remote_video.lock().ok()?.clone()
    }

    /// The latest local frame as a PNG (RGBA8), for the UI's
    /// self-view. `None` when no frame has been captured yet or
    /// encoding fails.
    #[must_use]
    pub fn local_preview_png(&self) -> Option<Vec<u8>> {
        frame_to_png(&self.local_preview()?)
    }

    /// The latest local frame as a PNG (RGBA8), downscaled to
    /// at most `max_width` pixels wide, for the UI's self-view.
    /// A 1080p frame is far bigger than the self-view needs;
    /// the full-size PNG is a waste of memory on every refresh.
    /// `None` when no frame has been captured yet or encoding
    /// fails.
    #[must_use]
    pub fn local_preview_png_scaled(&self, max_width: u32) -> Option<Vec<u8>> {
        let frame = self.local_preview()?;
        let scaled = crate::video::scale_rgba_to_fit(&frame, max_width, u32::MAX);
        frame_to_png(&scaled)
    }

    /// The latest decoded remote frame as a PNG (RGBA8), for the
    /// UI's remote-video area. `None` when no remote frame has
    /// been decoded yet or encoding fails. I420 frames (desktop)
    /// are converted to RGBA first; RGBA frames (Android) are
    /// encoded directly. Any other format is rejected, never
    /// misread as RGBA.
    #[must_use]
    pub fn remote_video_png(&self) -> Option<Vec<u8>> {
        self.remote_preview_png_scaled(u32::MAX)
    }

    /// The latest decoded remote frame as a PNG (RGBA8),
    /// downscaled to at most `max_width` pixels wide, for the
    /// UI's remote-video area. Same conversion as
    /// [`Self::remote_video_png`], scaled for the display size.
    #[must_use]
    pub fn remote_preview_png_scaled(&self, max_width: u32) -> Option<Vec<u8>> {
        let frame = self.remote_video_frame()?;
        let rgba = if frame.format == "RGBA" {
            frame
        } else {
            crate::video::i420_to_rgba_frame(&frame)?
        };
        let scaled = crate::video::scale_rgba_to_fit(&rgba, max_width, u32::MAX);
        frame_to_png(&scaled)
    }

    /// Live counters for this pipeline.
    #[must_use]
    pub fn stats(&self) -> PipelineStats {
        PipelineStats {
            sent_audio_packets: self.sent_audio_packets.load(Ordering::Acquire),
            sent_video_packets: self.sent_video_packets.load(Ordering::Acquire),
            sent_video_frames: self.sent_video_frames.load(Ordering::Acquire),
            video_frames_dropped: self.video_frames_dropped.load(Ordering::Acquire),
            remote_audio_frames: self.remote_audio_frames.load(Ordering::Acquire),
            remote_video_frames: self.remote_video_frames.load(Ordering::Acquire),
            remote_video_bytes: self.remote_video_bytes.load(Ordering::Acquire),
            remote_video_decoded: self.remote_video_decoded.load(Ordering::Acquire),
            remote_video_errors: self.remote_video_errors.load(Ordering::Acquire),
            remote_video_needs_keyframe: self.remote_video_needs_keyframe.load(Ordering::Acquire),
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

    /// The latest screen-share-specific failure, if any: the
    /// capture could not be opened, or it produced no frames
    /// (the user declined the system screen-capture dialog).
    /// `None` when sharing never failed or is not running.
    #[must_use]
    pub fn screen_share_error(&self) -> Option<String> {
        self.screen_error.lock().ok()?.clone()
    }

    fn set_screen_error(&self, message: String) {
        if let Ok(mut guard) = self.screen_error.lock() {
            *guard = Some(message);
        }
    }

    fn clear_screen_error(&self) {
        if let Ok(mut guard) = self.screen_error.lock() {
            *guard = None;
        }
    }
}

/// Encode one RGBA frame as a PNG. `None` when the frame is not
/// RGBA, its data is the wrong length, or encoding fails.
fn frame_to_png(frame: &VideoFrame) -> Option<Vec<u8>> {
    if frame.format != "RGBA" {
        return None;
    }
    png_rgba(frame.width, frame.height, &frame.data)
}

/// Encode RGBA8888 bytes as a PNG. `None` when the data is too
/// short for the size or the encoder fails.
fn png_rgba(width: u32, height: u32, rgba: &[u8]) -> Option<Vec<u8>> {
    let expected = usize::try_from(width)
        .ok()?
        .checked_mul(usize::try_from(height).ok()?)?
        .checked_mul(4)?;
    if rgba.len() < expected {
        return None;
    }
    let mut buf = Vec::new();
    let mut encoder = png::Encoder::new(&mut buf, width, height);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header().ok()?;
    writer.write_image_data(rgba).ok()?;
    writer.finish().ok()?;
    Some(buf)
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

/// Remote-media loop: sink payloads -> Opus decode -> speaker
/// for audio, and sink payloads -> VP8 reassemble -> decode ->
/// latest remote frame for video (desktop only; on Android video
/// payloads are counted, not decoded). Runs on the runtime until
/// `stop` is set or the sink closes.
//
// The task owns the sink and the speaker for its lifetime (they
// are moved into the spawned task), so passing them by value is
// the point, not a needless copy.
#[allow(clippy::needless_pass_by_value)]
async fn remote_media_loop(
    pipeline: Arc<MediaPipeline>,
    sink: RemoteTrackSink,
    speaker: Option<Arc<dyn SpeakerSink>>,
) {
    let Ok(mut opus) = OpusAudio::new() else {
        pipeline.set_error("Opus decoder could not be created".to_string());
        return;
    };
    #[cfg(not(target_os = "android"))]
    let mut assembler = Vp8FrameAssembler::new();
    #[cfg(not(target_os = "android"))]
    let mut vp8_decoder = Vp8Decoder::new();
    #[cfg(target_os = "android")]
    let mut assembler = Vp8FrameAssembler::new();
    #[cfg(target_os = "android")]
    let mut vp8_decoder = match Vp8Decoder::new() {
        Ok(decoder) => Some(decoder),
        Err(error) => {
            pipeline.set_error(format!("VP8 decoder unavailable: {error}"));
            None
        }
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
            #[cfg(not(target_os = "android"))]
            if let Some(frame) = assembler.feed(&payload) {
                match vp8_decoder.decode(&frame) {
                    Ok(Some(decoded)) => {
                        pipeline
                            .remote_video_decoded
                            .fetch_add(1, Ordering::Release);
                        if let Ok(mut guard) = pipeline.remote_video.lock() {
                            *guard = Some(decoded);
                        }
                    }
                    // An invisible alt-ref update: references
                    // moved, nothing to show — still decoded.
                    Ok(None) => {
                        pipeline
                            .remote_video_decoded
                            .fetch_add(1, Ordering::Release);
                    }
                    Err(Vp8DecodeError::NeedKeyframe) => {
                        pipeline
                            .remote_video_needs_keyframe
                            .fetch_add(1, Ordering::Release);
                    }
                    Err(_) => {
                        pipeline.remote_video_errors.fetch_add(1, Ordering::Release);
                    }
                }
            }
            #[cfg(target_os = "android")]
            handle_remote_video_frame_android(
                &pipeline,
                &mut assembler,
                &mut vp8_decoder,
                &payload,
            );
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

/// Handle one reassembled remote VP8 frame on Android: decode
/// it with the MediaCodec decoder and store the latest RGBA
/// frame for the UI. `decoder` is `None` when the device has no
/// VP8 decoder (every frame then counts as an error, never a
/// fake frame).
#[cfg(target_os = "android")]
fn handle_remote_video_frame_android(
    pipeline: &MediaPipeline,
    assembler: &mut Vp8FrameAssembler,
    decoder: &mut Option<Vp8Decoder>,
    payload: &[u8],
) {
    let Some(frame) = assembler.feed(payload) else {
        return;
    };
    // Whether the decoder has seen a keyframe yet, read before
    // decoding (the decode below may configure it).
    let had_keyframe = decoder.as_ref().is_some_and(|codec| codec.is_configured());
    let is_keyframe = parse_vp8_keyframe_dimensions(&frame).is_some();
    match decoder.as_mut().map(|codec| codec.decode(&frame)) {
        Some(Ok(Some(decoded))) => {
            pipeline
                .remote_video_decoded
                .fetch_add(1, Ordering::Release);
            if let Ok(mut guard) = pipeline.remote_video.lock() {
                *guard = Some(VideoFrame {
                    width: decoded.width,
                    height: decoded.height,
                    format: "RGBA".to_string(),
                    data: decoded.rgba,
                });
            }
        }
        Some(Ok(None)) => {
            // No output yet: an interframe before any keyframe
            // is a missing keyframe; a configured decoder that
            // has not produced output yet is still a decode in
            // progress.
            if !is_keyframe && !had_keyframe {
                pipeline
                    .remote_video_needs_keyframe
                    .fetch_add(1, Ordering::Release);
            } else {
                pipeline
                    .remote_video_decoded
                    .fetch_add(1, Ordering::Release);
            }
        }
        Some(Err(_)) | None => {
            pipeline.remote_video_errors.fetch_add(1, Ordering::Release);
        }
    }
}

/// Desktop-only sender for the VP8 video track: owns the
/// encoder, the RFC 7741 packetiser and the RTP sequence /
/// timestamp state for one call. Created lazily on the first
/// captured frame, so the encoder matches the frame's actual
/// size (capture negotiates down from the request).
#[cfg(not(target_os = "android"))]
struct VideoTrackSender {
    track: Arc<TrackLocalStaticRTP>,
    ssrc: u32,
    sequence: u16,
    timestamp: u32,
    encoder: Option<Vp8Encoder>,
    payloader: rtc::rtp::codec::vp8::Vp8Payloader,
}

#[cfg(not(target_os = "android"))]
impl VideoTrackSender {
    fn new(track: Arc<TrackLocalStaticRTP>, ssrc: u32) -> Self {
        let mut payloader = rtc::rtp::codec::vp8::Vp8Payloader::default();
        // Picture IDs let a receiver detect loss inside a frame
        // (2 bytes per packet); the assembler does not need them
        // yet, but a future loss-aware receiver will.
        payloader.enable_picture_id = true;
        Self {
            track,
            ssrc,
            sequence: 0,
            timestamp: 0,
            encoder: None,
            payloader,
        }
    }

    /// Ask the encoder for a keyframe on the next frame (after a
    /// source switch, so the peer resyncs instead of waiting for
    /// the periodic keyframe). No-op before the encoder exists.
    fn request_keyframe(&mut self) {
        if let Some(encoder) = self.encoder.as_mut() {
            encoder.request_keyframe();
        }
    }

    /// VP8-encode one captured frame and send it on the video
    /// track as RFC 7741 packets (marker on the last packet of
    /// the frame). A frame rate control skips is not an error;
    /// an encoder failure is recorded and the send skipped.
    fn send(
        &mut self,
        pipeline: &MediaPipeline,
        frame: &VideoFrame,
        video: &VideoConfig,
        fps: u32,
        runtime: &tokio::runtime::Handle,
    ) {
        use rtc::rtp::packetizer::Payloader;
        if self.encoder.is_none() {
            let bitrate_bps = if video.max_bitrate_kbps == 0 {
                2_000_000
            } else {
                video.max_bitrate_kbps.saturating_mul(1000)
            };
            match Vp8Encoder::new(frame.width, frame.height, fps, bitrate_bps) {
                Ok(encoder) => self.encoder = Some(encoder),
                Err(error) => {
                    pipeline.set_error(format!("VP8 encoder could not be created: {error}"));
                    return;
                }
            }
        }
        let Some(encoder) = self.encoder.as_mut() else {
            return;
        };
        let vp8_frame = match encoder.encode(frame) {
            Ok(Some(vp8_frame)) => vp8_frame,
            Ok(None) => return, // rate control skipped this frame
            Err(error) => {
                pipeline.set_error(format!("VP8 encode failed: {error}"));
                return;
            }
        };
        let Ok(fragments) = self
            .payloader
            .payload(VP8_RTP_MTU, &Bytes::from(vp8_frame.data))
        else {
            pipeline.set_error("VP8 packetisation failed".to_string());
            return;
        };
        let count = fragments.len();
        for (index, fragment) in fragments.into_iter().enumerate() {
            let packet = RtpPacket {
                header: RtpHeader {
                    version: 2,
                    padding: false,
                    extension: false,
                    marker: index + 1 == count,
                    payload_type: VP8_PAYLOAD_TYPE,
                    sequence_number: self.sequence,
                    timestamp: self.timestamp,
                    ssrc: self.ssrc,
                    csrc: Vec::new(),
                    extension_profile: 0,
                    extensions: Vec::new(),
                    extensions_padding: 0,
                },
                payload: fragment,
            };
            self.sequence = self.sequence.wrapping_add(1);
            if runtime.block_on(self.track.write_rtp(packet)).is_ok() {
                pipeline.sent_video_packets.fetch_add(1, Ordering::Release);
            }
        }
        self.timestamp = self.timestamp.wrapping_add(VP8_CLOCK_RATE / fps.max(1));
        pipeline.sent_video_frames.fetch_add(1, Ordering::Release);
    }
}

/// Android sender for the VP8 video track: the MediaCodec
/// hardware encoder (`android_vp8`), the RFC 7741 packetiser
/// and the RTP sequence / timestamp state for one call.
/// Created lazily on the first captured frame, so the encoder
/// matches the frame's actual size (capture negotiates down
/// from the request); recreated when the frame size changes
/// (source switch), with a keyframe forced so the peer resyncs
/// immediately.
#[cfg(target_os = "android")]
struct VideoTrackSender {
    track: Arc<TrackLocalStaticRTP>,
    ssrc: u32,
    sequence: u16,
    timestamp: u32,
    encoder: Option<Vp8Encoder>,
    payloader: rtc::rtp::codec::vp8::Vp8Payloader,
    /// When the call started, for monotonic presentation
    /// timestamps (the camera gives no pts of its own).
    started: std::time::Instant,
}

#[cfg(target_os = "android")]
impl VideoTrackSender {
    fn new(track: Arc<TrackLocalStaticRTP>, ssrc: u32) -> Self {
        let mut payloader = rtc::rtp::codec::vp8::Vp8Payloader::default();
        // Picture IDs let a receiver detect loss inside a frame
        // (2 bytes per packet); the assembler does not need them
        // yet, but a future loss-aware receiver will.
        payloader.enable_picture_id = true;
        Self {
            track,
            ssrc,
            sequence: 0,
            timestamp: 0,
            encoder: None,
            payloader,
            started: std::time::Instant::now(),
        }
    }

    /// Ask the encoder for a keyframe on the next frame (after a
    /// source switch, so the peer resyncs instead of waiting for
    /// the periodic keyframe). No-op before the encoder exists.
    fn request_keyframe(&mut self) {
        if let Some(encoder) = self.encoder.as_mut() {
            encoder.request_keyframe();
        }
    }

    /// VP8-encode one captured frame and send it on the video
    /// track as RFC 7741 packets (marker on the last packet of
    /// the frame). The frame is RGBA (the capture format); it is
    /// converted to planar I420 first. A frame the encoder
    /// cannot take within 10 ms is dropped and counted, never
    /// queued; an encoder failure is recorded and the send
    /// skipped.
    fn send(
        &mut self,
        pipeline: &MediaPipeline,
        frame: &VideoFrame,
        video: &VideoConfig,
        fps: u32,
        runtime: &tokio::runtime::Handle,
    ) {
        use rtc::rtp::packetizer::Payloader;
        if self
            .encoder
            .as_ref()
            .is_some_and(|encoder| encoder.dimensions() != (frame.width, frame.height))
        {
            // Source switch or renegotiated size: the encoder
            // was configured for the old size. Drop it; the
            // block below recreates it (and forces a keyframe).
            self.encoder = None;
        }
        if self.encoder.is_none() {
            let bitrate_bps = if video.max_bitrate_kbps == 0 {
                2_000_000
            } else {
                video.max_bitrate_kbps.saturating_mul(1000)
            };
            match Vp8Encoder::new(frame.width, frame.height, fps, bitrate_bps) {
                Ok(mut encoder) => {
                    encoder.request_keyframe();
                    self.encoder = Some(encoder);
                }
                Err(error) => {
                    pipeline.set_error(format!("VP8 encoder could not be created: {error}"));
                    return;
                }
            }
        }
        let Some(encoder) = self.encoder.as_mut() else {
            return;
        };
        let Some((y, u, v)) = rgba_to_i420(frame) else {
            pipeline.set_error("captured frame is not RGBA — cannot VP8-encode it".to_string());
            return;
        };
        let pts_us = i64::try_from(self.started.elapsed().as_micros()).unwrap_or(0);
        let encoded = match encoder.encode_yuv420_planar(&y, &u, &v, pts_us) {
            Ok(frames) => frames,
            Err(error) => {
                pipeline.set_error(format!("VP8 encode failed: {error}"));
                return;
            }
        };
        if encoded.is_empty() {
            // Encoder busy: drop the frame, count it, keep going.
            pipeline
                .video_frames_dropped
                .fetch_add(1, Ordering::Release);
            return;
        }
        for encoded_frame in encoded {
            let Ok(fragments) = self
                .payloader
                .payload(VP8_RTP_MTU, &Bytes::from(encoded_frame.data))
            else {
                pipeline.set_error("VP8 packetisation failed".to_string());
                return;
            };
            let count = fragments.len();
            for (index, fragment) in fragments.into_iter().enumerate() {
                let packet = RtpPacket {
                    header: RtpHeader {
                        version: 2,
                        padding: false,
                        extension: false,
                        marker: index + 1 == count,
                        payload_type: VP8_PAYLOAD_TYPE,
                        sequence_number: self.sequence,
                        timestamp: self.timestamp,
                        ssrc: self.ssrc,
                        csrc: Vec::new(),
                        extension_profile: 0,
                        extensions: Vec::new(),
                        extensions_padding: 0,
                    },
                    payload: fragment,
                };
                self.sequence = self.sequence.wrapping_add(1);
                if runtime.block_on(self.track.write_rtp(packet)).is_ok() {
                    pipeline.sent_video_packets.fetch_add(1, Ordering::Release);
                }
            }
            pipeline.sent_video_frames.fetch_add(1, Ordering::Release);
        }
        self.timestamp = self.timestamp.wrapping_add(VP8_CLOCK_RATE / fps.max(1));
    }
}

/// Video loop: own the camera (or screen) source, keep the
/// latest frame as the local preview, and switch sources when
/// the flags change. Runs on a plain thread until `stop` is set.
/// A source that fails to open is retried once a second and the
/// failure recorded; the loop never produces a fake frame.
/// Captured frames are also VP8-encoded onto the call's video
/// track when one was configured (pure-Rust encoder on desktop,
/// `MediaCodec` hardware encoder on Android).
//
// The loop owns the pipeline and the config for the thread's
// lifetime (they are moved into the spawned thread), so passing
// them by value is the point, not a needless copy.
#[allow(clippy::needless_pass_by_value)]
// The loop owns the source lifecycle (open / switch / retry /
// stop) as one state machine; splitting it would scatter that
// state across helpers and make the transitions harder to
// follow, so the length is accepted.
#[allow(clippy::too_many_lines)]
fn video_loop(
    pipeline: Arc<MediaPipeline>,
    config: PipelineConfig,
    width: u32,
    height: u32,
    fps: u32,
    runtime: &tokio::runtime::Handle,
) {
    let mut video_sender = config.video_track.as_ref().map(|track| {
        let track = Arc::clone(track);
        let ssrc = runtime
            .block_on(track.ssrcs())
            .into_iter()
            .next()
            .unwrap_or(0);
        VideoTrackSender::new(track, ssrc)
    });
    let mut source: Option<Box<dyn VideoCapture>> = None;
    let mut source_is_screen = false;
    let mut last_open_attempt = std::time::Instant::now()
        .checked_sub(std::time::Duration::from_secs(2))
        .unwrap_or_else(std::time::Instant::now);
    // Screen-share failure tracking: an opened screen source
    // that never produces a frame means the user declined the
    // system screen-capture dialog (on Android there is no
    // callback for that — the activity just finishes).
    let mut screen_opened_at: Option<std::time::Instant> = None;
    let mut screen_frames: u64 = 0;
    let mut screen_timeout_reported = false;
    while !pipeline.is_stopped() {
        let want_screen = pipeline.is_screen_sharing();
        let want_off = pipeline.is_camera_off() && !want_screen;
        if want_off {
            if let Some(mut source) = source.take() {
                source.stop();
            }
            source_is_screen = false;
            screen_opened_at = None;
            screen_frames = 0;
            screen_timeout_reported = false;
            pipeline.clear_screen_error();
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
            if source_is_screen {
                // A fresh source gets a fresh error state: the
                // old share's failure does not follow the camera.
                pipeline.clear_screen_error();
                screen_opened_at = None;
                screen_frames = 0;
                screen_timeout_reported = false;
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
                Ok(opened) => {
                    source = Some(opened);
                    if want_screen {
                        screen_opened_at = Some(std::time::Instant::now());
                        screen_frames = 0;
                        screen_timeout_reported = false;
                    }
                    // A new source means new content (and maybe
                    // a new size): force a keyframe so the peer
                    // resyncs at once instead of waiting for the
                    // encoder's periodic one.
                    if let Some(sender) = video_sender.as_mut() {
                        sender.request_keyframe();
                    }
                }
                Err(error) => {
                    pipeline.set_error(format!(
                        "could not open {}: {error}",
                        if want_screen {
                            "screen capture"
                        } else {
                            "camera"
                        }
                    ));
                    if want_screen {
                        pipeline
                            .set_screen_error(format!("could not open screen capture: {error}"));
                    }
                    std::thread::sleep(std::time::Duration::from_secs(1));
                    continue;
                }
            }
        }
        // A screen source that opened but never produces a frame
        // means the user declined the system capture dialog:
        // say so after 5 s instead of showing a share that is
        // not live.
        if want_screen && source.is_some() && screen_frames == 0 {
            if let Some(opened_at) = screen_opened_at {
                if opened_at.elapsed() > std::time::Duration::from_secs(5)
                    && !screen_timeout_reported
                {
                    screen_timeout_reported = true;
                    let message = "Screen share produced no frames — the system screen-capture permission may have been declined. Stop sharing and try again.".to_string();
                    pipeline.set_screen_error(message.clone());
                    pipeline.set_error(message);
                }
            }
        }
        match source.as_mut().map(|source| source.next_frame()) {
            Some(Ok(Some(frame))) => {
                if source_is_screen {
                    // Frames flowing means the share is live:
                    // clear any earlier failure (open retry, or
                    // a timeout that fired before the first
                    // frame arrived).
                    pipeline.clear_screen_error();
                    screen_frames = screen_frames.saturating_add(1);
                }
                if let Some(sender) = video_sender.as_mut() {
                    // Screen frames arrive at display size:
                    // scale them down to the call's tier before
                    // encoding, so a 4K display does not ask
                    // the software encoder for 4K (see
                    // `scale_rgba_to_fit`). Camera frames are
                    // already at the negotiated capture size.
                    let scaled =
                        if source_is_screen && (frame.width > width || frame.height > height) {
                            Some(crate::video::scale_rgba_to_fit(&frame, width, height))
                        } else {
                            None
                        };
                    let to_send = scaled.as_ref().unwrap_or(&frame);
                    sender.send(&pipeline, to_send, &config.video, fps, runtime);
                }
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
                if source_is_screen {
                    pipeline.set_screen_error(format!("screen capture error: {error}"));
                }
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
    use crate::capture::ChannelScreenCapture;
    use crate::video::TestPatternSource;
    use crate::webrtc::{add_audio_track, add_video_track, create_peer_connection};
    use rtc::rtp::packetizer::Payloader;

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

    /// Remote VP8 payloads are reassembled and decoded into a
    /// remote video frame (desktop only): real frames encoded
    /// with `Vp8Encoder`, packetized the way RTP would, fed into
    /// the sink, and the pipeline must surface the decoded I420
    /// frame. No camera and no network involved.
    #[tokio::test]
    #[cfg(not(target_os = "android"))]
    async fn pipeline_decodes_packetized_remote_vp8() {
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
        // Two frames: the first only completes when the second
        // starts (S-bit framing), so send both and expect the
        // first to decode.
        let mut encoder = Vp8Encoder::new(320, 240, 30, 500_000).unwrap();
        let mut payloader = rtc::rtp::codec::vp8::Vp8Payloader::default();
        let mut source = TestPatternSource::new(320, 240);
        for _ in 0..2 {
            let frame = source.next_frame();
            let vp8_frame = encoder.encode(&frame).unwrap().unwrap();
            let fragments = payloader
                .payload(VP8_RTP_MTU, &Bytes::from(vp8_frame.data))
                .unwrap();
            for fragment in fragments {
                sender
                    .send(("video".to_string(), fragment.to_vec()))
                    .await
                    .unwrap();
            }
        }
        let start = std::time::Instant::now();
        let decoded = loop {
            if let Some(frame) = pipeline.remote_video_frame() {
                break Some(frame);
            }
            if start.elapsed() > std::time::Duration::from_secs(5) {
                break None;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        };
        let frame = decoded.expect("remote VP8 frame must decode");
        assert_eq!((frame.width, frame.height), (320, 240));
        assert_eq!(frame.format, "I420");
        assert_eq!(frame.data.len(), VideoFrame::i420_len(320, 240));
        // The decoded frame must also PNG-encode for the UI's
        // remote-video area (I420 -> RGBA conversion inside).
        assert!(pipeline.remote_video_png().is_some());
        let stats = pipeline.stats();
        assert!(stats.remote_video_frames >= 2, "stats: {stats:?}");
        assert_eq!(stats.remote_video_decoded, 1);
        assert_eq!(stats.remote_video_errors, 0);
        assert_eq!(stats.remote_video_needs_keyframe, 0);
        pipeline.stop();
        pc.close().await.unwrap();
    }

    /// A remote interframe with no keyframe is counted as
    /// needs-keyframe and never produces a frame.
    #[tokio::test]
    #[cfg(not(target_os = "android"))]
    async fn pipeline_counts_remote_vp8_needing_keyframe() {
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
        // Encode a keyframe and discard it (never sent), then
        // send two interframes: the first interframe completes
        // when the second starts, and the decoder — which never
        // saw a keyframe — reports NeedKeyframe for it. The
        // second interframe never completes (no third frame), so
        // exactly one needs-keyframe is counted and nothing
        // decodes.
        let mut encoder = Vp8Encoder::new(320, 240, 30, 500_000).unwrap();
        let mut payloader = rtc::rtp::codec::vp8::Vp8Payloader::default();
        let mut source = TestPatternSource::new(320, 240);
        let _key = encoder.encode(&source.next_frame()).unwrap().unwrap();
        for _ in 0..2 {
            let frame = source.next_frame();
            let vp8_frame = encoder.encode(&frame).unwrap().unwrap();
            assert!(!vp8_frame.keyframe);
            let fragments = payloader
                .payload(VP8_RTP_MTU, &Bytes::from(vp8_frame.data))
                .unwrap();
            for fragment in fragments {
                sender
                    .send(("video".to_string(), fragment.to_vec()))
                    .await
                    .unwrap();
            }
        }
        let start = std::time::Instant::now();
        while start.elapsed() < std::time::Duration::from_secs(5) {
            if pipeline.stats().remote_video_needs_keyframe >= 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let stats = pipeline.stats();
        assert_eq!(stats.remote_video_needs_keyframe, 1, "stats: {stats:?}");
        assert_eq!(stats.remote_video_decoded, 0);
        assert!(pipeline.remote_video_frame().is_none());
        pipeline.stop();
        pc.close().await.unwrap();
    }

    /// The video-track sender VP8-encodes a captured frame and
    /// writes RFC 7741 packets to the track (desktop only). The
    /// track is not bound to a peer here, so packet delivery is
    /// not asserted — only that a frame was encoded and offered
    /// to the track without error. The send runs on a blocking
    /// thread, like the real video loop: it `block_on`s the
    /// track write, which panics inside an async context.
    #[tokio::test]
    #[cfg(not(target_os = "android"))]
    async fn video_track_sender_encodes_a_frame() {
        let runtime = tokio::runtime::Handle::current();
        let pc = Box::pin(create_peer_connection(None)).await.unwrap();
        let video_track = add_video_track(&pc).await.unwrap();
        let pipeline = {
            let audio_track = add_audio_track(&pc).await.unwrap();
            let sink = RemoteTrackSink::new();
            let config = PipelineConfig {
                video_enabled: false,
                ..PipelineConfig::default()
            };
            MediaPipeline::start(&runtime, audio_track, sink, config).await
        };
        let ssrc = video_track.ssrcs().await.into_iter().next().unwrap_or(0);
        let mut sender = VideoTrackSender::new(video_track, ssrc);
        let mut source = TestPatternSource::new(320, 240);
        let frame = source.next_frame();
        let pipeline_for_send = Arc::clone(&pipeline);
        let video = VideoConfig::default();
        tokio::task::spawn_blocking(move || {
            sender.send(&pipeline_for_send, &frame, &video, 30, &runtime);
        })
        .await
        .unwrap();
        assert_eq!(pipeline.stats().sent_video_frames, 1);
        // The sandbox has no microphone, so the pipeline records
        // that — but nothing about the VP8 send may have failed.
        assert!(
            !pipeline
                .last_error()
                .is_some_and(|error| error.contains("VP8")),
            "{:?}",
            pipeline.last_error()
        );
        pipeline.stop();
        pc.close().await.unwrap();
    }

    #[tokio::test]
    #[cfg(not(target_os = "android"))]
    async fn screen_share_flows_through_vp8_track() {
        let runtime = tokio::runtime::Handle::current();
        let pc = Box::pin(create_peer_connection(None)).await.unwrap();
        let audio_track = add_audio_track(&pc).await.unwrap();
        let video_track = add_video_track(&pc).await.unwrap();
        let sink = RemoteTrackSink::new();
        // A fake screen source: the test pushes RGBA frames into
        // the channel, exactly as Android's MediaProjection
        // bridge does (`ChannelScreenCapture`).
        let (tx, rx) = std::sync::mpsc::sync_channel::<VideoFrame>(2);
        let rx = std::sync::Mutex::new(Some(rx));
        let factory = std::sync::Arc::new(move || {
            let Some(rx) = rx.lock().ok().and_then(|mut guard| guard.take()) else {
                return Err(CaptureError::Unavailable(
                    "test screen source already taken".to_string(),
                ));
            };
            Ok(Box::new(ChannelScreenCapture::new(rx)) as Box<dyn ScreenCapture>)
        });
        let config = PipelineConfig {
            video_enabled: true,
            video_track: Some(video_track),
            screen_capture_factory: Some(factory),
            ..PipelineConfig::default()
        };
        let pipeline = MediaPipeline::start(&runtime, audio_track, sink, config).await;
        pipeline.set_screen_sharing(true);
        // Push frames until the pipeline has encoded at least
        // one onto the video track. The track is unbound, so
        // `write_rtp` fails — the sender still counts the
        // encoded frame (see `VideoTrackSender::send`).
        let frame = VideoFrame {
            width: 320,
            height: 240,
            format: "RGBA".to_string(),
            data: vec![128; 320 * 240 * 4],
        };
        let start = std::time::Instant::now();
        while pipeline.stats().sent_video_frames == 0
            && start.elapsed() < std::time::Duration::from_secs(10)
        {
            let _ = tx.try_send(frame.clone());
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(
            pipeline.stats().sent_video_frames >= 1,
            "screen frames never reached the VP8 track"
        );
        assert_eq!(pipeline.screen_share_error(), None);
        assert!(pipeline.local_preview_png_scaled(320).is_some());
        // Stopping the share switches back to the camera; there
        // is none in this sandbox, so the loop records an error
        // and retries — it must not panic or wedge, and the old
        // share's (non-)error must not follow the camera.
        pipeline.set_screen_sharing(false);
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        assert!(!pipeline.is_stopped());
        assert_eq!(pipeline.screen_share_error(), None);
        pipeline.stop();
        pc.close().await.unwrap();
    }

    #[tokio::test]
    #[cfg(not(target_os = "android"))]
    async fn screen_share_open_failure_is_reported() {
        let runtime = tokio::runtime::Handle::current();
        let pc = Box::pin(create_peer_connection(None)).await.unwrap();
        let audio_track = add_audio_track(&pc).await.unwrap();
        let sink = RemoteTrackSink::new();
        // A factory that always fails: starting a share must
        // surface a screen-share error instead of pretending
        // to share.
        let factory = std::sync::Arc::new(|| {
            Err(CaptureError::Unavailable(
                "no screen capture in this test".to_string(),
            ))
        });
        let config = PipelineConfig {
            video_enabled: true,
            screen_capture_factory: Some(factory),
            ..PipelineConfig::default()
        };
        let pipeline = MediaPipeline::start(&runtime, audio_track, sink, config).await;
        pipeline.set_screen_sharing(true);
        let start = std::time::Instant::now();
        while pipeline.screen_share_error().is_none()
            && start.elapsed() < std::time::Duration::from_secs(5)
        {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let error = pipeline.screen_share_error();
        assert!(
            error
                .as_deref()
                .is_some_and(|error| error.contains("could not open screen capture")),
            "screen-share error not recorded: {error:?}"
        );
        pipeline.stop();
        pc.close().await.unwrap();
    }
}
