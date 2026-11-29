//! Video configuration and frames.
//!
//! Video quality presets go up to 4K (3840x2160) at 60 fps. That is a
//! *configuration* limit: the actual capture resolution depends on
//! the device camera / screen and its hardware encoder. A phone that
//! can only capture 1080p will negotiate down — the app never claims
//! a 4K frame it did not capture.
//!
//! `TestPatternSource` is a deterministic in-memory frame source
//! for tests and pipeline checks. It is not a capture device: it
//! synthesises I420 frames from a moving gradient, so tests can
//! verify size, format and frame-to-frame change without hardware.

use serde::{Deserialize, Serialize};

/// Video quality preset.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum VideoQuality {
    /// 1280x720 @ 30 fps.
    P720,
    /// 1920x1080 @ 30 fps.
    P1080,
    /// 3840x2160 @ 30 fps.
    P4k30,
    /// 3840x2160 @ 60 fps.
    P4k60,
}

impl VideoQuality {
    /// (width, height, fps) for this preset.
    #[must_use]
    pub fn dimensions(&self) -> (u32, u32, u32) {
        match self {
            Self::P720 => (1280, 720, 30),
            Self::P1080 => (1920, 1080, 30),
            Self::P4k30 => (3840, 2160, 30),
            Self::P4k60 => (3840, 2160, 60),
        }
    }

    /// Parse from a settings string ("720p", "1080p", "4k", "4k60").
    /// Unknown values fall back to 1080p instead of failing.
    #[must_use]
    pub fn from_settings(value: &str) -> Self {
        match value {
            "720p" => Self::P720,
            "4k" => Self::P4k30,
            "4k60" => Self::P4k60,
            _ => Self::P1080,
        }
    }
}

/// Video configuration for a call.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VideoConfig {
    /// Quality preset.
    pub quality: VideoQuality,
    /// Maximum bitrate in kbps (0 = codec default).
    pub max_bitrate_kbps: u32,
    /// Whether simulcast (multiple quality layers) is enabled.
    /// v1: configured but not yet negotiated — see README.
    pub simulcast: bool,
}

impl Default for VideoConfig {
    fn default() -> Self {
        Self {
            quality: VideoQuality::P1080,
            max_bitrate_kbps: 8000,
            simulcast: false,
        }
    }
}

impl VideoConfig {
    /// Create a config for a quality preset.
    #[must_use]
    pub fn new(quality: VideoQuality) -> Self {
        let max_bitrate_kbps = match quality {
            VideoQuality::P720 => 2500,
            VideoQuality::P1080 => 8000,
            VideoQuality::P4k30 => 25000,
            VideoQuality::P4k60 => 50000,
        };
        Self {
            quality,
            max_bitrate_kbps,
            simulcast: false,
        }
    }
}

/// A single video frame (raw, uncompressed).
#[derive(Clone, Debug)]
pub struct VideoFrame {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// Pixel format, for example "I420" or "RGBA".
    pub format: String,
    /// Raw frame bytes.
    pub data: Vec<u8>,
}

impl VideoFrame {
    /// Byte length of an I420 frame of this size: Y plane plus
    /// quarter-size U and V planes (chroma planes round up for odd
    /// dimensions).
    #[must_use]
    pub fn i420_len(width: u32, height: u32) -> usize {
        let w = usize::try_from(width).unwrap_or(usize::MAX);
        let h = usize::try_from(height).unwrap_or(usize::MAX);
        let y = w.saturating_mul(h);
        let uv = usize::try_from(width.div_ceil(2))
            .unwrap_or(usize::MAX)
            .saturating_mul(usize::try_from(height.div_ceil(2)).unwrap_or(usize::MAX));
        y.saturating_add(uv.saturating_mul(2))
    }
}

/// Deterministic in-memory I420 frame source for tests.
///
/// Each frame is a moving gradient: the luma plane varies with x,
/// y and the frame counter, and the chroma planes vary with x/y
/// and the counter at half resolution. Two sources with the same
/// size produce identical frame sequences, and successive frames
/// always differ. This is a test source, not a capture device.
#[derive(Clone, Debug)]
pub struct TestPatternSource {
    width: u32,
    height: u32,
    frame_index: u64,
}

impl TestPatternSource {
    /// Create a source producing `width` x `height` I420 frames.
    #[must_use]
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            frame_index: 0,
        }
    }

    /// Frame width in pixels.
    #[must_use]
    pub fn width(&self) -> u32 {
        self.width
    }

    /// Frame height in pixels.
    #[must_use]
    pub fn height(&self) -> u32 {
        self.height
    }

    /// How many frames have been produced so far.
    #[must_use]
    pub fn frame_index(&self) -> u64 {
        self.frame_index
    }

    /// Produce the next I420 frame.
    #[must_use]
    pub fn next_frame(&mut self) -> VideoFrame {
        let width = self.width;
        let height = self.height;
        let w = usize::try_from(width).unwrap_or(0);
        let h = usize::try_from(height).unwrap_or(0);
        let mut data = vec![0u8; VideoFrame::i420_len(width, height)];
        let y_len = w.saturating_mul(h);
        let uv_w = usize::try_from(width.div_ceil(2)).unwrap_or(0);
        let uv_h = usize::try_from(height.div_ceil(2)).unwrap_or(0);
        let uv_len = uv_w.saturating_mul(uv_h);
        let step = u64::from(u8::try_from(self.frame_index % 251).unwrap_or(0));
        for y in 0..h {
            for x in 0..w {
                let value = u8::try_from((x as u64 + y as u64 + step) % 256).unwrap_or(0);
                data[y.saturating_mul(w).saturating_add(x)] = value;
            }
        }
        for row in 0..uv_h {
            for col in 0..uv_w {
                let idx = row.saturating_mul(uv_w).saturating_add(col);
                let u = u8::try_from((col as u64 + step * 3) % 256).unwrap_or(0);
                let v = u8::try_from((row as u64 + step * 5) % 256).unwrap_or(0);
                data[y_len.saturating_add(idx)] = u;
                data[y_len.saturating_add(uv_len).saturating_add(idx)] = v;
            }
        }
        self.frame_index += 1;
        VideoFrame {
            width,
            height,
            format: "I420".to_string(),
            data,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quality_dimensions() {
        assert_eq!(VideoQuality::P4k60.dimensions(), (3840, 2160, 60));
        assert_eq!(VideoQuality::from_settings("4k"), VideoQuality::P4k30);
        assert_eq!(VideoQuality::from_settings("unknown"), VideoQuality::P1080);
    }

    #[test]
    fn test_pattern_frame_size_and_format() {
        let mut source = TestPatternSource::new(320, 240);
        let frame = source.next_frame();
        assert_eq!(frame.width, 320);
        assert_eq!(frame.height, 240);
        assert_eq!(frame.format, "I420");
        assert_eq!(frame.data.len(), 320 * 240 * 3 / 2);
        assert_eq!(frame.data.len(), VideoFrame::i420_len(320, 240));
    }

    #[test]
    fn test_pattern_frames_differ() {
        let mut source = TestPatternSource::new(64, 48);
        let first = source.next_frame();
        let second = source.next_frame();
        assert_ne!(first.data, second.data);
        assert_eq!(source.frame_index(), 2);
    }

    #[test]
    fn test_pattern_is_deterministic() {
        let mut a = TestPatternSource::new(32, 24);
        let mut b = TestPatternSource::new(32, 24);
        assert_eq!(a.next_frame().data, b.next_frame().data);
        assert_eq!(a.next_frame().data, b.next_frame().data);
    }

    #[test]
    fn test_pattern_odd_dimensions() {
        let mut source = TestPatternSource::new(7, 5);
        let frame = source.next_frame();
        assert_eq!(frame.data.len(), VideoFrame::i420_len(7, 5));
        assert_eq!(frame.data.len(), 7 * 5 + 4 * 3 * 2);
    }
}
