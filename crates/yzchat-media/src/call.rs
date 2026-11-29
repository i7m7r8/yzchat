//! Call state machine (pure logic, no network).

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// A call id (UUID v7).
pub type CallId = Uuid;

/// Direction of a call.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum CallDirection {
    /// We called the peer.
    Outgoing,
    /// The peer called us.
    Incoming,
}

/// Audio-only or audio+video.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum MediaKind {
    /// Audio only.
    Audio,
    /// Audio + video.
    Video,
}

/// State of a call.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum CallState {
    /// No call in progress.
    Idle,
    /// Ringing the peer (outgoing) / being rung (incoming).
    Ringing,
    /// Offer/answer exchanged, ICE gathering.
    Connecting,
    /// Media flowing.
    Connected,
    /// Call ended (terminal).
    Ended,
    /// Call failed (terminal).
    Failed,
}

/// A call session.
#[derive(Clone, Debug)]
pub struct CallSession {
    /// Call id.
    pub id: CallId,
    /// Peer id (fingerprint hex).
    pub peer_id: String,
    /// Direction.
    pub direction: CallDirection,
    /// Audio or video.
    pub media: MediaKind,
    /// Current state.
    pub state: CallState,
    /// Whether our microphone is muted.
    pub muted: bool,
    /// Whether our camera is off.
    pub camera_off: bool,
    /// Whether we are sharing our screen.
    pub screen_sharing: bool,
    /// Unix millis when the call started ringing.
    pub started_millis: u64,
}

impl CallSession {
    /// Start an outgoing call.
    #[must_use]
    pub fn outgoing(peer_id: String, media: MediaKind) -> Self {
        Self {
            id: Uuid::now_v7(),
            peer_id,
            direction: CallDirection::Outgoing,
            media,
            state: CallState::Ringing,
            muted: false,
            camera_off: false,
            screen_sharing: false,
            started_millis: now_millis(),
        }
    }

    /// Accept an incoming call.
    #[must_use]
    pub fn incoming(peer_id: String, media: MediaKind) -> Self {
        Self {
            id: Uuid::now_v7(),
            peer_id,
            direction: CallDirection::Incoming,
            media,
            state: CallState::Ringing,
            muted: false,
            camera_off: false,
            screen_sharing: false,
            started_millis: now_millis(),
        }
    }

    /// Transition to Connecting. Only valid from Ringing.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn connect(&mut self) -> crate::Result<()> {
        if self.state != CallState::Ringing {
            return Err(crate::MediaError::Invalid(format!(
                "cannot connect from state {:?}",
                self.state
            )));
        }
        self.state = CallState::Connecting;
        Ok(())
    }

    /// Transition to Connected. Only valid from Connecting.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn mark_connected(&mut self) -> crate::Result<()> {
        if self.state != CallState::Connecting {
            return Err(crate::MediaError::Invalid(format!(
                "cannot mark connected from state {:?}",
                self.state
            )));
        }
        self.state = CallState::Connected;
        Ok(())
    }

    /// End the call (valid from any non-terminal state).
    pub fn end(&mut self) {
        if self.state != CallState::Ended && self.state != CallState::Failed {
            self.state = CallState::Ended;
        }
        self.screen_sharing = false;
    }

    /// Toggle mute.
    pub fn toggle_mute(&mut self) {
        self.muted = !self.muted;
    }

    /// Toggle camera.
    pub fn toggle_camera(&mut self) {
        self.camera_off = !self.camera_off;
    }

    /// Toggle screen sharing. Only meaningful on a video call.
    ///
    /// # Errors
    ///
    /// Returns an error if the operation fails.
    pub fn toggle_screen_share(&mut self) -> crate::Result<()> {
        if self.media != MediaKind::Video {
            return Err(crate::MediaError::Invalid(
                "screen share requires a video call".into(),
            ));
        }
        self.screen_sharing = !self.screen_sharing;
        Ok(())
    }
}

/// Current Unix time in milliseconds.
#[must_use]
pub fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn call_state_machine() {
        let mut call = CallSession::outgoing("peer".into(), MediaKind::Video);
        assert_eq!(call.state, CallState::Ringing);
        assert!(call.mark_connected().is_err());
        call.connect().unwrap();
        call.mark_connected().unwrap();
        assert_eq!(call.state, CallState::Connected);
        call.toggle_screen_share().unwrap();
        assert!(call.screen_sharing);
        call.end();
        assert_eq!(call.state, CallState::Ended);
    }

    #[test]
    fn audio_call_cannot_screen_share() {
        let mut call = CallSession::outgoing("peer".into(), MediaKind::Audio);
        assert!(call.toggle_screen_share().is_err());
    }
}
