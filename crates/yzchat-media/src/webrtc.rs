//! WebRTC calling via the `webrtc` crate (0.21).
//!
//! Signalling (offer / answer / ICE exchange) is carried over the
//! P2P messaging layer — there is no call server. ICE uses the
//! servers in [`IceConfig`]: by default the public Google STUN
//! server `stun:stun.l.google.com:19302`, which only ever learns
//! the peers' public addresses for NAT discovery — no media is
//! relayed through it and no account or registration is involved.
//! A TURN server is used only when the user configures one
//! (URL + username + credential in the encrypted settings); with
//! `relay_only` the connection is forced through that TURN relay.
//! With no TURN configured, calls are direct + STUN only.
//!
//! `CallEventHandler` forwards every gathered ICE candidate over
//! the signalling channel as `CallSignaling::IceCandidate`, and
//! forwards remote-track RTP payloads to a `RemoteTrackSink`. It
//! also sets the shared connected flag when the peer connection
//! (or its ICE transport) reaches Connected, so the app can move
//! the call to `Connected` without polling SDP state.
//! Media tracks are `TrackLocalStaticRTP` over Opus (audio) and
//! VP8 (video), built from `MediaStreamTrack` as the 0.21 API
//! requires.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;

use rtc::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodingParameters, RTCRtpEncodingParameters, RtpCodecKind,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, Mutex};
use webrtc::media_stream::track_local::static_rtp::TrackLocalStaticRTP;
use webrtc::media_stream::track_local::TrackLocal;
use webrtc::media_stream::track_remote::{TrackRemote, TrackRemoteEvent};
use webrtc::media_stream::MediaStreamTrack;
use webrtc::peer_connection::{
    crypto, MediaEngine, PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler,
    RTCConfigurationBuilder, RTCIceCandidateInit, RTCIceConnectionState, RTCIceServer,
    RTCIceTransportPolicy, RTCPeerConnectionIceEvent, RTCPeerConnectionState,
    RTCSessionDescription, SettingEngineBuilder,
};
use webrtc::runtime::TokioRuntime;

use crate::{MediaError, Result};

/// The public STUN server used by default for NAT discovery only.
/// It learns the peers' public addresses while gathering
/// candidates; no media is relayed through it, and it needs no
/// account. The app never contacts any other third-party server
/// for calls unless the user configures a TURN server.
pub const DEFAULT_STUN_URL: &str = "stun:stun.l.google.com:19302";

/// A user-configured TURN server (relay). All three fields come
/// from the encrypted settings store; an empty URL means "no
/// TURN configured" and is never sent anywhere.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TurnConfig {
    /// TURN server URL, e.g. `turn:turn.example.com:3478`.
    pub url: String,
    /// TURN username.
    pub username: String,
    /// TURN credential (password).
    pub credential: String,
}

impl TurnConfig {
    /// Whether a TURN server is actually configured.
    #[must_use]
    pub fn is_configured(&self) -> bool {
        !self.url.trim().is_empty()
    }
}

/// ICE server configuration for one peer connection.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct IceConfig {
    /// STUN server URLs used for NAT discovery. Empty means
    /// "direct (host candidates) only".
    pub stun_urls: Vec<String>,
    /// Optional user-configured TURN relay.
    pub turn: TurnConfig,
    /// When `true` (and a TURN server is configured), only relay
    /// candidates are used: the peers' local addresses never
    /// appear in candidates. Ignored without a TURN server.
    pub relay_only: bool,
}

impl Default for IceConfig {
    fn default() -> Self {
        Self {
            stun_urls: vec![DEFAULT_STUN_URL.to_string()],
            turn: TurnConfig::default(),
            relay_only: false,
        }
    }
}

impl IceConfig {
    /// ICE configuration with no servers at all: direct
    /// host-candidate connections only, no third-party contact.
    #[must_use]
    pub fn direct_only() -> Self {
        Self {
            stun_urls: Vec::new(),
            turn: TurnConfig::default(),
            relay_only: false,
        }
    }

    /// The `RTCIceServer` list for this configuration: the STUN
    /// servers first, then the TURN server when configured.
    #[must_use]
    pub fn ice_servers(&self) -> Vec<RTCIceServer> {
        let mut servers: Vec<RTCIceServer> = self
            .stun_urls
            .iter()
            .filter(|url| !url.trim().is_empty())
            .map(|url| RTCIceServer {
                urls: vec![url.clone()],
                ..Default::default()
            })
            .collect();
        if self.turn.is_configured() {
            servers.push(RTCIceServer {
                urls: vec![self.turn.url.clone()],
                username: self.turn.username.clone(),
                credential: self.turn.credential.clone(),
            });
        }
        servers
    }

    /// Whether relay-only mode applies: requested and a TURN
    /// server is configured.
    #[must_use]
    pub fn use_relay_only(&self) -> bool {
        self.relay_only && self.turn.is_configured()
    }
}

/// An SDP offer / answer, as carried over P2P messaging.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SdpOffer {
    /// "offer" or "answer".
    pub sdp_type: String,
    /// SDP text.
    pub sdp: String,
}

/// Signalling messages exchanged over P2P to set up a call.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum CallSignaling {
    /// Initiator -> responder: SDP offer.
    Offer(SdpOffer),
    /// Responder -> initiator: SDP answer.
    Answer(SdpOffer),
    /// Either side: ICE candidate (JSON string in v1).
    IceCandidate(String),
    /// Either side: hang up.
    Hangup,
}

/// One remote-track payload: (track kind, RTP payload bytes).
pub type RemoteTrackPayload = (String, Vec<u8>);
/// Sender half of a remote-track channel.
pub type RemoteTrackSender = mpsc::Sender<RemoteTrackPayload>;
/// Receiver half of a remote-track channel.
pub type RemoteTrackReceiver = mpsc::Receiver<RemoteTrackPayload>;

/// Sink for remote-track media: a channel of (track kind,
/// RTP payload bytes), where kind is `"audio"` or `"video"`.
///
/// Created with `RemoteTrackSink::new()`; the sink itself is
/// cheap to clone (the channel sender is shared, the receiver
/// lives behind one shared lock, so there is a single consumer).
#[derive(Clone)]
pub struct RemoteTrackSink {
    sender: RemoteTrackSender,
    receiver: Arc<Mutex<Option<RemoteTrackReceiver>>>,
}

impl std::fmt::Debug for RemoteTrackSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteTrackSink").finish_non_exhaustive()
    }
}

impl Default for RemoteTrackSink {
    fn default() -> Self {
        Self::new()
    }
}

impl RemoteTrackSink {
    /// Create a sink with a 128-message channel.
    #[must_use]
    pub fn new() -> Self {
        let (sender, receiver) = mpsc::channel(128);
        Self {
            sender,
            receiver: Arc::new(Mutex::new(Some(receiver))),
        }
    }

    /// A sender for the same channel (for producers that only
    /// hold the sender half).
    #[must_use]
    pub fn sender(&self) -> RemoteTrackSender {
        self.sender.clone()
    }

    /// Send one remote-track payload. Silently drops the payload
    /// when no receiver is listening any more.
    pub async fn send(&self, kind: &str, payload: Vec<u8>) {
        let _ = self.sender.send((kind.to_string(), payload)).await;
    }

    /// Receive the next remote-track payload, or `None` when the
    /// channel is closed. Single consumer: concurrent callers
    /// share one receiver.
    pub async fn recv(&self) -> Option<RemoteTrackPayload> {
        let mut guard = self.receiver.lock().await;
        let receiver = guard.as_mut()?;
        receiver.recv().await
    }
}

/// Event handler for a peer connection.
///
/// Every gathered ICE candidate is serialised to JSON and sent
/// over the signalling channel as `CallSignaling::IceCandidate`.
/// When a track sink is attached, every RTP packet on a remote
/// track is forwarded to it as (kind, payload). When a connected
/// flag is attached, it is set the moment the peer connection (or
/// its ICE transport) reaches Connected, so the app can move the
/// call to `Connected`.
#[derive(Clone, Debug, Default)]
pub struct CallEventHandler {
    signalling: Option<mpsc::Sender<CallSignaling>>,
    track_sink: Option<RemoteTrackSink>,
    connected: Option<Arc<AtomicBool>>,
}

impl CallEventHandler {
    /// Handler that forwards ICE candidates to `signalling`.
    /// Pass `None` when no signalling channel is attached yet.
    #[must_use]
    pub fn new(signalling: Option<mpsc::Sender<CallSignaling>>) -> Self {
        Self {
            signalling,
            track_sink: None,
            connected: None,
        }
    }

    /// Handler that forwards ICE candidates to `signalling` and
    /// remote-track frames to `track_sink`.
    #[must_use]
    pub fn with_track_sink(
        signalling: Option<mpsc::Sender<CallSignaling>>,
        track_sink: RemoteTrackSink,
    ) -> Self {
        Self {
            signalling,
            track_sink: Some(track_sink),
            connected: None,
        }
    }

    /// Handler that also sets `connected` when the connection
    /// reaches Connected (peer-connection or ICE state).
    #[must_use]
    pub fn with_connected_flag(
        signalling: Option<mpsc::Sender<CallSignaling>>,
        track_sink: Option<RemoteTrackSink>,
        connected: Arc<AtomicBool>,
    ) -> Self {
        Self {
            signalling,
            track_sink,
            connected: Some(connected),
        }
    }

    /// Mark the attached connected flag, if any.
    fn mark_connected(&self) {
        if let Some(connected) = self.connected.as_ref() {
            connected.store(true, Ordering::Release);
        }
    }
}

#[async_trait::async_trait]
impl PeerConnectionEventHandler for CallEventHandler {
    async fn on_ice_candidate(&self, event: RTCPeerConnectionIceEvent) {
        let Some(signalling) = self.signalling.as_ref() else {
            return;
        };
        let Ok(init) = event.candidate.to_json() else {
            return;
        };
        let Ok(json) = serde_json::to_string(&init) else {
            return;
        };
        let _ = signalling.send(CallSignaling::IceCandidate(json)).await;
    }

    async fn on_ice_connection_state_change(&self, state: RTCIceConnectionState) {
        if matches!(
            state,
            RTCIceConnectionState::Connected | RTCIceConnectionState::Completed
        ) {
            self.mark_connected();
        }
    }

    async fn on_connection_state_change(&self, state: RTCPeerConnectionState) {
        if state == RTCPeerConnectionState::Connected {
            self.mark_connected();
        }
    }

    async fn on_track(&self, track: Arc<dyn TrackRemote>) {
        let Some(sink) = self.track_sink.clone() else {
            return;
        };
        tokio::spawn(async move {
            let kind = if matches!(track.kind().await, RtpCodecKind::Audio) {
                "audio"
            } else {
                "video"
            };
            while let Some(event) = track.poll().await {
                if let TrackRemoteEvent::OnRtpPacket(packet) = event {
                    sink.send(kind, packet.payload.to_vec()).await;
                }
            }
        });
    }
}

/// SSRCs handed out to locally created tracks, unique per
/// process so two tracks on one connection never collide.
static NEXT_SSRC: AtomicU32 = AtomicU32::new(0x10_00_00_00);

/// Build a local static-RTP track for one codec.
fn local_track(
    kind: RtpCodecKind,
    mime_type: &str,
    clock_rate: u32,
    channels: u16,
    label: &str,
) -> TrackLocalStaticRTP {
    let codec = RTCRtpCodec {
        mime_type: mime_type.to_string(),
        clock_rate,
        channels,
        sdp_fmtp_line: String::new(),
        rtcp_feedback: Vec::new(),
    };
    let ssrc = NEXT_SSRC.fetch_add(1, Ordering::Relaxed);
    let track = MediaStreamTrack::new(
        uuid::Uuid::now_v7().to_string(),
        uuid::Uuid::now_v7().to_string(),
        label.to_string(),
        kind,
        vec![RTCRtpEncodingParameters {
            rtp_coding_parameters: RTCRtpCodingParameters {
                ssrc: Some(ssrc),
                ..Default::default()
            },
            codec,
            ..Default::default()
        }],
    );
    TrackLocalStaticRTP::new(track)
}

/// Create a WebRTC peer connection with the default ICE
/// configuration (public STUN for NAT discovery, no TURN).
/// `signalling` receives every gathered ICE candidate as
/// `CallSignaling::IceCandidate`; pass `None` to gather without
/// forwarding. Returns an `Arc<dyn PeerConnection>` so the initiator
/// can share it across tasks.
///
/// # Errors
///
/// Returns an error if the operation fails.
// The future is large because it holds the peer-connection builder
// state; it is awaited exactly once by the initiator.
#[allow(clippy::large_futures)]
pub async fn create_peer_connection(
    signalling: Option<mpsc::Sender<CallSignaling>>,
) -> Result<Arc<dyn PeerConnection>> {
    create_peer_connection_with_sink(signalling, None).await
}

/// Like `create_peer_connection`, but also forwards remote-track
/// RTP payloads to `track_sink`.
///
/// # Errors
///
/// Returns an error if the operation fails.
#[allow(clippy::large_futures)]
pub async fn create_peer_connection_with_sink(
    signalling: Option<mpsc::Sender<CallSignaling>>,
    track_sink: Option<RemoteTrackSink>,
) -> Result<Arc<dyn PeerConnection>> {
    create_peer_connection_configured(signalling, track_sink, None, &IceConfig::default()).await
}

/// Create a peer connection with explicit ICE servers and an
/// optional connected flag (set when the connection reaches
/// Connected). `ice` carries the STUN servers and the optional
/// user-configured TURN relay; `relay_only` on the config forces
/// relay candidates when a TURN server is configured.
///
/// # Errors
///
/// Returns an error if the operation fails.
#[allow(clippy::large_futures)]
pub async fn create_peer_connection_configured(
    signalling: Option<mpsc::Sender<CallSignaling>>,
    track_sink: Option<RemoteTrackSink>,
    connected: Option<Arc<AtomicBool>>,
    ice: &IceConfig,
) -> Result<Arc<dyn PeerConnection>> {
    let mut media_engine = MediaEngine::default();
    media_engine
        .register_default_codecs()
        .map_err(|e| MediaError::WebRtc(e.to_string()))?;
    let mut config_builder = RTCConfigurationBuilder::default().with_ice_servers(ice.ice_servers());
    if ice.use_relay_only() {
        config_builder = config_builder.with_ice_transport_policy(RTCIceTransportPolicy::Relay);
    }
    let config = config_builder.build();
    let setting_engine = SettingEngineBuilder::default()
        .with_crypto_provider(Arc::new(crypto::providers::RingProvider::new()))
        .build();
    let handler = match connected {
        Some(flag) => CallEventHandler::with_connected_flag(signalling, track_sink, flag),
        None => match track_sink {
            Some(sink) => CallEventHandler::with_track_sink(signalling, sink),
            None => CallEventHandler::new(signalling),
        },
    };
    let pc = PeerConnectionBuilder::new()
        .with_configuration(config)
        .with_media_engine(media_engine)
        .with_setting_engine(setting_engine)
        .with_runtime(Arc::new(TokioRuntime))
        .with_handler(Arc::new(handler))
        .with_udp_addrs(vec!["0.0.0.0:0"])
        .build()
        .await
        .map_err(|e| MediaError::WebRtc(e.to_string()))?;
    Ok(Arc::new(pc))
}

/// Add an Opus audio track to a peer connection and return it so
/// the initiator can write RTP packets to it.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub async fn add_audio_track(pc: &Arc<dyn PeerConnection>) -> Result<Arc<TrackLocalStaticRTP>> {
    let track = Arc::new(local_track(
        RtpCodecKind::Audio,
        "audio/opus",
        48_000,
        2,
        "audio",
    ));
    pc.add_track(Arc::clone(&track) as Arc<dyn TrackLocal>)
        .await
        .map_err(|e| MediaError::WebRtc(e.to_string()))?;
    Ok(track)
}

/// Add a VP8 video track to a peer connection and return it so
/// the initiator can write RTP packets to it.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub async fn add_video_track(pc: &Arc<dyn PeerConnection>) -> Result<Arc<TrackLocalStaticRTP>> {
    let track = Arc::new(local_track(
        RtpCodecKind::Video,
        "video/VP8",
        90_000,
        0,
        "video",
    ));
    pc.add_track(Arc::clone(&track) as Arc<dyn TrackLocal>)
        .await
        .map_err(|e| MediaError::WebRtc(e.to_string()))?;
    Ok(track)
}

/// Create an SDP offer on a peer connection and set it as the local
/// description. Returns the offer as text.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub async fn create_offer(pc: &Arc<dyn PeerConnection>) -> Result<SdpOffer> {
    let offer = pc
        .create_offer(None)
        .await
        .map_err(|e| MediaError::WebRtc(e.to_string()))?;
    let sdp_type = offer.sdp_type.to_string();
    let sdp = offer.sdp.clone();
    pc.set_local_description(offer)
        .await
        .map_err(|e| MediaError::WebRtc(e.to_string()))?;
    Ok(SdpOffer { sdp_type, sdp })
}

/// Set a remote SDP offer on a peer connection.
///
/// # Errors
///
/// Returns an error if the offer does not parse or cannot be
/// applied.
pub async fn set_remote_offer(pc: &Arc<dyn PeerConnection>, offer: &SdpOffer) -> Result<()> {
    let desc = RTCSessionDescription::offer(offer.sdp.clone())
        .map_err(|e| MediaError::WebRtc(e.to_string()))?;
    pc.set_remote_description(desc)
        .await
        .map_err(|e| MediaError::WebRtc(e.to_string()))
}

/// Create an SDP answer to `offer`: set it as the remote
/// description, create the answer, and set it as the local
/// description. Returns the answer as text.
///
/// # Errors
///
/// Returns an error if the operation fails.
pub async fn create_answer(pc: &Arc<dyn PeerConnection>, offer: &SdpOffer) -> Result<SdpOffer> {
    set_remote_offer(pc, offer).await?;
    let answer = pc
        .create_answer(None)
        .await
        .map_err(|e| MediaError::WebRtc(e.to_string()))?;
    let sdp_type = answer.sdp_type.to_string();
    let sdp = answer.sdp.clone();
    pc.set_local_description(answer)
        .await
        .map_err(|e| MediaError::WebRtc(e.to_string()))?;
    Ok(SdpOffer { sdp_type, sdp })
}

/// Apply a remote SDP answer to a peer connection.
///
/// # Errors
///
/// Returns an error if the answer does not parse or cannot be
/// applied.
pub async fn handle_answer(pc: &Arc<dyn PeerConnection>, answer: &SdpOffer) -> Result<()> {
    let desc = RTCSessionDescription::answer(answer.sdp.clone())
        .map_err(|e| MediaError::WebRtc(e.to_string()))?;
    pc.set_remote_description(desc)
        .await
        .map_err(|e| MediaError::WebRtc(e.to_string()))
}

/// Apply one remote ICE candidate, given as the JSON string
/// carried by `CallSignaling::IceCandidate`.
///
/// # Errors
///
/// Returns an error if the JSON does not parse or the candidate
/// cannot be added.
pub async fn handle_ice_candidate(
    pc: &Arc<dyn PeerConnection>,
    candidate_json: &str,
) -> Result<()> {
    let init: RTCIceCandidateInit =
        serde_json::from_str(candidate_json).map_err(|e| MediaError::WebRtc(e.to_string()))?;
    pc.add_ice_candidate(init)
        .await
        .map_err(|e| MediaError::WebRtc(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::call::{CallSession, MediaKind};
    use tokio::time::{timeout, Duration, Instant};
    use webrtc::media_stream::Track;

    /// Two peer connections wired to signalling channels.
    /// Returns (initiator, responder, initiator signalling, responder signalling).
    #[allow(clippy::large_futures)]
    async fn make_pair() -> (
        Arc<dyn PeerConnection>,
        Arc<dyn PeerConnection>,
        mpsc::Receiver<CallSignaling>,
        mpsc::Receiver<CallSignaling>,
    ) {
        let (initiator_tx, initiator_rx) = mpsc::channel(64);
        let (responder_tx, responder_rx) = mpsc::channel(64);
        let initiator = create_peer_connection(Some(initiator_tx)).await.unwrap();
        let responder = create_peer_connection(Some(responder_tx)).await.unwrap();
        (initiator, responder, initiator_rx, responder_rx)
    }

    /// Forward ICE candidates arriving on `rx` to `peer` until
    /// 300 ms pass with no candidate. Returns how many were
    /// forwarded.
    async fn forward_candidates(
        rx: &mut mpsc::Receiver<CallSignaling>,
        peer: &Arc<dyn PeerConnection>,
    ) -> Result<usize> {
        let mut forwarded = 0;
        loop {
            match timeout(Duration::from_millis(300), rx.recv()).await {
                Ok(Some(CallSignaling::IceCandidate(json))) => {
                    handle_ice_candidate(peer, &json).await?;
                    forwarded += 1;
                }
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => break,
            }
        }
        Ok(forwarded)
    }

    /// Full offer/answer exchange between two in-process peers,
    /// then exchange of the ICE candidates gathered on each side.
    ///
    /// Deterministic assertions: the offer is type "offer" with
    /// audio and video sections, the answer is type "answer", both
    /// remote descriptions are set afterwards, and at least one
    /// host ICE candidate is forwarded in each direction (both
    /// peers bind UDP on loopback, so host candidates are
    /// gathered). Media flow and the connected state are *not*
    /// asserted here: they depend on network timing.
    #[tokio::test]
    #[allow(clippy::large_futures)]
    async fn offer_answer_exchange_with_ice() {
        let (initiator, responder, mut initiator_rx, mut responder_rx) = make_pair().await;
        let audio = add_audio_track(&initiator).await.unwrap();
        let video = add_video_track(&initiator).await.unwrap();
        let offer = create_offer(&initiator).await.unwrap();
        assert_eq!(offer.sdp_type, "offer");
        assert!(offer.sdp.contains("m=audio"), "offer SDP: {}", offer.sdp);
        assert!(offer.sdp.contains("m=video"), "offer SDP: {}", offer.sdp);
        let answer = create_answer(&responder, &offer).await.unwrap();
        assert_eq!(answer.sdp_type, "answer");
        assert_ne!(answer.sdp, "");
        handle_answer(&initiator, &answer).await.unwrap();
        assert!(initiator.remote_description().await.is_some());
        assert!(responder.remote_description().await.is_some());
        // Give gathering a moment to fill the channels, then
        // forward everything each side gathered to the other.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let to_responder = forward_candidates(&mut initiator_rx, &responder)
            .await
            .unwrap();
        let to_initiator = forward_candidates(&mut responder_rx, &initiator)
            .await
            .unwrap();
        assert!(to_responder >= 1, "no ICE candidate from initiator");
        assert!(to_initiator >= 1, "no ICE candidate from responder");
        assert_eq!(audio.track_id().await.len(), 36);
        assert_ne!(audio.track_id().await, video.track_id().await);
        initiator.close().await.unwrap();
        responder.close().await.unwrap();
    }

    #[tokio::test]
    #[allow(clippy::large_futures)]
    async fn peer_connection_creation() {
        let pc = create_peer_connection(None).await.unwrap();
        assert!(pc.get_senders().await.is_empty());
        assert!(pc.local_description().await.is_none());
        let (tx, _rx) = mpsc::channel(8);
        let with_signalling = create_peer_connection(Some(tx)).await.unwrap();
        assert!(with_signalling.get_senders().await.is_empty());
        pc.close().await.unwrap();
        with_signalling.close().await.unwrap();
    }

    #[tokio::test]
    #[allow(clippy::large_futures)]
    async fn add_tracks_registers_senders() {
        let pc = create_peer_connection(None).await.unwrap();
        let audio = add_audio_track(&pc).await.unwrap();
        let video = add_video_track(&pc).await.unwrap();
        assert_eq!(pc.get_senders().await.len(), 2);
        assert_ne!(audio.track_id().await, video.track_id().await);
        assert_eq!(audio.kind().await, RtpCodecKind::Audio);
        assert_eq!(video.kind().await, RtpCodecKind::Video);
        pc.close().await.unwrap();
    }

    #[tokio::test]
    #[allow(clippy::large_futures)]
    async fn set_remote_offer_stores_description() {
        let (initiator, responder, _initiator_rx, _responder_rx) = make_pair().await;
        // An offer needs at least one media section to carry an
        // ICE ufrag; a bare connection offers nothing to answer.
        let _audio = add_audio_track(&initiator).await.unwrap();
        let offer = create_offer(&initiator).await.unwrap();
        set_remote_offer(&responder, &offer).await.unwrap();
        let remote = responder.remote_description().await.unwrap();
        assert_eq!(remote.sdp_type.to_string(), "offer");
        assert_eq!(remote.sdp, offer.sdp);
        initiator.close().await.unwrap();
        responder.close().await.unwrap();
    }

    #[tokio::test]
    #[allow(clippy::large_futures)]
    async fn invalid_offer_and_candidate_are_rejected() {
        let pc = create_peer_connection(None).await.unwrap();
        let bad_offer = SdpOffer {
            sdp_type: "offer".to_string(),
            sdp: "this is not sdp".to_string(),
        };
        assert!(set_remote_offer(&pc, &bad_offer).await.is_err());
        assert!(create_answer(&pc, &bad_offer).await.is_err());
        assert!(handle_ice_candidate(&pc, "not json").await.is_err());
        assert!(handle_ice_candidate(&pc, "{\"candidate\": 1}")
            .await
            .is_err());
        pc.close().await.unwrap();
    }

    #[tokio::test]
    #[allow(clippy::large_futures)]
    async fn ice_candidate_json_round_trip() {
        let (initiator, responder, mut initiator_rx, _responder_rx) = make_pair().await;
        let _audio = add_audio_track(&initiator).await.unwrap();
        let offer = create_offer(&initiator).await.unwrap();
        set_remote_offer(&responder, &offer).await.unwrap();
        // Take one real gathered candidate off the channel and
        // feed it to the other peer: it must parse and apply.
        let start = Instant::now();
        let mut applied = 0;
        while start.elapsed() < Duration::from_secs(5) {
            if let Ok(Some(CallSignaling::IceCandidate(json))) =
                timeout(Duration::from_millis(500), initiator_rx.recv()).await
            {
                let init: RTCIceCandidateInit = serde_json::from_str(&json).unwrap();
                assert_ne!(init.candidate, "");
                handle_ice_candidate(&responder, &json).await.unwrap();
                applied += 1;
                break;
            }
        }
        assert_eq!(applied, 1, "no ICE candidate gathered in 5s");
        initiator.close().await.unwrap();
        responder.close().await.unwrap();
    }

    #[test]
    fn ice_config_defaults_to_public_stun_only() {
        let config = IceConfig::default();
        assert_eq!(config.stun_urls, vec![DEFAULT_STUN_URL.to_string()]);
        assert!(!config.turn.is_configured());
        assert!(!config.use_relay_only());
        let servers = config.ice_servers();
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].urls, vec![DEFAULT_STUN_URL.to_string()]);
        assert_eq!(servers[0].username, "");
    }

    #[test]
    fn ice_config_turn_and_relay_only() {
        let mut config = IceConfig::direct_only();
        assert_eq!(
            config.ice_servers(),
            [] as [webrtc::peer_connection::RTCIceServer; 0]
        );
        config.turn = TurnConfig {
            url: "turn:turn.example.com:3478".to_string(),
            username: "user".to_string(),
            credential: "secret".to_string(),
        };
        assert!(config.turn.is_configured());
        assert!(!config.use_relay_only());
        config.relay_only = true;
        assert!(config.use_relay_only());
        let servers = config.ice_servers();
        assert_eq!(servers.len(), 1);
        assert_eq!(
            servers[0].urls,
            vec!["turn:turn.example.com:3478".to_string()]
        );
        assert_eq!(servers[0].username, "user");
        assert_eq!(servers[0].credential, "secret");
    }

    #[tokio::test]
    #[allow(clippy::large_futures)]
    async fn peer_connection_with_stun_config_still_exchanges_offers() {
        // A STUN server that cannot be reached (no network in
        // this sandbox) must not break offer/answer: host
        // candidates are still gathered and the exchange works.
        let ice = IceConfig::default();
        let (initiator_tx, _initiator_rx) = mpsc::channel(64);
        let (responder_tx, _responder_rx) = mpsc::channel(64);
        let initiator = create_peer_connection_configured(Some(initiator_tx), None, None, &ice)
            .await
            .unwrap();
        let responder = create_peer_connection_configured(Some(responder_tx), None, None, &ice)
            .await
            .unwrap();
        let _audio = add_audio_track(&initiator).await.unwrap();
        let offer = create_offer(&initiator).await.unwrap();
        let answer = create_answer(&responder, &offer).await.unwrap();
        handle_answer(&initiator, &answer).await.unwrap();
        assert!(initiator.remote_description().await.is_some());
        initiator.close().await.unwrap();
        responder.close().await.unwrap();
    }

    #[tokio::test]
    async fn remote_track_sink_round_trip() {
        let sink = RemoteTrackSink::new();
        let sender = sink.sender();
        sender
            .send(("audio".to_string(), vec![1, 2, 3]))
            .await
            .unwrap();
        sink.send("video", vec![4, 5]).await;
        assert_eq!(
            sink.recv().await,
            Some(("audio".to_string(), vec![1, 2, 3]))
        );
        assert_eq!(sink.recv().await, Some(("video".to_string(), vec![4, 5])));
    }

    #[test]
    fn call_state_machine_end_to_end_signalling_only() {
        let mut call = CallSession::outgoing("peer".into(), MediaKind::Video);
        assert_eq!(call.state, crate::call::CallState::Ringing);
        let offer = SdpOffer {
            sdp_type: "offer".to_string(),
            sdp: "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n".to_string(),
        };
        let offer_json = serde_json::to_string(&CallSignaling::Offer(offer)).unwrap();
        let decoded: CallSignaling = serde_json::from_str(&offer_json).unwrap();
        assert!(matches!(decoded, CallSignaling::Offer(_)));
        call.connect().unwrap();
        let answer = SdpOffer {
            sdp_type: "answer".to_string(),
            sdp: "v=0\r\no=- 2 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n".to_string(),
        };
        let answer_json = serde_json::to_string(&CallSignaling::Answer(answer)).unwrap();
        let decoded: CallSignaling = serde_json::from_str(&answer_json).unwrap();
        assert!(matches!(decoded, CallSignaling::Answer(_)));
        call.mark_connected().unwrap();
        assert_eq!(call.state, crate::call::CallState::Connected);
        let hangup_json = serde_json::to_string(&CallSignaling::Hangup).unwrap();
        let decoded: CallSignaling = serde_json::from_str(&hangup_json).unwrap();
        assert_eq!(decoded, CallSignaling::Hangup);
        call.end();
        assert_eq!(call.state, crate::call::CallState::Ended);
    }
}
