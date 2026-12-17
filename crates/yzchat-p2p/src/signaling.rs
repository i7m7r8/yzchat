//! Call signaling protocol over P2P transport
//!
//! Implements WebRTC-style offer/answer with ICE candidates
//! exchanged over QUIC streams.

use crate::{IncomingMessage, SignalingError as SigErr, SignalingResult};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{mpsc, RwLock};
use tracing::debug;
use uuid::Uuid;

/// Call signaling message types
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload")]
pub enum SignalingMessage {
    /// Initial call offer with SDP
    Offer {
        call_id: String,
        from: Vec<u8>,
        call_type: CallType,
        sdp: String,
        ice_candidates: Vec<IceCandidate>,
    },
    /// Answer to an offer
    Answer {
        call_id: String,
        from: Vec<u8>,
        sdp: String,
        ice_candidates: Vec<IceCandidate>,
    },
    /// ICE candidate trickle
    IceCandidate {
        call_id: String,
        from: Vec<u8>,
        candidate: IceCandidate,
    },
    /// Call acceptance
    Accept { call_id: String, from: Vec<u8> },
    /// Call rejection
    Reject {
        call_id: String,
        from: Vec<u8>,
        reason: String,
    },
    /// Call end/hangup
    End { call_id: String, from: Vec<u8> },
    /// Hold/resume
    Hold {
        call_id: String,
        from: Vec<u8>,
        hold: bool,
    },
    /// Media renegotiation
    Renegotiate {
        call_id: String,
        from: Vec<u8>,
        sdp: String,
    },
    /// Ping/keepalive
    Ping { call_id: String, from: Vec<u8> },
    /// Pong reply to a ping
    Pong { call_id: String, from: Vec<u8> },
}

impl SignalingMessage {
    /// The call this message belongs to.
    #[must_use]
    pub fn call_id(&self) -> &str {
        match self {
            Self::Offer { call_id, .. }
            | Self::Answer { call_id, .. }
            | Self::IceCandidate { call_id, .. }
            | Self::Accept { call_id, .. }
            | Self::Reject { call_id, .. }
            | Self::End { call_id, .. }
            | Self::Hold { call_id, .. }
            | Self::Renegotiate { call_id, .. }
            | Self::Ping { call_id, .. }
            | Self::Pong { call_id, .. } => call_id,
        }
    }
}

/// Call type
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CallType {
    Voice,
    Video,
}

/// ICE candidate
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IceCandidate {
    pub candidate: String,
    pub sdp_mid: String,
    pub sdp_mline_index: u16,
    pub username_fragment: Option<String>,
}

/// SDP session description
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionDescription {
    pub sdp_type: SdpType,
    pub sdp: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SdpType {
    Offer,
    Answer,
    Pranswer,
    Rollback,
}

/// Call state machine
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CallState {
    Idle,
    Initiating,
    Ringing,
    Connecting,
    Connected,
    Holding,
    Ending,
    Ended,
    Failed,
}

/// Call metadata
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallInfo {
    pub call_id: String,
    pub peer_id: Vec<u8>,
    pub call_type: CallType,
    pub state: CallState,
    pub local_sdp: Option<String>,
    pub remote_sdp: Option<String>,
    pub local_ice_candidates: Vec<IceCandidate>,
    pub remote_ice_candidates: Vec<IceCandidate>,
    pub created_at: u64,
    pub connected_at: Option<u64>,
    pub ended_at: Option<u64>,
}

/// Signaling manager for call control.
///
/// Outgoing signaling messages are queued on an internal channel; the
/// transport owner (`P2PManager`) takes the receiver with
/// [`SignalingManager::take_outgoing_receiver`] and forwards each
/// `(peer_id, message)` over the peer connection. Until a receiver is
/// taken (or while the transport is stopped) messages queue in memory;
/// if the receiver is dropped, sends fail with
/// [`SignalingError::SendFailed`] instead of pretending to succeed.
pub struct SignalingManager {
    calls: Arc<RwLock<HashMap<String, CallInfo>>>,
    event_tx: mpsc::UnboundedSender<SignalingEvent>,
    event_rx: Option<mpsc::UnboundedReceiver<SignalingEvent>>,
    outgoing_tx: mpsc::UnboundedSender<(Vec<u8>, SignalingMessage)>,
    outgoing_rx: Option<mpsc::UnboundedReceiver<(Vec<u8>, SignalingMessage)>>,
    local_node_id: Vec<u8>,
}

/// Signaling events for callbacks
#[derive(Debug, Clone)]
pub enum SignalingEvent {
    IncomingCall(CallInfo),
    CallAccepted(String),
    CallRejected {
        call_id: String,
        reason: String,
    },
    CallEnded(String),
    CallStateChanged(String, CallState),
    IceCandidateReceived(String, IceCandidate),
    SdpReceived {
        call_id: String,
        sdp: String,
        sdp_type: SdpType,
    },
    Error {
        call_id: String,
        error: SigErr,
    },
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl SignalingManager {
    #[must_use]
    pub fn new(local_node_id: Vec<u8>) -> Self {
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let (outgoing_tx, outgoing_rx) = mpsc::unbounded_channel();
        Self {
            calls: Arc::new(RwLock::new(HashMap::new())),
            event_tx,
            event_rx: Some(event_rx),
            outgoing_tx,
            outgoing_rx: Some(outgoing_rx),
            local_node_id,
        }
    }

    /// Get the event receiver (once; subsequent calls return `None`)
    pub const fn take_event_receiver(&mut self) -> Option<mpsc::UnboundedReceiver<SignalingEvent>> {
        self.event_rx.take()
    }

    /// Take the outgoing signaling queue (once; subsequent calls
    /// return `None`). The transport owner must drain this receiver
    /// and deliver each message to the addressed peer; messages sent
    /// before the receiver is taken are queued, not dropped.
    pub const fn take_outgoing_receiver(
        &mut self,
    ) -> Option<mpsc::UnboundedReceiver<(Vec<u8>, SignalingMessage)>> {
        self.outgoing_rx.take()
    }

    /// The local node id this manager stamps into outgoing messages.
    #[must_use]
    pub fn local_node_id(&self) -> &[u8] {
        &self.local_node_id
    }

    /// Initiate a new call.
    ///
    /// # Errors
    /// Returns [`SignalingError::SendFailed`] if no transport is
    /// attached to deliver the offer.
    pub async fn initiate_call(
        &self,
        peer_id: Vec<u8>,
        call_type: CallType,
        local_sdp: String,
        local_ice_candidates: Vec<IceCandidate>,
    ) -> SignalingResult<String> {
        let call_id = Uuid::new_v4().to_string();
        let now = now_unix();

        let call_info = CallInfo {
            call_id: call_id.clone(),
            peer_id: peer_id.clone(),
            call_type: call_type.clone(),
            state: CallState::Initiating,
            local_sdp: Some(local_sdp.clone()),
            remote_sdp: None,
            local_ice_candidates: local_ice_candidates.clone(),
            remote_ice_candidates: Vec::new(),
            created_at: now,
            connected_at: None,
            ended_at: None,
        };

        self.calls
            .write()
            .await
            .insert(call_id.clone(), call_info.clone());

        // Send offer
        let offer = SignalingMessage::Offer {
            call_id: call_id.clone(),
            from: self.local_node_id.clone(),
            call_type,
            sdp: local_sdp,
            ice_candidates: local_ice_candidates,
        };

        self.send_signaling_message(peer_id, offer)?;

        // Update state to Ringing
        self.update_call_state(&call_id, CallState::Ringing).await;

        Ok(call_id)
    }

    /// Accept an incoming call.
    ///
    /// # Errors
    /// Returns [`SignalingError::PeerNotFound`] for an unknown
    /// call, [`SignalingError::InvalidState`] if the call is not
    /// ringing, or [`SignalingError::SendFailed`] if no transport
    /// is attached.
    pub async fn accept_call(
        &self,
        call_id: &str,
        local_sdp: String,
        local_ice_candidates: Vec<IceCandidate>,
    ) -> SignalingResult<()> {
        let peer_id = {
            let mut calls = self.calls.write().await;
            let call = calls.get_mut(call_id).ok_or(SigErr::PeerNotFound)?;

            if call.state != CallState::Ringing {
                let state = call.state;
                return Err(SigErr::InvalidState {
                    current: format!("{state:?}"),
                    expected: "Ringing".into(),
                });
            }

            call.local_sdp = Some(local_sdp.clone());
            call.local_ice_candidates.clone_from(&local_ice_candidates);
            call.state = CallState::Connecting;
            let peer_id = call.peer_id.clone();
            drop(calls);
            peer_id
        };

        // Send answer
        let answer = SignalingMessage::Answer {
            call_id: call_id.to_string(),
            from: self.local_node_id.clone(),
            sdp: local_sdp,
            ice_candidates: local_ice_candidates,
        };

        self.send_signaling_message(peer_id, answer)?;

        Ok(())
    }

    /// Reject an incoming call.
    ///
    /// # Errors
    /// Returns [`SignalingError::PeerNotFound`] for an unknown
    /// call or [`SignalingError::SendFailed`] if no transport is
    /// attached.
    pub async fn reject_call(&self, call_id: &str, reason: String) -> SignalingResult<()> {
        let peer_id = {
            let mut calls = self.calls.write().await;
            let call = calls.get_mut(call_id).ok_or(SigErr::PeerNotFound)?;
            call.state = CallState::Ended;
            call.ended_at = Some(now_unix());
            let peer_id = call.peer_id.clone();
            drop(calls);
            peer_id
        };

        let reject = SignalingMessage::Reject {
            call_id: call_id.to_string(),
            from: self.local_node_id.clone(),
            reason,
        };

        self.send_signaling_message(peer_id, reject)?;
        self.calls.write().await.remove(call_id);

        Ok(())
    }

    /// End an active call.
    ///
    /// # Errors
    /// Returns [`SignalingError::PeerNotFound`] for an unknown
    /// call or [`SignalingError::SendFailed`] if no transport is
    /// attached.
    pub async fn end_call(&self, call_id: &str) -> SignalingResult<()> {
        let peer_id = {
            let calls = self.calls.read().await;
            let call = calls.get(call_id).ok_or(SigErr::PeerNotFound)?;
            let peer_id = call.peer_id.clone();
            drop(calls);
            peer_id
        };

        let end = SignalingMessage::End {
            call_id: call_id.to_string(),
            from: self.local_node_id.clone(),
        };

        self.send_signaling_message(peer_id, end)?;

        let mut calls = self.calls.write().await;
        if let Some(call) = calls.get_mut(call_id) {
            call.state = CallState::Ended;
            call.ended_at = Some(now_unix());
        }
        calls.remove(call_id);
        drop(calls);

        Ok(())
    }

    /// Hold/resume a call.
    ///
    /// # Errors
    /// Returns [`SignalingError::PeerNotFound`] for an unknown
    /// call, [`SignalingError::InvalidState`] if the call is not
    /// connected/held, or [`SignalingError::SendFailed`] if no
    /// transport is attached.
    pub async fn hold_call(&self, call_id: &str, hold: bool) -> SignalingResult<()> {
        let peer_id = {
            let mut calls = self.calls.write().await;
            let call = calls.get_mut(call_id).ok_or(SigErr::PeerNotFound)?;

            if call.state != CallState::Connected && call.state != CallState::Holding {
                let state = call.state;
                return Err(SigErr::InvalidState {
                    current: format!("{state:?}"),
                    expected: "Connected or Holding".into(),
                });
            }

            call.state = if hold {
                CallState::Holding
            } else {
                CallState::Connected
            };
            let peer_id = call.peer_id.clone();
            drop(calls);
            peer_id
        };

        let hold_msg = SignalingMessage::Hold {
            call_id: call_id.to_string(),
            from: self.local_node_id.clone(),
            hold,
        };

        self.send_signaling_message(peer_id, hold_msg)?;

        Ok(())
    }

    /// Send ICE candidate (trickle ICE).
    ///
    /// # Errors
    /// Returns [`SignalingError::PeerNotFound`] for an unknown
    /// call or [`SignalingError::SendFailed`] if no transport is
    /// attached.
    pub async fn send_ice_candidate(
        &self,
        call_id: &str,
        candidate: IceCandidate,
    ) -> SignalingResult<()> {
        let peer_id = {
            let calls = self.calls.read().await;
            let call = calls.get(call_id).ok_or(SigErr::PeerNotFound)?;
            let peer_id = call.peer_id.clone();
            drop(calls);
            peer_id
        };

        let ice_msg = SignalingMessage::IceCandidate {
            call_id: call_id.to_string(),
            from: self.local_node_id.clone(),
            candidate: candidate.clone(),
        };

        self.send_signaling_message(peer_id, ice_msg)?;

        // Store locally
        let mut calls = self.calls.write().await;
        if let Some(call) = calls.get_mut(call_id) {
            call.local_ice_candidates.push(candidate);
        }
        drop(calls);

        Ok(())
    }

    /// Renegotiate media (e.g., add video, change resolution).
    ///
    /// # Errors
    /// Returns [`SignalingError::PeerNotFound`] for an unknown
    /// call, [`SignalingError::InvalidState`] if the call is not
    /// connected, or [`SignalingError::SendFailed`] if no transport
    /// is attached.
    pub async fn renegotiate(&self, call_id: &str, new_sdp: String) -> SignalingResult<()> {
        let peer_id = {
            let calls = self.calls.read().await;
            let call = calls.get(call_id).ok_or(SigErr::PeerNotFound)?;
            if call.state != CallState::Connected {
                let state = call.state;
                return Err(SigErr::InvalidState {
                    current: format!("{state:?}"),
                    expected: "Connected".into(),
                });
            }
            let peer_id = call.peer_id.clone();
            drop(calls);
            peer_id
        };

        let renegotiate = SignalingMessage::Renegotiate {
            call_id: call_id.to_string(),
            from: self.local_node_id.clone(),
            sdp: new_sdp.clone(),
        };

        self.send_signaling_message(peer_id, renegotiate)?;

        // Update local SDP
        let mut calls = self.calls.write().await;
        if let Some(call) = calls.get_mut(call_id) {
            call.local_sdp = Some(new_sdp);
        }
        drop(calls);

        Ok(())
    }

    /// Send a keepalive ping for an existing call; the peer replies
    /// with a pong.
    ///
    /// # Errors
    /// Returns [`SignalingError::PeerNotFound`] if the call is
    /// unknown, or [`SignalingError::SendFailed`] if no transport is
    /// attached.
    pub async fn ping(&self, call_id: &str) -> SignalingResult<()> {
        let peer_id = {
            let calls = self.calls.read().await;
            let call = calls.get(call_id).ok_or(SigErr::PeerNotFound)?;
            let peer_id = call.peer_id.clone();
            drop(calls);
            peer_id
        };
        self.send_signaling_message(
            peer_id,
            SignalingMessage::Ping {
                call_id: call_id.to_string(),
                from: self.local_node_id.clone(),
            },
        )
    }

    /// Handle incoming signaling message
    ///
    /// # Errors
    /// Returns [`SignalingError::SerializationError`] if the payload
    /// is not a valid signaling message, or a send error if a ping
    /// reply cannot be queued.
    pub async fn handle_signaling_message(&self, message: IncomingMessage) -> SignalingResult<()> {
        let payload =
            String::from_utf8(message.payload.clone()).map_err(|_| SigErr::SerializationError {
                reason: "Invalid UTF-8".into(),
            })?;

        let signaling_msg: SignalingMessage =
            serde_json::from_str(&payload).map_err(|e| SigErr::SerializationError {
                reason: e.to_string(),
            })?;

        match signaling_msg {
            SignalingMessage::Offer {
                call_id,
                from,
                call_type,
                sdp,
                ice_candidates,
            } => {
                self.handle_offer(call_id, from, call_type, sdp, ice_candidates)
                    .await
            }
            SignalingMessage::Answer {
                call_id,
                from,
                sdp,
                ice_candidates,
            } => self.handle_answer(call_id, from, sdp, ice_candidates).await,
            SignalingMessage::IceCandidate {
                call_id,
                from,
                candidate,
            } => self.handle_ice_candidate(call_id, from, candidate).await,
            SignalingMessage::Accept { call_id, from } => self.handle_accept(call_id, from).await,
            SignalingMessage::Reject {
                call_id,
                from,
                reason,
            } => self.handle_reject(call_id, from, reason).await,
            SignalingMessage::End { call_id, from } => self.handle_end(call_id, from).await,
            SignalingMessage::Hold {
                call_id,
                from,
                hold,
            } => self.handle_hold(call_id, from, hold).await,
            SignalingMessage::Renegotiate { call_id, from, sdp } => {
                self.handle_renegotiate(call_id, from, sdp).await
            }
            SignalingMessage::Ping { call_id, from } => {
                debug!(call_id, from = ?from, "Received ping, replying pong");
                self.send_signaling_message(
                    from,
                    SignalingMessage::Pong {
                        call_id,
                        from: self.local_node_id.clone(),
                    },
                )
            }
            SignalingMessage::Pong { call_id, from } => {
                debug!(call_id, from = ?from, "Received pong");
                Ok(())
            }
        }
    }

    async fn handle_offer(
        &self,
        call_id: String,
        from: Vec<u8>,
        call_type: CallType,
        sdp: String,
        ice_candidates: Vec<IceCandidate>,
    ) -> SignalingResult<()> {
        let now = now_unix();

        let call_info = CallInfo {
            call_id: call_id.clone(),
            peer_id: from.clone(),
            call_type,
            state: CallState::Ringing,
            local_sdp: None,
            remote_sdp: Some(sdp.clone()),
            local_ice_candidates: Vec::new(),
            remote_ice_candidates: ice_candidates,
            created_at: now,
            connected_at: None,
            ended_at: None,
        };

        self.calls
            .write()
            .await
            .insert(call_id.clone(), call_info.clone());

        // Emit event for UI
        let _ = self.event_tx.send(SignalingEvent::IncomingCall(call_info));

        Ok(())
    }

    async fn handle_answer(
        &self,
        call_id: String,
        _from: Vec<u8>,
        sdp: String,
        ice_candidates: Vec<IceCandidate>,
    ) -> SignalingResult<()> {
        let mut calls = self.calls.write().await;
        if let Some(call) = calls.get_mut(&call_id) {
            call.remote_sdp = Some(sdp.clone());
            call.remote_ice_candidates = ice_candidates;
            call.state = CallState::Connecting;

            let _ = self.event_tx.send(SignalingEvent::SdpReceived {
                call_id: call_id.clone(),
                sdp,
                sdp_type: SdpType::Answer,
            });
            let _ = self.event_tx.send(SignalingEvent::CallStateChanged(
                call_id.clone(),
                CallState::Connecting,
            ));
            let _ = self.event_tx.send(SignalingEvent::CallAccepted(call_id));
        }
        drop(calls);

        Ok(())
    }

    async fn handle_ice_candidate(
        &self,
        call_id: String,
        _from: Vec<u8>,
        candidate: IceCandidate,
    ) -> SignalingResult<()> {
        let mut calls = self.calls.write().await;
        if let Some(call) = calls.get_mut(&call_id) {
            call.remote_ice_candidates.push(candidate.clone());

            let _ = self
                .event_tx
                .send(SignalingEvent::IceCandidateReceived(call_id, candidate));
        }
        drop(calls);

        Ok(())
    }

    async fn handle_accept(&self, call_id: String, _from: Vec<u8>) -> SignalingResult<()> {
        let mut calls = self.calls.write().await;
        if let Some(call) = calls.get_mut(&call_id) {
            call.state = CallState::Connecting;
            let _ = self.event_tx.send(SignalingEvent::CallStateChanged(
                call_id.clone(),
                CallState::Connecting,
            ));
        }
        drop(calls);
        Ok(())
    }

    async fn handle_reject(
        &self,
        call_id: String,
        _from: Vec<u8>,
        reason: String,
    ) -> SignalingResult<()> {
        let mut calls = self.calls.write().await;
        if let Some(call) = calls.get_mut(&call_id) {
            call.state = CallState::Ended;
            call.ended_at = Some(now_unix());
        }
        if calls.remove(&call_id).is_some() {
            let _ = self
                .event_tx
                .send(SignalingEvent::CallRejected { call_id, reason });
        }
        drop(calls);
        Ok(())
    }

    async fn handle_end(&self, call_id: String, _from: Vec<u8>) -> SignalingResult<()> {
        let mut calls = self.calls.write().await;
        if let Some(call) = calls.get_mut(&call_id) {
            call.state = CallState::Ended;
            call.ended_at = Some(now_unix());
        }
        if calls.remove(&call_id).is_some() {
            let _ = self.event_tx.send(SignalingEvent::CallEnded(call_id));
        }
        drop(calls);
        Ok(())
    }

    async fn handle_hold(
        &self,
        call_id: String,
        _from: Vec<u8>,
        hold: bool,
    ) -> SignalingResult<()> {
        let mut calls = self.calls.write().await;
        if let Some(call) = calls.get_mut(&call_id) {
            call.state = if hold {
                CallState::Holding
            } else {
                CallState::Connected
            };
            let _ = self.event_tx.send(SignalingEvent::CallStateChanged(
                call_id.clone(),
                call.state,
            ));
        }
        drop(calls);
        Ok(())
    }

    async fn handle_renegotiate(
        &self,
        call_id: String,
        _from: Vec<u8>,
        sdp: String,
    ) -> SignalingResult<()> {
        let mut calls = self.calls.write().await;
        if let Some(call) = calls.get_mut(&call_id) {
            call.remote_sdp = Some(sdp.clone());
            let _ = self.event_tx.send(SignalingEvent::SdpReceived {
                call_id: call_id.clone(),
                sdp,
                sdp_type: SdpType::Offer, // Renegotiate is like a new offer
            });
        }
        drop(calls);
        Ok(())
    }

    /// Queue a signaling message for delivery by the transport owner.
    ///
    /// # Errors
    /// Returns [`SignalingError::SendFailed`] if the outgoing queue's
    /// receiver has been dropped, i.e. no transport will ever deliver
    /// the message.
    fn send_signaling_message(
        &self,
        peer_id: Vec<u8>,
        message: SignalingMessage,
    ) -> SignalingResult<()> {
        debug!(peer = ?peer_id, message = ?message, "Queueing signaling message");
        self.outgoing_tx
            .send((peer_id, message))
            .map_err(|_| SigErr::SendFailed {
                reason: "signaling transport is not attached".into(),
            })
    }

    async fn update_call_state(&self, call_id: &str, state: CallState) {
        let mut calls = self.calls.write().await;
        if let Some(call) = calls.get_mut(call_id) {
            call.state = state;
            let _ = self
                .event_tx
                .send(SignalingEvent::CallStateChanged(call_id.to_string(), state));
        }
    }

    /// Get call info
    pub async fn get_call(&self, call_id: &str) -> Option<CallInfo> {
        self.calls.read().await.get(call_id).cloned()
    }

    /// List all calls
    pub async fn list_calls(&self) -> Vec<CallInfo> {
        self.calls.read().await.values().cloned().collect()
    }

    /// Get active calls
    pub async fn active_calls(&self) -> Vec<CallInfo> {
        self.calls
            .read()
            .await
            .values()
            .filter(|c| {
                matches!(
                    c.state,
                    CallState::Connecting | CallState::Connected | CallState::Holding
                )
            })
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_signaling_manager_creation() {
        let manager = SignalingManager::new(vec![1, 2, 3]);
        assert!(manager.list_calls().await.is_empty());
    }

    #[tokio::test]
    async fn test_call_state_machine() {
        let manager = SignalingManager::new(vec![1, 2, 3]);

        // Test state transitions
        let call_id = manager
            .initiate_call(
                vec![4, 5, 6],
                CallType::Voice,
                "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\n".to_string(),
                vec![],
            )
            .await
            .unwrap();

        let call = manager.get_call(&call_id).await.unwrap();
        assert_eq!(call.state, CallState::Ringing);

        manager.end_call(&call_id).await.unwrap();
        assert!(manager.get_call(&call_id).await.is_none());
    }

    #[tokio::test]
    async fn outgoing_messages_are_queued_for_transport() {
        let mut manager = SignalingManager::new(vec![1, 2, 3]);
        let mut outgoing = manager.take_outgoing_receiver().unwrap();

        let call_id = manager
            .initiate_call(
                vec![4, 5, 6],
                CallType::Video,
                "v=0\r\n".to_string(),
                vec![],
            )
            .await
            .unwrap();

        let (peer_id, message) = outgoing.recv().await.unwrap();
        assert_eq!(peer_id, vec![4, 5, 6]);
        assert!(matches!(message, SignalingMessage::Offer { .. }));
        assert_eq!(message.call_id(), call_id);
    }

    #[tokio::test]
    async fn send_fails_when_transport_receiver_dropped() {
        let mut manager = SignalingManager::new(vec![1, 2, 3]);
        drop(manager.take_outgoing_receiver().unwrap());

        let result = manager
            .initiate_call(
                vec![4, 5, 6],
                CallType::Voice,
                "v=0\r\n".to_string(),
                vec![],
            )
            .await;
        assert!(matches!(result, Err(SigErr::SendFailed { .. })));
    }
}
