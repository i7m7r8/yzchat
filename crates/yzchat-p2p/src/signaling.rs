//! Call signaling protocol over P2P transport
//!
//! Implements WebRTC-style offer/answer with ICE candidates
//! exchanged over QUIC streams.

use crate::{Error, Result, SignalingError, SignalingResult, IncomingMessage, P2PEvent};
use crate::signaling::SignalingError as SigErr;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{mpsc, RwLock};
use tracing::{debug, info, warn};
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
    Accept {
        call_id: String,
        from: Vec<u8>,
    },
    /// Call rejection
    Reject {
        call_id: String,
        from: Vec<u8>,
        reason: String,
    },
    /// Call end/hangup
    End {
        call_id: String,
        from: Vec<u8>,
    },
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
    Ping {
        call_id: String,
        from: Vec<u8>,
    },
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

/// Signaling manager for call control
pub struct SignalingManager {
    calls: Arc<RwLock<HashMap<String, CallInfo>>>,
    event_tx: mpsc::UnboundedSender<SignalingEvent>,
    _event_rx: mpsc::UnboundedReceiver<SignalingEvent>,
    local_node_id: Vec<u8>,
}

/// Signaling events for callbacks
#[derive(Debug, Clone)]
pub enum SignalingEvent {
    IncomingCall(CallInfo),
    CallAccepted(String),
    CallRejected { call_id: String, reason: String },
    CallEnded(String),
    CallStateChanged(String, CallState),
    IceCandidateReceived(String, IceCandidate),
    SdpReceived { call_id: String, sdp: String, sdp_type: SdpType },
    Error { call_id: String, error: Error },
}

impl SignalingManager {
    pub fn new(local_node_id: Vec<u8>) -> Self {
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        Self {
            calls: Arc::new(RwLock::new(HashMap::new())),
            event_tx,
            _event_rx: event_rx,
            local_node_id,
        }
    }

    /// Get the event receiver
    pub fn take_event_receiver(&mut self) -> Option<mpsc::UnboundedReceiver<SignalingEvent>> {
        // Note: This is a simplified version; in reality you'd want to clone the receiver
        None
    }

    /// Initiate a new call
    pub async fn initiate_call(
        &self,
        peer_id: Vec<u8>,
        call_type: CallType,
        local_sdp: String,
        local_ice_candidates: Vec<IceCandidate>,
    ) -> SignalingResult<String> {
        let call_id = Uuid::new_v4().to_string();
        let now = chrono::Utc::now().timestamp() as u64;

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

        self.calls.write().await.insert(call_id.clone(), call_info.clone());

        // Send offer
        let offer = SignalingMessage::Offer {
            call_id: call_id.clone(),
            from: self.local_node_id.clone(),
            call_type,
            sdp: local_sdp,
            ice_candidates: local_ice_candidates,
        };

        self.send_signaling_message(peer_id, offer).await?;

        // Update state to Ringing
        self.update_call_state(&call_id, CallState::Ringing).await;

        Ok(call_id)
    }

    /// Accept an incoming call
    pub async fn accept_call(
        &self,
        call_id: &str,
        local_sdp: String,
        local_ice_candidates: Vec<IceCandidate>,
    ) -> SignalingResult<()> {
        let mut calls = self.calls.write().await;
        let call = calls.get_mut(call_id).ok_or(SigErr::PeerNotFound)?;

        if call.state != CallState::Ringing {
            return Err(SigErr::InvalidState {
                current: format!("{:?}", call.state),
                expected: "Ringing".into(),
            });
        }

        call.local_sdp = Some(local_sdp.clone());
        call.local_ice_candidates = local_ice_candidates.clone();
        call.state = CallState::Connecting;

        // Send answer
        let answer = SignalingMessage::Answer {
            call_id: call_id.to_string(),
            from: self.local_node_id.clone(),
            sdp: local_sdp,
            ice_candidates: local_ice_candidates,
        };

        self.send_signaling_message(call.peer_id.clone(), answer).await?;

        Ok(())
    }

    /// Reject an incoming call
    pub async fn reject_call(&self, call_id: &str, reason: String) -> SignalingResult<()> {
        let mut calls = self.calls.write().await;
        let call = calls.get(call_id).ok_or(Error::PeerNotFound)?;
        let peer_id = call.peer_id.clone();
        call.state = CallState::Ended;
        call.ended_at = Some(chrono::Utc::now().timestamp() as u64);

        let reject = SignalingMessage::Reject {
            call_id: call_id.to_string(),
            from: self.local_node_id.clone(),
            reason,
        };

        self.send_signaling_message(peer_id, reject).await?;
        calls.remove(call_id);

        Ok(())
    }

    /// End an active call
    pub async fn end_call(&self, call_id: &str) -> SignalingResult<()> {
        let mut calls = self.calls.write().await;
        let call = calls.get(call_id).ok_or(SigErr::PeerNotFound)?;
        let peer_id = call.peer_id.clone();

        let end = SignalingMessage::End {
            call_id: call_id.to_string(),
            from: self.local_node_id.clone(),
        };

        self.send_signaling_message(peer_id, end).await?;

        call.state = CallState::Ended;
        call.ended_at = Some(chrono::Utc::now().timestamp() as u64);
        calls.remove(call_id);

        Ok(())
    }

    /// Hold/resume a call
    pub async fn hold_call(&self, call_id: &str, hold: bool) -> SignalingResult<()> {
        let mut calls = self.calls.write().await;
        let call = calls.get_mut(call_id).ok_or(SigErr::PeerNotFound)?;

        if call.state != CallState::Connected && call.state != CallState::Holding {
            return Err(SigErr::InvalidState {
                current: format!("{:?}", call.state),
                expected: "Connected or Holding".into(),
            });
        }

        call.state = if hold { CallState::Holding } else { CallState::Connected };

        let hold_msg = SignalingMessage::Hold {
            call_id: call_id.to_string(),
            from: self.local_node_id.clone(),
            hold,
        };

        self.send_signaling_message(call.peer_id.clone(), hold_msg).await?;

        Ok(())
    }

    /// Send ICE candidate (trickle ICE)
    pub async fn send_ice_candidate(&self, call_id: &str, candidate: IceCandidate) -> SignalingResult<()> {
        let calls = self.calls.read().await;
        let call = calls.get(call_id).ok_or(SigErr::PeerNotFound)?;

        let ice_msg = SignalingMessage::IceCandidate {
            call_id: call_id.to_string(),
            from: self.local_node_id.clone(),
            candidate: candidate.clone(),
        };

        self.send_signaling_message(call.peer_id.clone(), ice_msg).await?;

        // Store locally
        let mut calls = self.calls.write().await;
        if let Some(call) = calls.get_mut(call_id) {
            call.local_ice_candidates.push(candidate);
        }

        Ok(())
    }

    /// Renegotiate media (e.g., add video, change resolution)
    pub async fn renegotiate(&self, call_id: &str, new_sdp: String) -> SignalingResult<()> {
        let calls = self.calls.read().await;
        let call = calls.get(call_id).ok_or(SigErr::PeerNotFound)?;

        if call.state != CallState::Connected {
            return Err(SigErr::InvalidState {
                current: format!("{:?}", call.state),
                expected: "Connected".into(),
            });
        }

        let renegotiate = SignalingMessage::Renegotiate {
            call_id: call_id.to_string(),
            from: self.local_node_id.clone(),
            sdp: new_sdp.clone(),
        };

        self.send_signaling_message(call.peer_id.clone(), renegotiate).await?;

        // Update local SDP
        let mut calls = self.calls.write().await;
        if let Some(call) = calls.get_mut(call_id) {
            call.local_sdp = Some(new_sdp);
        }

        Ok(())
    }

    /// Handle incoming signaling message
    pub async fn handle_signaling_message(&self, message: IncomingMessage) -> SignalingResult<()> {
        let payload = String::from_utf8(message.payload.clone())
            .map_err(|_| SigErr::SerializationError { reason: "Invalid UTF-8".into() })?;

        let signaling_msg: SignalingMessage = serde_json::from_str(&payload)
            .map_err(|e| SigErr::SerializationError { reason: e.to_string() })?;

        match signaling_msg {
            SignalingMessage::Offer { call_id, from, call_type, sdp, ice_candidates } => {
                self.handle_offer(call_id, from, call_type, sdp, ice_candidates).await
            }
            SignalingMessage::Answer { call_id, from, sdp, ice_candidates } => {
                self.handle_answer(call_id, from, sdp, ice_candidates).await
            }
            SignalingMessage::IceCandidate { call_id, from, candidate } => {
                self.handle_ice_candidate(call_id, from, candidate).await
            }
            SignalingMessage::Accept { call_id, from } => {
                self.handle_accept(call_id, from).await
            }
            SignalingMessage::Reject { call_id, from, reason } => {
                self.handle_reject(call_id, from, reason).await
            }
            SignalingMessage::End { call_id, from } => {
                self.handle_end(call_id, from).await
            }
            SignalingMessage::Hold { call_id, from, hold } => {
                self.handle_hold(call_id, from, hold).await
            }
            SignalingMessage::Renegotiate { call_id, from, sdp } => {
                self.handle_renegotiate(call_id, from, sdp).await
            }
            SignalingMessage::Ping { call_id, from } => {
                // Respond with pong (could be implemented)
                debug!(call_id, from = ?from, "Received ping");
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
        let now = chrono::Utc::now().timestamp() as u64;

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

        self.calls.write().await.insert(call_id.clone(), call_info.clone());

        // Emit event for UI
        let _ = self.event_tx.send(SignalingEvent::IncomingCall(call_info));

        Ok(())
    }

    async fn handle_answer(
        &self,
        call_id: String,
        from: Vec<u8>,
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

        Ok(())
    }

    async fn handle_ice_candidate(
        &self,
        call_id: String,
        from: Vec<u8>,
        candidate: IceCandidate,
    ) -> SignalingResult<()> {
        let mut calls = self.calls.write().await;
        if let Some(call) = calls.get_mut(&call_id) {
            call.remote_ice_candidates.push(candidate.clone());

            let _ = self.event_tx.send(SignalingEvent::IceCandidateReceived(
                call_id,
                candidate,
            ));
        }

        Ok(())
    }

    async fn handle_accept(
        &self,
        call_id: String,
        from: Vec<u8>,
    ) -> SignalingResult<()> {
        let mut calls = self.calls.write().await;
        if let Some(call) = calls.get_mut(&call_id) {
            call.state = CallState::Connecting;
            let _ = self.event_tx.send(SignalingEvent::CallStateChanged(
                call_id.clone(),
                CallState::Connecting,
            ));
        }
        Ok(())
    }

    async fn handle_reject(
        &self,
        call_id: String,
        from: Vec<u8>,
        reason: String,
    ) -> SignalingResult<()> {
        let mut calls = self.calls.write().await;
        if let Some(call) = calls.get_mut(&call_id) {
            call.state = CallState::Ended;
            call.ended_at = Some(chrono::Utc::now().timestamp() as u64);

            let _ = self.event_tx.send(SignalingEvent::CallRejected {
                call_id: call_id.clone(),
                reason,
            });
            calls.remove(&call_id);
        }
        Ok(())
    }

    async fn handle_end(
        &self,
        call_id: String,
        from: Vec<u8>,
    ) -> SignalingResult<()> {
        let mut calls = self.calls.write().await;
        if let Some(call) = calls.get_mut(&call_id) {
            call.state = CallState::Ended;
            call.ended_at = Some(chrono::Utc::now().timestamp() as u64);

            let _ = self.event_tx.send(SignalingEvent::CallEnded(call_id.clone()));
            calls.remove(&call_id);
        }
        Ok(())
    }

    async fn handle_hold(
        &self,
        call_id: String,
        from: Vec<u8>,
        hold: bool,
    ) -> SignalingResult<()> {
        let mut calls = self.calls.write().await;
        if let Some(call) = calls.get_mut(&call_id) {
            call.state = if hold { CallState::Holding } else { CallState::Connected };
            let _ = self.event_tx.send(SignalingEvent::CallStateChanged(
                call_id.clone(),
                call.state,
            ));
        }
        Ok(())
    }

    async fn handle_renegotiate(
        &self,
        call_id: String,
        from: Vec<u8>,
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
        Ok(())
    }

    async fn send_signaling_message(&self, peer_id: Vec<u8>, message: SignalingMessage) -> SignalingResult<()> {
        let json = serde_json::to_vec(&message).map_err(Error::Serialization)?;
        // This would be called by the P2PManager to actually send
        // For now, we emit an event that the P2P layer should handle
        debug!(peer = ?peer_id, message = ?message, "Sending signaling message");
        Ok(())
    }

    async fn update_call_state(&self, call_id: &str, state: CallState) {
        let mut calls = self.calls.write().await;
        if let Some(call) = calls.get_mut(call_id) {
            call.state = state;
            let _ = self.event_tx.send(SignalingEvent::CallStateChanged(
                call_id.to_string(),
                state,
            ));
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
        let call_id = manager.initiate_call(
            vec![4, 5, 6],
            CallType::Voice,
            "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\n".to_string(),
            vec![],
        ).await.unwrap();

        let call = manager.get_call(&call_id).await.unwrap();
        assert_eq!(call.state, CallState::Ringing);

        manager.end_call(&call_id).await.unwrap();
        assert!(manager.get_call(&call_id).await.is_none());
    }
}
