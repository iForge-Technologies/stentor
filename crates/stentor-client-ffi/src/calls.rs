//! 1:1 call signaling state machine and RFC 9605 SFrame frame-transform helpers via UniFFI.

use std::sync::{Arc, Mutex};

use stentor_client_core::{
    CallAction, CallId, CallState, CallStateMachine, EndpointId, GlareDecision, resolve_glare,
};
use stentor_crypto::sframe::SframeSession;
use stentor_proto::CallSignalKind;

use crate::error::StentorFfiError;
use crate::identity::{parse_account_id, parse_device_id};
use crate::mls::{FfiMlsSession, parse_conversation_id};

/// Discriminant for [`FfiCallStateMachine`]'s current state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiCallStateKind {
    /// No active or recently ended call.
    Idle,
    /// Outgoing ring sent to peer account devices.
    OutgoingRinging,
    /// Incoming ring awaiting local answer or decline.
    IncomingRinging,
    /// Exchanging encrypted SDP/ICE negotiation payloads.
    Connecting,
    /// Media connection established and active.
    Active,
    /// Terminal state for the most recent call.
    Ended,
}

/// Deterministic outcome when two endpoints ring each other simultaneously.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiGlareDecision {
    /// Local endpoint wins and keeps its outgoing ring.
    KeepLocalOffer,
    /// Remote endpoint wins; local yields to the incoming ring.
    YieldToRemoteOffer,
}

/// Discriminant for [`FfiCallAction`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiCallActionKind {
    /// Transmit an opaque signaling frame over the WebSocket priority lane.
    SendSignal,
    /// Local call state changed.
    NotifyStateChanged,
    /// Start local media capture and peer connection setup.
    StartMedia,
    /// Perform an ICE restart.
    PerformIceRestart,
    /// Tear down local media capture and close the peer connection.
    StopMedia,
}

/// Side effect emitted by [`FfiCallStateMachine`] transitions.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiCallAction {
    /// Action category.
    pub kind: FfiCallActionKind,
    /// Call session UUID string when applicable.
    pub call_id: Option<String>,
    /// Minimal wire signal kind name (e.g. `"ring"`, `"accept"`, `"hangup"`).
    pub signal_kind: Option<String>,
    /// Target recipient account UUID string (for `SendSignal`).
    pub target_account_id: Option<String>,
    /// Optional target device UUID string (for `SendSignal`).
    pub target_device_id: Option<String>,
    /// Opaque encrypted signaling bytes (for `SendSignal`).
    pub ciphertext: Vec<u8>,
    /// New state label (for `NotifyStateChanged`) or end reason (for `StopMedia`).
    pub detail: Option<String>,
}

/// Resolve simultaneous outgoing/incoming rings deterministically using `(account_id, device_id)`.
#[uniffi::export]
pub fn resolve_call_glare(
    local_account_id: String,
    local_device_id: String,
    remote_account_id: String,
    remote_device_id: String,
) -> Result<FfiGlareDecision, StentorFfiError> {
    let local = EndpointId::new(
        parse_account_id(&local_account_id)?,
        parse_device_id(&local_device_id)?,
    );
    let remote = EndpointId::new(
        parse_account_id(&remote_account_id)?,
        parse_device_id(&remote_device_id)?,
    );
    Ok(match resolve_glare(local, remote) {
        GlareDecision::KeepLocalOffer => FfiGlareDecision::KeepLocalOffer,
        GlareDecision::YieldToRemoteOffer => FfiGlareDecision::YieldToRemoteOffer,
    })
}

/// Thread-safe 1:1 call signaling state machine wrapping [`CallStateMachine`].
#[derive(uniffi::Object)]
pub struct FfiCallStateMachine {
    inner: Mutex<CallStateMachine>,
}

#[uniffi::export]
impl FfiCallStateMachine {
    /// Create a new call state machine in `Idle` for `(local_account_id, local_device_id)`.
    #[uniffi::constructor]
    pub fn new(
        local_account_id: String,
        local_device_id: String,
    ) -> Result<Arc<Self>, StentorFfiError> {
        let endpoint = EndpointId::new(
            parse_account_id(&local_account_id)?,
            parse_device_id(&local_device_id)?,
        );
        Ok(Arc::new(Self {
            inner: Mutex::new(CallStateMachine::new(endpoint)),
        }))
    }

    /// Return the current call state discriminant.
    pub fn state_kind(&self) -> Result<FfiCallStateKind, StentorFfiError> {
        let guard = self.lock()?;
        Ok(map_state_kind(guard.state()))
    }

    /// Return the active/ringing/connecting call UUID string, if any.
    pub fn active_call_id(&self) -> Result<Option<String>, StentorFfiError> {
        let guard = self.lock()?;
        Ok(guard.active_call_id().map(|id| id.to_string()))
    }

    /// Return `true` if a new call can be started or accepted.
    pub fn is_idle(&self) -> Result<bool, StentorFfiError> {
        let guard = self.lock()?;
        Ok(guard.is_idle())
    }

    /// Start an outgoing 1:1 call ring to `peer_account_id`.
    pub fn start_outgoing(
        &self,
        call_id: String,
        peer_account_id: String,
        ring_ciphertext: Vec<u8>,
        now_ms: u64,
    ) -> Result<Vec<FfiCallAction>, StentorFfiError> {
        let cid = parse_call_id(&call_id)?;
        let peer_acc = parse_account_id(&peer_account_id)?;
        let mut guard = self.lock()?;
        Ok(map_actions(guard.start_outgoing(
            cid,
            peer_acc,
            ring_ciphertext,
            now_ms,
        )))
    }

    /// Process an incoming `RING` from `(peer_account_id, peer_device_id)`.
    pub fn on_incoming_ring(
        &self,
        call_id: String,
        peer_account_id: String,
        peer_device_id: String,
        now_ms: u64,
    ) -> Result<Vec<FfiCallAction>, StentorFfiError> {
        let cid = parse_call_id(&call_id)?;
        let peer = EndpointId::new(
            parse_account_id(&peer_account_id)?,
            parse_device_id(&peer_device_id)?,
        );
        let mut guard = self.lock()?;
        Ok(map_actions(guard.on_incoming_ring(cid, peer, now_ms)))
    }

    /// Accept the current incoming ring.
    pub fn accept_incoming(&self, now_ms: u64) -> Result<Vec<FfiCallAction>, StentorFfiError> {
        let mut guard = self.lock()?;
        Ok(map_actions(guard.accept_incoming(now_ms)))
    }

    /// Decline the current incoming ring.
    pub fn decline_incoming(&self) -> Result<Vec<FfiCallAction>, StentorFfiError> {
        let mut guard = self.lock()?;
        Ok(map_actions(guard.decline_incoming()))
    }

    /// Handle peer `ACCEPT` pinning the winning callee device and emitting an encrypted `OFFER`.
    pub fn on_peer_accept(
        &self,
        peer_account_id: String,
        peer_device_id: String,
        offer_ciphertext: Vec<u8>,
    ) -> Result<Vec<FfiCallAction>, StentorFfiError> {
        let peer = EndpointId::new(
            parse_account_id(&peer_account_id)?,
            parse_device_id(&peer_device_id)?,
        );
        let mut guard = self.lock()?;
        Ok(map_actions(guard.on_peer_accept(peer, offer_ciphertext)))
    }

    /// Transition from `Connecting` to `Active` once ICE connects.
    pub fn on_ice_connected(&self, now_ms: u64) -> Result<Vec<FfiCallAction>, StentorFfiError> {
        let mut guard = self.lock()?;
        Ok(map_actions(guard.on_ice_connected(now_ms)))
    }

    /// End the current ringing, connecting, or active call locally.
    pub fn hangup(&self) -> Result<Vec<FfiCallAction>, StentorFfiError> {
        let mut guard = self.lock()?;
        Ok(map_actions(guard.hangup()))
    }

    /// Handle a remote `HANGUP` signal for `call_id`.
    pub fn on_peer_hangup(&self, call_id: String) -> Result<Vec<FfiCallAction>, StentorFfiError> {
        let cid = parse_call_id(&call_id)?;
        let mut guard = self.lock()?;
        Ok(map_actions(guard.on_peer_hangup(cid)))
    }

    /// Handle a remote `DECLINE` signal for `call_id`.
    pub fn on_peer_decline(&self, call_id: String) -> Result<Vec<FfiCallAction>, StentorFfiError> {
        let cid = parse_call_id(&call_id)?;
        let mut guard = self.lock()?;
        Ok(map_actions(guard.on_peer_decline(cid)))
    }

    /// Reset from `Ended` back to `Idle`.
    pub fn reset(&self) -> Result<Vec<FfiCallAction>, StentorFfiError> {
        let mut guard = self.lock()?;
        Ok(map_actions(guard.reset()))
    }
}

impl FfiCallStateMachine {
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, CallStateMachine>, StentorFfiError> {
        self.inner
            .lock()
            .map_err(|_| StentorFfiError::InternalState("call fsm mutex poisoned".into()))
    }
}

/// Thread-safe RFC 9605 SFrame key/frame transform helper for native Android/iOS WebRTC pipelines.
#[derive(uniffi::Object)]
pub struct FfiSframeKey {
    inner: Mutex<SframeSession>,
}

#[uniffi::export]
impl FfiSframeKey {
    /// Construct an SFrame session from a raw 32-byte MLS exporter secret.
    #[uniffi::constructor]
    pub fn from_exporter_secret(
        local_sender_id: u64,
        epoch: u64,
        exporter_secret: Vec<u8>,
        grace_window_ms: u64,
    ) -> Result<Arc<Self>, StentorFfiError> {
        let inner = SframeSession::new(local_sender_id, epoch, &exporter_secret, grace_window_ms)
            .map_err(|e| StentorFfiError::Sframe(e.to_string()))?;
        Ok(Arc::new(Self {
            inner: Mutex::new(inner),
        }))
    }

    /// Derive an SFrame session directly from the current epoch of an [`FfiMlsSession`] group.
    #[uniffi::constructor]
    pub fn from_mls_group(
        mls_session: Arc<FfiMlsSession>,
        group_id: String,
        local_sender_id: u64,
        grace_window_ms: u64,
    ) -> Result<Arc<Self>, StentorFfiError> {
        let conv = parse_conversation_id(&group_id)?;
        let guard = mls_session.lock()?;
        let inner = SframeSession::from_mls_group(&guard, conv, local_sender_id, grace_window_ms)
            .map_err(|e| StentorFfiError::Sframe(e.to_string()))?;
        Ok(Arc::new(Self {
            inner: Mutex::new(inner),
        }))
    }

    /// Return the currently active MLS epoch (`0` if zeroized).
    pub fn current_epoch(&self) -> Result<u64, StentorFfiError> {
        let guard = self.lock()?;
        Ok(guard.current_epoch())
    }

    /// Register a remote sender ID so decryption keys are derived across epochs.
    pub fn register_remote_sender(&self, sender_id: u64) -> Result<(), StentorFfiError> {
        let mut guard = self.lock()?;
        guard
            .register_remote_sender(sender_id)
            .map_err(|e| StentorFfiError::Sframe(e.to_string()))
    }

    /// Rotate to `new_epoch` with a fresh 32-byte MLS exporter secret.
    pub fn rotate_epoch(
        &self,
        new_epoch: u64,
        exporter_secret: Vec<u8>,
        now_ms: u64,
    ) -> Result<(), StentorFfiError> {
        let mut guard = self.lock()?;
        guard
            .rotate_epoch(new_epoch, &exporter_secret, now_ms)
            .map_err(|e| StentorFfiError::Sframe(e.to_string()))
    }

    /// Encrypt an encoded audio/video media frame payload into RFC 9605 SFrame ciphertext.
    pub fn encrypt_frame(&self, plaintext: Vec<u8>) -> Result<Vec<u8>, StentorFfiError> {
        let mut guard = self.lock()?;
        guard
            .encrypt_frame(&plaintext)
            .map_err(|e| StentorFfiError::Sframe(e.to_string()))
    }

    /// Decrypt and replay-validate an RFC 9605 SFrame ciphertext at `now_ms`.
    pub fn decrypt_frame(
        &self,
        ciphertext: Vec<u8>,
        now_ms: u64,
    ) -> Result<Vec<u8>, StentorFfiError> {
        let mut guard = self.lock()?;
        guard
            .decrypt_frame(&ciphertext, now_ms)
            .map_err(|e| StentorFfiError::Sframe(e.to_string()))
    }

    /// Immediately evict `removed_sender_id` from all retained epochs and rekey to `new_epoch`.
    pub fn remove_sender_and_rekey(
        &self,
        removed_sender_id: u64,
        new_epoch: u64,
        exporter_secret: Vec<u8>,
        now_ms: u64,
    ) -> Result<(), StentorFfiError> {
        let mut guard = self.lock()?;
        guard
            .remove_sender_and_rekey(removed_sender_id, new_epoch, &exporter_secret, now_ms)
            .map_err(|e| StentorFfiError::Sframe(e.to_string()))
    }

    /// Evict and zeroize any grace-window epoch keys expired before `now_ms`.
    pub fn evict_expired_keys(&self, now_ms: u64) -> Result<u32, StentorFfiError> {
        let mut guard = self.lock()?;
        Ok(guard.evict_expired_keys(now_ms) as u32)
    }

    /// Zeroize and drop all key material held by this handle.
    pub fn zeroize(&self) -> Result<(), StentorFfiError> {
        let mut guard = self.lock()?;
        guard.zeroize();
        Ok(())
    }
}

impl FfiSframeKey {
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, SframeSession>, StentorFfiError> {
        self.inner
            .lock()
            .map_err(|_| StentorFfiError::InternalState("sframe mutex poisoned".into()))
    }
}

fn parse_call_id(raw: &str) -> Result<CallId, StentorFfiError> {
    CallId::parse_str(raw).map_err(|e| StentorFfiError::InvalidArgument(format!("call_id: {e}")))
}

fn map_state_kind(state: &CallState) -> FfiCallStateKind {
    match state {
        CallState::Idle => FfiCallStateKind::Idle,
        CallState::OutgoingRinging { .. } => FfiCallStateKind::OutgoingRinging,
        CallState::IncomingRinging { .. } => FfiCallStateKind::IncomingRinging,
        CallState::Connecting { .. } => FfiCallStateKind::Connecting,
        CallState::Active { .. } => FfiCallStateKind::Active,
        CallState::Ended { .. } => FfiCallStateKind::Ended,
    }
}

fn signal_kind_name(kind: CallSignalKind) -> &'static str {
    match kind {
        CallSignalKind::Ring => "ring",
        CallSignalKind::Accept => "accept",
        CallSignalKind::Decline => "decline",
        CallSignalKind::Busy => "busy",
        CallSignalKind::Hangup => "hangup",
        CallSignalKind::AnsweredElsewhere => "answered_elsewhere",
        CallSignalKind::Offer => "offer",
        CallSignalKind::Answer => "answer",
        CallSignalKind::IceCandidate => "ice_candidate",
        CallSignalKind::IceRestart => "ice_restart",
        _ => "unknown",
    }
}

fn map_actions(actions: Vec<CallAction>) -> Vec<FfiCallAction> {
    actions
        .into_iter()
        .map(|action| match action {
            CallAction::SendSignal {
                kind,
                call_id,
                target_account,
                target_device,
                ciphertext,
            } => FfiCallAction {
                kind: FfiCallActionKind::SendSignal,
                call_id: Some(call_id.to_string()),
                signal_kind: Some(signal_kind_name(kind).to_string()),
                target_account_id: Some(target_account.to_string()),
                target_device_id: target_device.map(|d| d.to_string()),
                ciphertext,
                detail: None,
            },
            CallAction::NotifyStateChanged(state) => FfiCallAction {
                kind: FfiCallActionKind::NotifyStateChanged,
                call_id: None,
                signal_kind: None,
                target_account_id: None,
                target_device_id: None,
                ciphertext: Vec::new(),
                detail: Some(format!("{:?}", map_state_kind(&state))),
            },
            CallAction::StartMedia {
                call_id,
                peer_endpoint,
                is_caller,
            } => FfiCallAction {
                kind: FfiCallActionKind::StartMedia,
                call_id: Some(call_id.to_string()),
                signal_kind: None,
                target_account_id: Some(peer_endpoint.account_id.to_string()),
                target_device_id: Some(peer_endpoint.device_id.to_string()),
                ciphertext: Vec::new(),
                detail: Some(if is_caller { "caller" } else { "callee" }.to_string()),
            },
            CallAction::PerformIceRestart {
                call_id,
                peer_endpoint,
                ice_restart_count,
            } => FfiCallAction {
                kind: FfiCallActionKind::PerformIceRestart,
                call_id: Some(call_id.to_string()),
                signal_kind: None,
                target_account_id: Some(peer_endpoint.account_id.to_string()),
                target_device_id: Some(peer_endpoint.device_id.to_string()),
                ciphertext: Vec::new(),
                detail: Some(ice_restart_count.to_string()),
            },
            CallAction::StopMedia { call_id, reason } => FfiCallAction {
                kind: FfiCallActionKind::StopMedia,
                call_id: Some(call_id.to_string()),
                signal_kind: None,
                target_account_id: None,
                target_device_id: None,
                ciphertext: Vec::new(),
                detail: Some(format!("{reason:?}")),
            },
        })
        .collect()
}
