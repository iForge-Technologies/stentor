//! Shared 1:1 call signaling state machine, glare resolution, and push wake-up ports.
//!
//! All SDP offers/answers, ICE candidates, and DTLS fingerprints travel strictly inside
//! opaque `ciphertext` payloads so the signaling server remains blind to media negotiation.

use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use stentor_core::push::PushFuture;
pub use stentor_core::push::{
    CallWakeNotifier, NoopPushProvider, PushError, PushKind, PushOutcome, PushPayload,
    PushProvider, PushTarget,
};
pub use stentor_core::{AccountId, CallId, DeviceId};
pub use stentor_proto::{CallSignal, CallSignalKind};

/// Unique signaling endpoint combining an account and a specific device.
///
/// Ordering is lexicographic over `(account_id, device_id)`, matching the
/// deterministic glare tie-breaker used by [`resolve_glare`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EndpointId {
    /// Owning account identifier.
    pub account_id: AccountId,
    /// Specific client device identifier.
    pub device_id: DeviceId,
}

impl EndpointId {
    /// Construct a new [`EndpointId`] from an account and device pair.
    #[must_use]
    pub const fn new(account_id: AccountId, device_id: DeviceId) -> Self {
        Self {
            account_id,
            device_id,
        }
    }
}

/// Reason a 1:1 call transitioned to [`CallState::Ended`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndReason {
    /// Local or remote participant hung up.
    Hangup,
    /// Callee explicitly declined the incoming ring.
    Declined,
    /// Callee was busy on another call (or won a glare tie-break).
    Busy,
    /// Another device belonging to the same callee account accepted the call.
    AnsweredElsewhere,
    /// No answer arrived within the configured ring timeout window.
    RingTimeout,
    /// Local outgoing call yielded to a simultaneous incoming call under glare resolution.
    GlareLost,
    /// Unrecoverable signaling or media error.
    Error,
}

/// Deterministic outcome when two endpoints ring each other simultaneously (glare).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GlareDecision {
    /// Local endpoint wins the tie-break and keeps its outgoing call.
    KeepLocalOffer,
    /// Remote endpoint wins the tie-break; local yields to the incoming call.
    YieldToRemoteOffer,
}

/// Resolve simultaneous outgoing/incoming rings deterministically.
///
/// The endpoint with the smaller lexicographic `(account_id, device_id)` wins
/// (`KeepLocalOffer`), and the larger yields (`YieldToRemoteOffer`).
#[must_use]
pub fn resolve_glare(local: EndpointId, remote: EndpointId) -> GlareDecision {
    if local <= remote {
        GlareDecision::KeepLocalOffer
    } else {
        GlareDecision::YieldToRemoteOffer
    }
}

/// Current state of a single 1:1 call on a client device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallState {
    /// No active or recently ended call.
    Idle,
    /// Outgoing ring fanned out to all devices of `peer_account`.
    OutgoingRinging {
        /// Unique call session identifier.
        call_id: CallId,
        /// Target callee account (specific device is pinned only after `Accept`).
        peer_account: AccountId,
        /// Local monotonic/wall timestamp when the ring started, in milliseconds.
        started_at_ms: u64,
    },
    /// Incoming ring received from a specific remote device.
    IncomingRinging {
        /// Unique call session identifier.
        call_id: CallId,
        /// Calling remote account and device.
        peer_endpoint: EndpointId,
        /// Local timestamp when the incoming ring was received, in milliseconds.
        started_at_ms: u64,
    },
    /// Callee accepted; exchanging encrypted SDP offer/answer and ICE candidates.
    Connecting {
        /// Unique call session identifier.
        call_id: CallId,
        /// Pinned remote account and device.
        peer_endpoint: EndpointId,
        /// `true` if the local device initiated the call.
        is_caller: bool,
        /// Number of ICE restarts triggered during this call so far.
        ice_restart_count: u32,
    },
    /// Media connection established and active.
    Active {
        /// Unique call session identifier.
        call_id: CallId,
        /// Pinned remote account and device.
        peer_endpoint: EndpointId,
        /// Whether the local microphone track is muted.
        muted: bool,
        /// Whether the local camera track is enabled.
        video_enabled: bool,
        /// Local timestamp when ICE connected, in milliseconds.
        connected_at_ms: u64,
        /// Number of ICE restarts triggered during this call so far.
        ice_restart_count: u32,
    },
    /// Terminal state for the most recent call.
    Ended {
        /// Identifier of the ended call session.
        call_id: CallId,
        /// Reason the call ended.
        reason: EndReason,
    },
}

/// Side effect emitted by [`CallStateMachine`] transitions for the host runtime to execute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallAction {
    /// Transmit a signaling frame over the WebSocket priority lane.
    SendSignal {
        /// Minimal routing tag inspected by the server.
        kind: CallSignalKind,
        /// Call session identifier.
        call_id: CallId,
        /// Target recipient account identifier.
        target_account: AccountId,
        /// Optional pinned target device (`None` fans out to all devices of `target_account`).
        target_device: Option<DeviceId>,
        /// Opaque end-to-end encrypted signaling payload (SDP/ICE/DTLS/capabilities).
        ciphertext: Vec<u8>,
    },
    /// Notify observers that the state machine transitioned to a new [`CallState`].
    NotifyStateChanged(CallState),
    /// Start local media capture and initialize the peer connection.
    StartMedia {
        /// Call session identifier.
        call_id: CallId,
        /// Pinned remote endpoint.
        peer_endpoint: EndpointId,
        /// `true` if this endpoint sends the SDP offer.
        is_caller: bool,
    },
    /// Trigger an ICE restart on the existing peer connection.
    PerformIceRestart {
        /// Call session identifier.
        call_id: CallId,
        /// Pinned remote endpoint.
        peer_endpoint: EndpointId,
        /// Updated ICE restart count for this call.
        ice_restart_count: u32,
    },
    /// Tear down local media capture and close the peer connection.
    StopMedia {
        /// Call session identifier.
        call_id: CallId,
        /// Reason media is being stopped.
        reason: EndReason,
    },
}

impl CallAction {
    /// Convert a [`CallAction::SendSignal`] into its protobuf wire representation.
    ///
    /// Returns `None` for non-signaling actions.
    #[must_use]
    pub fn into_proto_signal(self) -> Option<CallSignal> {
        match self {
            Self::SendSignal {
                kind,
                call_id,
                target_account,
                target_device,
                ciphertext,
            } => Some(CallSignal {
                call_id: bytes::Bytes::copy_from_slice(call_id.as_bytes()),
                target_device: target_device.map_or_else(bytes::Bytes::new, |d| {
                    bytes::Bytes::copy_from_slice(d.as_bytes())
                }),
                ciphertext: bytes::Bytes::from(ciphertext),
                kind: kind as i32,
                target_account: bytes::Bytes::copy_from_slice(target_account.as_bytes()),
            }),
            Self::NotifyStateChanged(_)
            | Self::StartMedia { .. }
            | Self::PerformIceRestart { .. }
            | Self::StopMedia { .. } => None,
        }
    }
}

/// Deterministic, I/O-free state machine for 1:1 call signaling.
#[derive(Debug, Clone)]
pub struct CallStateMachine {
    local_endpoint: EndpointId,
    state: CallState,
    last_transition_ms: u64,
    answer_received: bool,
    pending_muted: bool,
    pending_video_enabled: bool,
}

impl CallStateMachine {
    /// Create a new [`CallStateMachine`] in [`CallState::Idle`] for `local_endpoint`.
    #[must_use]
    pub fn new(local_endpoint: EndpointId) -> Self {
        Self {
            local_endpoint,
            state: CallState::Idle,
            last_transition_ms: 0,
            answer_received: false,
            pending_muted: false,
            pending_video_enabled: false,
        }
    }

    /// Return the local account and device endpoint identity.
    #[must_use]
    pub const fn local_endpoint(&self) -> EndpointId {
        self.local_endpoint
    }

    /// Return the current call state.
    #[must_use]
    pub const fn state(&self) -> &CallState {
        &self.state
    }

    /// Return the identifier of the active/ringing/connecting call, if any.
    #[must_use]
    pub const fn active_call_id(&self) -> Option<CallId> {
        match self.state {
            CallState::OutgoingRinging { call_id, .. }
            | CallState::IncomingRinging { call_id, .. }
            | CallState::Connecting { call_id, .. }
            | CallState::Active { call_id, .. } => Some(call_id),
            CallState::Idle | CallState::Ended { .. } => None,
        }
    }

    /// Return whether the machine can start or accept a new call.
    #[must_use]
    pub const fn is_idle(&self) -> bool {
        matches!(self.state, CallState::Idle | CallState::Ended { .. })
    }

    /// Return whether a remote SDP answer has been observed for the current call.
    #[must_use]
    pub const fn answer_received(&self) -> bool {
        self.answer_received
    }

    /// Reset from [`CallState::Ended`] back to [`CallState::Idle`].
    pub fn reset(&mut self) -> Vec<CallAction> {
        if matches!(self.state, CallState::Ended { .. }) {
            self.state = CallState::Idle;
            self.answer_received = false;
            self.pending_muted = false;
            self.pending_video_enabled = false;
            return vec![CallAction::NotifyStateChanged(self.state.clone())];
        }
        Vec::new()
    }

    /// Initiate an outgoing two-stage 1:1 call ring to all devices of `peer_account`.
    pub fn start_outgoing(
        &mut self,
        call_id: CallId,
        peer_account: AccountId,
        ring_ciphertext: Vec<u8>,
        now_ms: u64,
    ) -> Vec<CallAction> {
        if !self.is_idle() {
            return Vec::new();
        }
        self.answer_received = false;
        self.pending_muted = false;
        self.pending_video_enabled = false;
        self.last_transition_ms = now_ms;
        self.state = CallState::OutgoingRinging {
            call_id,
            peer_account,
            started_at_ms: now_ms,
        };
        vec![
            CallAction::SendSignal {
                kind: CallSignalKind::Ring,
                call_id,
                target_account: peer_account,
                target_device: None,
                ciphertext: ring_ciphertext,
            },
            CallAction::NotifyStateChanged(self.state.clone()),
        ]
    }

    /// Handle an incoming `RING` signal from `peer_endpoint`.
    ///
    /// Automatically replies with `Busy` when already engaged with another call or
    /// account, and resolves simultaneous calls with the same account via [`resolve_glare`].
    pub fn on_incoming_ring(
        &mut self,
        call_id: CallId,
        peer_endpoint: EndpointId,
        now_ms: u64,
    ) -> Vec<CallAction> {
        match self.state {
            CallState::Idle | CallState::Ended { .. } => {
                self.answer_received = false;
                self.pending_muted = false;
                self.pending_video_enabled = false;
                self.last_transition_ms = now_ms;
                self.state = CallState::IncomingRinging {
                    call_id,
                    peer_endpoint,
                    started_at_ms: now_ms,
                };
                vec![CallAction::NotifyStateChanged(self.state.clone())]
            }
            CallState::OutgoingRinging {
                call_id: local_call_id,
                peer_account,
                ..
            } if peer_account == peer_endpoint.account_id => {
                match resolve_glare(self.local_endpoint, peer_endpoint) {
                    GlareDecision::KeepLocalOffer => vec![CallAction::SendSignal {
                        kind: CallSignalKind::Busy,
                        call_id,
                        target_account: peer_endpoint.account_id,
                        target_device: Some(peer_endpoint.device_id),
                        ciphertext: Vec::new(),
                    }],
                    GlareDecision::YieldToRemoteOffer => {
                        let ended_state = CallState::Ended {
                            call_id: local_call_id,
                            reason: EndReason::GlareLost,
                        };
                        self.answer_received = false;
                        self.pending_muted = false;
                        self.pending_video_enabled = false;
                        self.last_transition_ms = now_ms;
                        self.state = CallState::IncomingRinging {
                            call_id,
                            peer_endpoint,
                            started_at_ms: now_ms,
                        };
                        vec![
                            CallAction::SendSignal {
                                kind: CallSignalKind::Hangup,
                                call_id: local_call_id,
                                target_account: peer_account,
                                target_device: None,
                                ciphertext: Vec::new(),
                            },
                            CallAction::StopMedia {
                                call_id: local_call_id,
                                reason: EndReason::GlareLost,
                            },
                            CallAction::NotifyStateChanged(ended_state),
                            CallAction::NotifyStateChanged(self.state.clone()),
                        ]
                    }
                }
            }
            CallState::OutgoingRinging { .. }
            | CallState::IncomingRinging { .. }
            | CallState::Connecting { .. }
            | CallState::Active { .. } => vec![CallAction::SendSignal {
                kind: CallSignalKind::Busy,
                call_id,
                target_account: peer_endpoint.account_id,
                target_device: Some(peer_endpoint.device_id),
                ciphertext: Vec::new(),
            }],
        }
    }

    /// Accept the current incoming ring, pinning the remote caller device.
    pub fn accept_incoming(&mut self, now_ms: u64) -> Vec<CallAction> {
        let CallState::IncomingRinging {
            call_id,
            peer_endpoint,
            ..
        } = self.state
        else {
            return Vec::new();
        };

        self.answer_received = false;
        self.last_transition_ms = now_ms;
        self.state = CallState::Connecting {
            call_id,
            peer_endpoint,
            is_caller: false,
            ice_restart_count: 0,
        };
        vec![
            CallAction::SendSignal {
                kind: CallSignalKind::Accept,
                call_id,
                target_account: peer_endpoint.account_id,
                target_device: Some(peer_endpoint.device_id),
                ciphertext: Vec::new(),
            },
            CallAction::StartMedia {
                call_id,
                peer_endpoint,
                is_caller: false,
            },
            CallAction::NotifyStateChanged(self.state.clone()),
        ]
    }

    /// Decline the current incoming ring.
    pub fn decline_incoming(&mut self) -> Vec<CallAction> {
        let CallState::IncomingRinging {
            call_id,
            peer_endpoint,
            ..
        } = self.state
        else {
            return Vec::new();
        };

        self.state = CallState::Ended {
            call_id,
            reason: EndReason::Declined,
        };
        vec![
            CallAction::SendSignal {
                kind: CallSignalKind::Decline,
                call_id,
                target_account: peer_endpoint.account_id,
                target_device: Some(peer_endpoint.device_id),
                ciphertext: Vec::new(),
            },
            CallAction::StopMedia {
                call_id,
                reason: EndReason::Declined,
            },
            CallAction::NotifyStateChanged(self.state.clone()),
        ]
    }

    /// End the current ringing, connecting, or active call locally.
    pub fn hangup(&mut self) -> Vec<CallAction> {
        let (call_id, target_account, target_device) = match self.state {
            CallState::OutgoingRinging {
                call_id,
                peer_account,
                ..
            } => (call_id, peer_account, None),
            CallState::IncomingRinging {
                call_id,
                peer_endpoint,
                ..
            }
            | CallState::Connecting {
                call_id,
                peer_endpoint,
                ..
            }
            | CallState::Active {
                call_id,
                peer_endpoint,
                ..
            } => (
                call_id,
                peer_endpoint.account_id,
                Some(peer_endpoint.device_id),
            ),
            CallState::Idle | CallState::Ended { .. } => return Vec::new(),
        };

        self.answer_received = false;
        self.state = CallState::Ended {
            call_id,
            reason: EndReason::Hangup,
        };
        vec![
            CallAction::SendSignal {
                kind: CallSignalKind::Hangup,
                call_id,
                target_account,
                target_device,
                ciphertext: Vec::new(),
            },
            CallAction::StopMedia {
                call_id,
                reason: EndReason::Hangup,
            },
            CallAction::NotifyStateChanged(self.state.clone()),
        ]
    }

    /// Advance ring timeout timers based on `now_ms`.
    pub fn tick(&mut self, now_ms: u64, ring_timeout_ms: u64) -> Vec<CallAction> {
        match self.state {
            CallState::OutgoingRinging {
                call_id,
                peer_account,
                started_at_ms,
            } if now_ms.saturating_sub(started_at_ms) >= ring_timeout_ms => {
                self.last_transition_ms = now_ms;
                self.state = CallState::Ended {
                    call_id,
                    reason: EndReason::RingTimeout,
                };
                vec![
                    CallAction::SendSignal {
                        kind: CallSignalKind::Hangup,
                        call_id,
                        target_account: peer_account,
                        target_device: None,
                        ciphertext: Vec::new(),
                    },
                    CallAction::StopMedia {
                        call_id,
                        reason: EndReason::RingTimeout,
                    },
                    CallAction::NotifyStateChanged(self.state.clone()),
                ]
            }
            CallState::IncomingRinging {
                call_id,
                started_at_ms,
                ..
            } if now_ms.saturating_sub(started_at_ms) >= ring_timeout_ms => {
                self.last_transition_ms = now_ms;
                self.state = CallState::Ended {
                    call_id,
                    reason: EndReason::RingTimeout,
                };
                vec![
                    CallAction::StopMedia {
                        call_id,
                        reason: EndReason::RingTimeout,
                    },
                    CallAction::NotifyStateChanged(self.state.clone()),
                ]
            }
            _ => Vec::new(),
        }
    }

    /// Handle the winning callee device's `ACCEPT`, pinning it and sending the encrypted `OFFER`.
    pub fn on_peer_accept(
        &mut self,
        peer_endpoint: EndpointId,
        offer_ciphertext: Vec<u8>,
    ) -> Vec<CallAction> {
        let CallState::OutgoingRinging {
            call_id,
            peer_account,
            ..
        } = self.state
        else {
            return Vec::new();
        };
        if peer_endpoint.account_id != peer_account {
            return Vec::new();
        }

        self.answer_received = false;
        self.state = CallState::Connecting {
            call_id,
            peer_endpoint,
            is_caller: true,
            ice_restart_count: 0,
        };
        vec![
            CallAction::SendSignal {
                kind: CallSignalKind::Offer,
                call_id,
                target_account: peer_endpoint.account_id,
                target_device: Some(peer_endpoint.device_id),
                ciphertext: offer_ciphertext,
            },
            CallAction::StartMedia {
                call_id,
                peer_endpoint,
                is_caller: true,
            },
            CallAction::NotifyStateChanged(self.state.clone()),
        ]
    }

    /// Handle `ANSWERED_ELSEWHERE` when a sibling device of the same account accepted the call.
    pub fn on_answered_elsewhere(&mut self, call_id: CallId) -> Vec<CallAction> {
        let CallState::IncomingRinging {
            call_id: current, ..
        } = self.state
        else {
            return Vec::new();
        };
        if current != call_id {
            return Vec::new();
        }

        self.state = CallState::Ended {
            call_id,
            reason: EndReason::AnsweredElsewhere,
        };
        vec![
            CallAction::StopMedia {
                call_id,
                reason: EndReason::AnsweredElsewhere,
            },
            CallAction::NotifyStateChanged(self.state.clone()),
        ]
    }

    /// Handle an encrypted `OFFER` (initial or ICE restart) from the pinned peer endpoint.
    pub fn on_offer(
        &mut self,
        peer_endpoint: EndpointId,
        answer_ciphertext: Vec<u8>,
    ) -> Vec<CallAction> {
        let (call_id, expected_peer) = match self.state {
            CallState::Connecting {
                call_id,
                peer_endpoint: ep,
                ..
            }
            | CallState::Active {
                call_id,
                peer_endpoint: ep,
                ..
            } => (call_id, ep),
            _ => return Vec::new(),
        };
        if expected_peer != peer_endpoint {
            return Vec::new();
        }

        vec![CallAction::SendSignal {
            kind: CallSignalKind::Answer,
            call_id,
            target_account: peer_endpoint.account_id,
            target_device: Some(peer_endpoint.device_id),
            ciphertext: answer_ciphertext,
        }]
    }

    /// Record receipt of the remote encrypted `ANSWER`.
    ///
    /// The call stays in [`CallState::Connecting`] until [`Self::on_ice_connected`] fires.
    pub fn on_answer(&mut self, peer_endpoint: EndpointId) -> Vec<CallAction> {
        let expected_peer = match self.state {
            CallState::Connecting {
                peer_endpoint: ep, ..
            }
            | CallState::Active {
                peer_endpoint: ep, ..
            } => ep,
            _ => return Vec::new(),
        };
        if expected_peer == peer_endpoint {
            self.answer_received = true;
        }
        Vec::new()
    }

    /// Transition from [`CallState::Connecting`] to [`CallState::Active`] once ICE connects.
    pub fn on_ice_connected(&mut self, now_ms: u64) -> Vec<CallAction> {
        let CallState::Connecting {
            call_id,
            peer_endpoint,
            ice_restart_count,
            ..
        } = self.state
        else {
            return Vec::new();
        };

        self.last_transition_ms = now_ms;
        self.state = CallState::Active {
            call_id,
            peer_endpoint,
            muted: self.pending_muted,
            video_enabled: self.pending_video_enabled,
            connected_at_ms: now_ms,
            ice_restart_count,
        };
        vec![CallAction::NotifyStateChanged(self.state.clone())]
    }

    /// Emit an encrypted trickle ICE candidate signal to the pinned peer endpoint.
    pub fn on_ice_candidate(
        &mut self,
        peer_endpoint: EndpointId,
        candidate_ciphertext: Vec<u8>,
    ) -> Vec<CallAction> {
        let (call_id, expected_peer) = match self.state {
            CallState::Connecting {
                call_id,
                peer_endpoint: ep,
                ..
            }
            | CallState::Active {
                call_id,
                peer_endpoint: ep,
                ..
            } => (call_id, ep),
            _ => return Vec::new(),
        };
        if expected_peer != peer_endpoint {
            return Vec::new();
        }

        vec![CallAction::SendSignal {
            kind: CallSignalKind::IceCandidate,
            call_id,
            target_account: peer_endpoint.account_id,
            target_device: Some(peer_endpoint.device_id),
            ciphertext: candidate_ciphertext,
        }]
    }

    /// Trigger an ICE restart on the current connecting or active call.
    pub fn trigger_ice_restart(&mut self, offer_ciphertext: Vec<u8>) -> Vec<CallAction> {
        let (call_id, peer_endpoint, ice_restart_count) = match &mut self.state {
            CallState::Connecting {
                call_id,
                peer_endpoint,
                ice_restart_count,
                ..
            }
            | CallState::Active {
                call_id,
                peer_endpoint,
                ice_restart_count,
                ..
            } => {
                *ice_restart_count = ice_restart_count.saturating_add(1);
                (*call_id, *peer_endpoint, *ice_restart_count)
            }
            _ => return Vec::new(),
        };

        vec![
            CallAction::PerformIceRestart {
                call_id,
                peer_endpoint,
                ice_restart_count,
            },
            CallAction::SendSignal {
                kind: CallSignalKind::IceRestart,
                call_id,
                target_account: peer_endpoint.account_id,
                target_device: Some(peer_endpoint.device_id),
                ciphertext: offer_ciphertext,
            },
            CallAction::NotifyStateChanged(self.state.clone()),
        ]
    }

    /// Handle a remote `HANGUP` signal for `call_id`.
    pub fn on_peer_hangup(&mut self, call_id: CallId) -> Vec<CallAction> {
        self.end_active_if_matches(call_id, EndReason::Hangup)
    }

    /// Handle a remote `DECLINE` signal for `call_id`.
    pub fn on_peer_decline(&mut self, call_id: CallId) -> Vec<CallAction> {
        if matches!(
            self.state,
            CallState::OutgoingRinging { call_id: current, .. } if current == call_id
        ) {
            return self.end_active_if_matches(call_id, EndReason::Declined);
        }
        Vec::new()
    }

    /// Handle a remote `BUSY` signal for `call_id`.
    pub fn on_peer_busy(&mut self, call_id: CallId) -> Vec<CallAction> {
        if matches!(
            self.state,
            CallState::OutgoingRinging { call_id: current, .. } if current == call_id
        ) {
            return self.end_active_if_matches(call_id, EndReason::Busy);
        }
        Vec::new()
    }

    /// Update the local microphone mute state.
    pub fn set_muted(&mut self, muted: bool) -> Vec<CallAction> {
        match &mut self.state {
            CallState::Active { muted: current, .. } if *current != muted => {
                *current = muted;
                self.pending_muted = muted;
                vec![CallAction::NotifyStateChanged(self.state.clone())]
            }
            CallState::Connecting { .. } => {
                self.pending_muted = muted;
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    /// Update the local video camera enabled state.
    pub fn set_video_enabled(&mut self, enabled: bool) -> Vec<CallAction> {
        match &mut self.state {
            CallState::Active {
                video_enabled: current,
                ..
            } if *current != enabled => {
                *current = enabled;
                self.pending_video_enabled = enabled;
                vec![CallAction::NotifyStateChanged(self.state.clone())]
            }
            CallState::Connecting { .. } => {
                self.pending_video_enabled = enabled;
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn end_active_if_matches(&mut self, call_id: CallId, reason: EndReason) -> Vec<CallAction> {
        if self.active_call_id() != Some(call_id) {
            return Vec::new();
        }
        self.answer_received = false;
        self.state = CallState::Ended { call_id, reason };
        vec![
            CallAction::StopMedia { call_id, reason },
            CallAction::NotifyStateChanged(self.state.clone()),
        ]
    }
}

/// Content-free call wake-up notification captured by [`InProcessCallWakeNotifier`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallWakeEvent {
    /// Incoming call ring wake-up dispatched to one or more devices.
    Ring {
        /// Callee account identifier.
        account_id: AccountId,
        /// Target callee devices.
        devices: Vec<DeviceId>,
        /// Call session identifier.
        call_id: CallId,
        /// Requested TTL in seconds.
        expires_in_secs: u32,
    },
    /// Call ring cancellation wake-up dispatched to sibling/ringing devices.
    Cancel {
        /// Callee account identifier.
        account_id: AccountId,
        /// Devices whose ring should be cancelled.
        devices: Vec<DeviceId>,
        /// Call session identifier.
        call_id: CallId,
    },
}

/// In-process [`CallWakeNotifier`] recording ring and cancel wake-ups for tests
/// and desktop/daemon routing without external push services.
#[derive(Debug, Default)]
pub struct InProcessCallWakeNotifier {
    events: Mutex<Vec<CallWakeEvent>>,
}

impl InProcessCallWakeNotifier {
    /// Create an empty [`InProcessCallWakeNotifier`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Return a cloned snapshot of all recorded wake-up events.
    #[must_use]
    pub fn events(&self) -> Vec<CallWakeEvent> {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Drain and return all recorded wake-up events.
    #[must_use]
    pub fn drain_events(&self) -> Vec<CallWakeEvent> {
        let mut guard = self
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::take(&mut *guard)
    }

    /// Clear all recorded wake-up events.
    pub fn clear(&self) {
        self.events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }
}

impl CallWakeNotifier for InProcessCallWakeNotifier {
    fn notify_call_ring<'a>(
        &'a self,
        account_id: AccountId,
        devices: &'a [DeviceId],
        call_id: CallId,
        expires_in_secs: u32,
    ) -> PushFuture<'a, Result<usize, PushError>> {
        let count = devices.len();
        let result = match self.events.lock() {
            Ok(mut guard) => {
                guard.push(CallWakeEvent::Ring {
                    account_id,
                    devices: devices.to_vec(),
                    call_id,
                    expires_in_secs,
                });
                Ok(count)
            }
            Err(_) => Err(PushError::Transport(
                "in-process wake notifier lock poisoned".into(),
            )),
        };
        Box::pin(std::future::ready(result))
    }

    fn notify_call_cancel<'a>(
        &'a self,
        account_id: AccountId,
        devices: &'a [DeviceId],
        call_id: CallId,
    ) -> PushFuture<'a, Result<usize, PushError>> {
        let count = devices.len();
        let result = match self.events.lock() {
            Ok(mut guard) => {
                guard.push(CallWakeEvent::Cancel {
                    account_id,
                    devices: devices.to_vec(),
                    call_id,
                });
                Ok(count)
            }
            Err(_) => Err(PushError::Transport(
                "in-process wake notifier lock poisoned".into(),
            )),
        };
        Box::pin(std::future::ready(result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::{Context, Poll, Waker};

    fn poll_ready<T>(mut fut: PushFuture<'_, T>) -> T {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(val) => val,
            Poll::Pending => panic!("InProcessCallWakeNotifier future should resolve immediately"),
        }
    }

    fn ep(account_byte: u8, device_byte: u8) -> EndpointId {
        EndpointId::new(
            AccountId::from_bytes([account_byte; 16]),
            DeviceId::from_bytes([device_byte; 16]),
        )
    }

    fn call(byte: u8) -> CallId {
        CallId::from_bytes([byte; 16])
    }

    #[test]
    fn happy_path_two_stage_ring_accept_offer_answer_active_hangup() {
        let alice = ep(1, 1);
        let bob_phone = ep(2, 10);
        let call_id = call(42);

        let mut caller = CallStateMachine::new(alice);
        let mut callee = CallStateMachine::new(bob_phone);
        assert!(caller.is_idle());
        assert_eq!(caller.local_endpoint(), alice);

        // 1. Caller starts outgoing ring fanned out to Bob's account (no pinned device).
        let actions =
            caller.start_outgoing(call_id, bob_phone.account_id, b"ring-ct".to_vec(), 100);
        assert_eq!(actions.len(), 2);
        assert_eq!(
            actions[0],
            CallAction::SendSignal {
                kind: CallSignalKind::Ring,
                call_id,
                target_account: bob_phone.account_id,
                target_device: None,
                ciphertext: b"ring-ct".to_vec(),
            }
        );
        assert!(matches!(
            caller.state(),
            CallState::OutgoingRinging {
                call_id: cid,
                peer_account,
                started_at_ms: 100
            } if *cid == call_id && *peer_account == bob_phone.account_id
        ));

        // Protobuf conversion works for SendSignal and returns None for NotifyStateChanged.
        let proto_sig = actions[0]
            .clone()
            .into_proto_signal()
            .expect("proto signal");
        assert_eq!(proto_sig.kind, CallSignalKind::Ring as i32);
        assert_eq!(proto_sig.call_id.as_ref(), call_id.as_bytes());
        assert_eq!(
            proto_sig.target_account.as_ref(),
            bob_phone.account_id.as_bytes()
        );
        assert!(proto_sig.target_device.is_empty());
        assert!(actions[1].clone().into_proto_signal().is_none());

        // 2. Callee receives ring.
        let actions = callee.on_incoming_ring(call_id, alice, 110);
        assert_eq!(actions.len(), 1);
        assert!(matches!(
            callee.state(),
            CallState::IncomingRinging {
                call_id: cid,
                peer_endpoint,
                started_at_ms: 110
            } if *cid == call_id && *peer_endpoint == alice
        ));

        // 3. Callee accepts -> Connecting + Accept + StartMedia.
        let actions = callee.accept_incoming(200);
        assert_eq!(
            actions[0],
            CallAction::SendSignal {
                kind: CallSignalKind::Accept,
                call_id,
                target_account: alice.account_id,
                target_device: Some(alice.device_id),
                ciphertext: Vec::new(),
            }
        );
        assert_eq!(
            actions[1],
            CallAction::StartMedia {
                call_id,
                peer_endpoint: alice,
                is_caller: false,
            }
        );
        assert!(matches!(
            callee.state(),
            CallState::Connecting {
                is_caller: false,
                ice_restart_count: 0,
                ..
            }
        ));

        // 4. Caller receives Accept -> pins bob_phone and sends Offer.
        let actions = caller.on_peer_accept(bob_phone, b"offer-ct".to_vec());
        assert_eq!(
            actions[0],
            CallAction::SendSignal {
                kind: CallSignalKind::Offer,
                call_id,
                target_account: bob_phone.account_id,
                target_device: Some(bob_phone.device_id),
                ciphertext: b"offer-ct".to_vec(),
            }
        );
        assert_eq!(
            actions[1],
            CallAction::StartMedia {
                call_id,
                peer_endpoint: bob_phone,
                is_caller: true,
            }
        );

        // Late Accept from a second Bob device is ignored once pinned.
        let bob_laptop = ep(2, 20);
        assert!(
            caller
                .on_peer_accept(bob_laptop, b"ignored".to_vec())
                .is_empty()
        );

        // 5. Callee handles Offer -> sends Answer.
        let actions = callee.on_offer(alice, b"answer-ct".to_vec());
        assert_eq!(
            actions,
            vec![CallAction::SendSignal {
                kind: CallSignalKind::Answer,
                call_id,
                target_account: alice.account_id,
                target_device: Some(alice.device_id),
                ciphertext: b"answer-ct".to_vec(),
            }]
        );

        // 6. Caller receives Answer -> remains Connecting until ICE connects.
        assert!(caller.on_answer(bob_phone).is_empty());
        assert!(caller.answer_received());
        assert!(matches!(caller.state(), CallState::Connecting { .. }));

        // 7. Trickle ICE candidate emitted while connecting.
        let actions = caller.on_ice_candidate(bob_phone, b"cand-ct".to_vec());
        assert_eq!(
            actions,
            vec![CallAction::SendSignal {
                kind: CallSignalKind::IceCandidate,
                call_id,
                target_account: bob_phone.account_id,
                target_device: Some(bob_phone.device_id),
                ciphertext: b"cand-ct".to_vec(),
            }]
        );

        // Mismatched peer cannot inject ICE candidates or offers.
        assert!(
            caller
                .on_ice_candidate(bob_laptop, b"bad".to_vec())
                .is_empty()
        );
        assert!(callee.on_offer(bob_laptop, b"bad".to_vec()).is_empty());
        assert!(caller.on_answer(bob_laptop).is_empty());

        // Pre-connect mute/video preferences carry into Active.
        assert!(caller.set_muted(true).is_empty());
        assert!(caller.set_video_enabled(true).is_empty());

        // 8. ICE connects on both sides -> Active.
        let actions = caller.on_ice_connected(350);
        assert_eq!(actions.len(), 1);
        assert_eq!(
            caller.state(),
            &CallState::Active {
                call_id,
                peer_endpoint: bob_phone,
                muted: true,
                video_enabled: true,
                connected_at_ms: 350,
                ice_restart_count: 0,
            }
        );
        let actions = callee.on_ice_connected(355);
        assert_eq!(actions.len(), 1);
        assert!(matches!(
            callee.state(),
            CallState::Active {
                muted: false,
                video_enabled: false,
                ..
            }
        ));

        // Toggle mute/video emits NotifyStateChanged only on actual change.
        assert!(caller.set_muted(true).is_empty());
        assert_eq!(caller.set_muted(false).len(), 1);
        assert_eq!(caller.set_video_enabled(false).len(), 1);
        assert!(matches!(
            caller.state(),
            CallState::Active {
                muted: false,
                video_enabled: false,
                ..
            }
        ));

        // 9. Caller hangs up; callee processes peer hangup.
        let actions = caller.hangup();
        assert_eq!(
            actions[0],
            CallAction::SendSignal {
                kind: CallSignalKind::Hangup,
                call_id,
                target_account: bob_phone.account_id,
                target_device: Some(bob_phone.device_id),
                ciphertext: Vec::new(),
            }
        );
        assert_eq!(
            actions[1],
            CallAction::StopMedia {
                call_id,
                reason: EndReason::Hangup,
            }
        );
        assert_eq!(
            caller.state(),
            &CallState::Ended {
                call_id,
                reason: EndReason::Hangup,
            }
        );

        let actions = callee.on_peer_hangup(call_id);
        assert_eq!(
            actions[0],
            CallAction::StopMedia {
                call_id,
                reason: EndReason::Hangup,
            }
        );
        assert_eq!(
            callee.state(),
            &CallState::Ended {
                call_id,
                reason: EndReason::Hangup,
            }
        );

        // Reset moves Ended -> Idle.
        assert_eq!(caller.reset().len(), 1);
        assert_eq!(caller.state(), &CallState::Idle);
        assert!(caller.reset().is_empty());
    }

    #[test]
    fn busy_rejection_when_already_active_or_ringing_other_account() {
        let alice = ep(1, 1);
        let bob = ep(2, 1);
        let carol = ep(3, 1);
        let call_ab = call(1);
        let call_ca = call(2);

        let mut fsm = CallStateMachine::new(alice);
        let _ = fsm.on_incoming_ring(call_ab, bob, 100);
        let _ = fsm.accept_incoming(120);
        let _ = fsm.on_ice_connected(200);

        let actions = fsm.on_incoming_ring(call_ca, carol, 250);
        assert_eq!(
            actions,
            vec![CallAction::SendSignal {
                kind: CallSignalKind::Busy,
                call_id: call_ca,
                target_account: carol.account_id,
                target_device: Some(carol.device_id),
                ciphertext: Vec::new(),
            }]
        );
        // Active call with Bob remains untouched.
        assert_eq!(fsm.active_call_id(), Some(call_ab));

        // Outgoing caller also rejects a different account with Busy.
        let mut caller = CallStateMachine::new(alice);
        let _ = caller.start_outgoing(call_ab, bob.account_id, Vec::new(), 100);
        let actions = caller.on_incoming_ring(call_ca, carol, 110);
        assert_eq!(
            actions,
            vec![CallAction::SendSignal {
                kind: CallSignalKind::Busy,
                call_id: call_ca,
                target_account: carol.account_id,
                target_device: Some(carol.device_id),
                ciphertext: Vec::new(),
            }]
        );
        assert_eq!(caller.active_call_id(), Some(call_ab));

        // Caller handles peer Busy for matching call_id, ignores stale call_id.
        assert!(caller.on_peer_busy(call_ca).is_empty());
        let actions = caller.on_peer_busy(call_ab);
        assert_eq!(
            actions[0],
            CallAction::StopMedia {
                call_id: call_ab,
                reason: EndReason::Busy,
            }
        );
        assert_eq!(
            caller.state(),
            &CallState::Ended {
                call_id: call_ab,
                reason: EndReason::Busy,
            }
        );
    }

    #[test]
    fn decline_flow_and_stale_decline_ignored() {
        let alice = ep(1, 1);
        let bob = ep(2, 1);
        let call_id = call(7);

        let mut caller = CallStateMachine::new(alice);
        let mut callee = CallStateMachine::new(bob);

        let _ = caller.start_outgoing(call_id, bob.account_id, b"ring".to_vec(), 0);
        let _ = callee.on_incoming_ring(call_id, alice, 5);

        let actions = callee.decline_incoming();
        assert_eq!(
            actions[0],
            CallAction::SendSignal {
                kind: CallSignalKind::Decline,
                call_id,
                target_account: alice.account_id,
                target_device: Some(alice.device_id),
                ciphertext: Vec::new(),
            }
        );
        assert_eq!(
            callee.state(),
            &CallState::Ended {
                call_id,
                reason: EndReason::Declined,
            }
        );

        assert!(caller.on_peer_decline(call(99)).is_empty());
        let actions = caller.on_peer_decline(call_id);
        assert_eq!(
            actions[0],
            CallAction::StopMedia {
                call_id,
                reason: EndReason::Declined,
            }
        );
        assert_eq!(
            caller.state(),
            &CallState::Ended {
                call_id,
                reason: EndReason::Declined,
            }
        );
    }

    #[test]
    fn ring_timeout_on_caller_and_callee() {
        let alice = ep(1, 1);
        let bob = ep(2, 1);
        let call_id = call(9);

        let mut caller = CallStateMachine::new(alice);
        let _ = caller.start_outgoing(call_id, bob.account_id, Vec::new(), 1_000);
        assert!(caller.tick(30_999, 30_000).is_empty());

        let actions = caller.tick(31_000, 30_000);
        assert_eq!(
            actions[0],
            CallAction::SendSignal {
                kind: CallSignalKind::Hangup,
                call_id,
                target_account: bob.account_id,
                target_device: None,
                ciphertext: Vec::new(),
            }
        );
        assert_eq!(
            actions[1],
            CallAction::StopMedia {
                call_id,
                reason: EndReason::RingTimeout,
            }
        );
        assert_eq!(
            caller.state(),
            &CallState::Ended {
                call_id,
                reason: EndReason::RingTimeout,
            }
        );

        let mut callee = CallStateMachine::new(bob);
        let _ = callee.on_incoming_ring(call_id, alice, 1_000);
        assert!(callee.tick(20_000, 30_000).is_empty());
        let actions = callee.tick(31_000, 30_000);
        assert_eq!(
            actions[0],
            CallAction::StopMedia {
                call_id,
                reason: EndReason::RingTimeout,
            }
        );
        assert_eq!(
            callee.state(),
            &CallState::Ended {
                call_id,
                reason: EndReason::RingTimeout,
            }
        );
    }

    #[test]
    fn multi_device_answered_elsewhere_stops_sibling_ring() {
        let alice = ep(1, 1);
        let bob_phone = ep(2, 1);
        let bob_desktop = ep(2, 2);
        let call_id = call(15);

        let mut phone = CallStateMachine::new(bob_phone);
        let mut desktop = CallStateMachine::new(bob_desktop);

        let _ = phone.on_incoming_ring(call_id, alice, 100);
        let _ = desktop.on_incoming_ring(call_id, alice, 100);

        let _ = phone.accept_incoming(150);
        assert!(matches!(phone.state(), CallState::Connecting { .. }));

        // Mismatched call_id is ignored.
        assert!(desktop.on_answered_elsewhere(call(99)).is_empty());
        assert!(matches!(desktop.state(), CallState::IncomingRinging { .. }));

        // Matching call_id ends sibling ring with AnsweredElsewhere.
        let actions = desktop.on_answered_elsewhere(call_id);
        assert_eq!(
            actions[0],
            CallAction::StopMedia {
                call_id,
                reason: EndReason::AnsweredElsewhere,
            }
        );
        assert_eq!(
            desktop.state(),
            &CallState::Ended {
                call_id,
                reason: EndReason::AnsweredElsewhere,
            }
        );

        // Answering device ignores late AnsweredElsewhere.
        assert!(phone.on_answered_elsewhere(call_id).is_empty());
        assert!(matches!(phone.state(), CallState::Connecting { .. }));
    }

    #[test]
    fn glare_resolution_is_deterministic_and_antisymmetric() {
        let a = ep(1, 2);
        let b = ep(2, 1);
        let same_acct_dev1 = ep(5, 1);
        let same_acct_dev2 = ep(5, 2);

        // Account tie-break: smaller account wins.
        assert_eq!(resolve_glare(a, b), GlareDecision::KeepLocalOffer);
        assert_eq!(resolve_glare(b, a), GlareDecision::YieldToRemoteOffer);

        // Device tie-break within same account: smaller device wins.
        assert_eq!(
            resolve_glare(same_acct_dev1, same_acct_dev2),
            GlareDecision::KeepLocalOffer
        );
        assert_eq!(
            resolve_glare(same_acct_dev2, same_acct_dev1),
            GlareDecision::YieldToRemoteOffer
        );

        // Full two-peer glare convergence: both dial simultaneously.
        let call_a = call(0xAA);
        let call_b = call(0xBB);

        let mut peer_a = CallStateMachine::new(a);
        let mut peer_b = CallStateMachine::new(b);

        let _ = peer_a.start_outgoing(call_a, b.account_id, b"ring-a".to_vec(), 100);
        let _ = peer_b.start_outgoing(call_b, a.account_id, b"ring-b".to_vec(), 100);

        // Winner A keeps call_a and sends Busy for call_b.
        let actions_a = peer_a.on_incoming_ring(call_b, b, 105);
        assert_eq!(
            actions_a,
            vec![CallAction::SendSignal {
                kind: CallSignalKind::Busy,
                call_id: call_b,
                target_account: b.account_id,
                target_device: Some(b.device_id),
                ciphertext: Vec::new(),
            }]
        );
        assert_eq!(peer_a.active_call_id(), Some(call_a));

        // Loser B cancels call_b (GlareLost) and transitions to IncomingRinging(call_a).
        let actions_b = peer_b.on_incoming_ring(call_a, a, 105);
        assert_eq!(
            actions_b[0],
            CallAction::SendSignal {
                kind: CallSignalKind::Hangup,
                call_id: call_b,
                target_account: a.account_id,
                target_device: None,
                ciphertext: Vec::new(),
            }
        );
        assert_eq!(
            actions_b[1],
            CallAction::StopMedia {
                call_id: call_b,
                reason: EndReason::GlareLost,
            }
        );
        assert_eq!(
            actions_b[2],
            CallAction::NotifyStateChanged(CallState::Ended {
                call_id: call_b,
                reason: EndReason::GlareLost,
            })
        );
        assert_eq!(
            peer_b.state(),
            &CallState::IncomingRinging {
                call_id: call_a,
                peer_endpoint: a,
                started_at_ms: 105,
            }
        );

        // Stale Busy/Hangup for losing call_b are ignored by both peers.
        assert!(peer_b.on_peer_busy(call_b).is_empty());
        assert!(peer_a.on_peer_hangup(call_b).is_empty());

        // Both peers now complete call_a cleanly.
        let _ = peer_b.accept_incoming(120);
        let actions_a = peer_a.on_peer_accept(b, b"offer-a".to_vec());
        assert!(matches!(
            actions_a[0],
            CallAction::SendSignal {
                kind: CallSignalKind::Offer,
                call_id,
                ..
            } if call_id == call_a
        ));
        let _ = peer_b.on_offer(a, b"answer-b".to_vec());
        let _ = peer_a.on_answer(b);
        let _ = peer_a.on_ice_connected(200);
        let _ = peer_b.on_ice_connected(200);
        assert!(matches!(peer_a.state(), CallState::Active { call_id, .. } if *call_id == call_a));
        assert!(matches!(peer_b.state(), CallState::Active { call_id, .. } if *call_id == call_a));
    }

    #[test]
    fn ice_restart_increments_counter_and_emits_signal() {
        let alice = ep(1, 1);
        let bob = ep(2, 1);
        let call_id = call(55);

        let mut caller = CallStateMachine::new(alice);
        assert!(caller.trigger_ice_restart(b"noop".to_vec()).is_empty());

        let _ = caller.start_outgoing(call_id, bob.account_id, Vec::new(), 0);
        let _ = caller.on_peer_accept(bob, b"offer1".to_vec());

        // Restart during Connecting.
        let actions = caller.trigger_ice_restart(b"restart-1".to_vec());
        assert_eq!(
            actions[0],
            CallAction::PerformIceRestart {
                call_id,
                peer_endpoint: bob,
                ice_restart_count: 1,
            }
        );
        assert_eq!(
            actions[1],
            CallAction::SendSignal {
                kind: CallSignalKind::IceRestart,
                call_id,
                target_account: bob.account_id,
                target_device: Some(bob.device_id),
                ciphertext: b"restart-1".to_vec(),
            }
        );
        assert!(matches!(
            caller.state(),
            CallState::Connecting {
                ice_restart_count: 1,
                ..
            }
        ));

        // Transition to Active preserves restart count.
        let _ = caller.on_ice_connected(500);
        assert!(matches!(
            caller.state(),
            CallState::Active {
                ice_restart_count: 1,
                ..
            }
        ));

        // Restart during Active increments again.
        let actions = caller.trigger_ice_restart(b"restart-2".to_vec());
        assert_eq!(
            actions[0],
            CallAction::PerformIceRestart {
                call_id,
                peer_endpoint: bob,
                ice_restart_count: 2,
            }
        );
        assert!(matches!(
            caller.state(),
            CallState::Active {
                ice_restart_count: 2,
                ..
            }
        ));
    }

    #[test]
    fn in_process_call_wake_notifier_records_ring_and_cancel() {
        let notifier = InProcessCallWakeNotifier::new();
        let account = AccountId::from_bytes([3; 16]);
        let dev1 = DeviceId::from_bytes([1; 16]);
        let dev2 = DeviceId::from_bytes([2; 16]);
        let call_id = call(88);

        let woken = poll_ready(notifier.notify_call_ring(account, &[dev1, dev2], call_id, 45))
            .expect("ring wake ok");
        assert_eq!(woken, 2);

        let cancelled = poll_ready(notifier.notify_call_cancel(account, &[dev2], call_id))
            .expect("cancel wake ok");
        assert_eq!(cancelled, 1);

        let events = notifier.events();
        assert_eq!(
            events,
            vec![
                CallWakeEvent::Ring {
                    account_id: account,
                    devices: vec![dev1, dev2],
                    call_id,
                    expires_in_secs: 45,
                },
                CallWakeEvent::Cancel {
                    account_id: account,
                    devices: vec![dev2],
                    call_id,
                },
            ]
        );

        let drained = notifier.drain_events();
        assert_eq!(drained.len(), 2);
        assert!(notifier.events().is_empty());

        let _ = poll_ready(notifier.notify_call_cancel(account, &[dev1], call_id)).expect("ok");
        notifier.clear();
        assert!(notifier.events().is_empty());
    }

    #[test]
    fn new_call_allowed_directly_from_ended_and_start_ignored_while_active() {
        let alice = ep(1, 1);
        let bob = ep(2, 1);
        let mut fsm = CallStateMachine::new(alice);

        let _ = fsm.start_outgoing(call(1), bob.account_id, Vec::new(), 0);
        assert!(
            fsm.start_outgoing(call(2), bob.account_id, Vec::new(), 10)
                .is_empty()
        );
        let _ = fsm.hangup();
        assert!(matches!(fsm.state(), CallState::Ended { .. }));

        // Starting a fresh call directly from Ended succeeds.
        let actions = fsm.start_outgoing(call(3), bob.account_id, b"new".to_vec(), 20);
        assert_eq!(actions.len(), 2);
        assert_eq!(fsm.active_call_id(), Some(call(3)));
    }
}
