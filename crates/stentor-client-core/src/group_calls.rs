//! Deterministic, sans-I/O group call state machine for SFU signaling and SFrame lifecycle.
//!
//! Coordinates room join/leave, track publication (mic, camera with simulcast tiers,
//! screen share with `"detail"` content hint), MLS epoch rotation with bounded
//! grace-window eviction, active-speaker / `last-N` subscriptions, pinning, and
//! `MemberEvicted` transitions. Emits protobuf-ready [`GroupCallAction`] values
//! for the host runtime to transmit over the signaling WebSocket.

use bytes::Bytes;
use stentor_core::{AccountId, ConversationId, DeviceId};
use stentor_crypto::sframe::{DEFAULT_EPOCH_GRACE_MS, SframeError, SframeSession};
use stentor_proto::{
    GroupCallJoin, GroupCallLeave, GroupCallSignal, GroupCallSignalKind, MemberEvicted,
    RoomParticipant, RoomRoster, SimulcastLayer, SimulcastLayerSpec, SubscriptionUpdate, TrackKind,
    TrackPublish, TrackSubscription,
};
use thiserror::Error;

use crate::calls::EndpointId;

/// Default maximum number of remote video streams subscribed simultaneously (`last-N`).
pub const DEFAULT_LAST_N: u32 = 9;

/// Default simulcast layers published for a camera video track.
#[must_use]
pub fn default_camera_simulcast_layers() -> Vec<SimulcastLayerSpec> {
    vec![
        SimulcastLayerSpec {
            rid: "l".into(),
            layer: SimulcastLayer::Low as i32,
            max_bitrate_bps: 150_000,
        },
        SimulcastLayerSpec {
            rid: "m".into(),
            layer: SimulcastLayer::Mid as i32,
            max_bitrate_bps: 500_000,
        },
        SimulcastLayerSpec {
            rid: "h".into(),
            layer: SimulcastLayer::High as i32,
            max_bitrate_bps: 1_500_000,
        },
    ]
}

/// Default simulcast spec published for a screen-share track (`content_hint: "detail"`).
#[must_use]
pub fn default_screen_simulcast_layers() -> Vec<SimulcastLayerSpec> {
    vec![SimulcastLayerSpec {
        rid: "h".into(),
        layer: SimulcastLayer::High as i32,
        max_bitrate_bps: 2_500_000,
    }]
}

/// Snapshot of a remote participant inside the local room roster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomParticipantInfo {
    /// Participant account and device identity.
    pub endpoint: EndpointId,
    /// Microphone enabled flag.
    pub audio_enabled: bool,
    /// Camera video enabled flag.
    pub video_enabled: bool,
    /// Screen-share enabled flag.
    pub screen_sharing: bool,
    /// Active speaker flag from RFC 6464 audio levels.
    pub speaking: bool,
    /// Participant's reported MLS epoch.
    pub mls_epoch: u64,
}

impl RoomParticipantInfo {
    fn from_proto(p: &RoomParticipant) -> Option<Self> {
        let account_id = AccountId::try_from_slice(&p.account_id).ok()?;
        let device_id = DeviceId::try_from_slice(&p.device_id).ok()?;
        Some(Self {
            endpoint: EndpointId::new(account_id, device_id),
            audio_enabled: p.audio_enabled,
            video_enabled: p.video_enabled,
            screen_sharing: p.screen_sharing,
            speaking: p.speaking,
            mls_epoch: p.mls_epoch,
        })
    }
}

/// Lifecycle state of a client device inside a group call room.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GroupCallState {
    /// Not participating in any group call.
    Idle,
    /// Join request sent; waiting for initial `RoomRoster` / SDP answer.
    Joining {
        /// Target MLS group conversation ID.
        group_id: ConversationId,
        /// MLS epoch advertised in [`GroupCallJoin`].
        mls_epoch: u64,
        /// Timestamp when joining began (milliseconds).
        started_at_ms: u64,
    },
    /// Actively connected to the SFU room.
    Connected {
        /// Active MLS group conversation ID.
        group_id: ConversationId,
        /// Current local MLS epoch.
        mls_epoch: u64,
        /// Timestamp when connection completed (milliseconds).
        connected_at_ms: u64,
    },
    /// Leave request sent; tearing down media and signaling state.
    Leaving {
        /// Leaving group conversation ID.
        group_id: ConversationId,
        /// Machine-readable leave reason.
        reason: String,
    },
    /// Removed/evicted from the group call by server policy or membership commit.
    Evicted {
        /// Evicted group conversation ID.
        group_id: ConversationId,
        /// New MLS epoch post-eviction.
        new_mls_epoch: u64,
        /// Machine-readable eviction reason.
        reason: String,
    },
}

impl GroupCallState {
    fn label(&self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Joining { .. } => "joining",
            Self::Connected { .. } => "connected",
            Self::Leaving { .. } => "leaving",
            Self::Evicted { .. } => "evicted",
        }
    }
}

/// Side effect emitted by [`GroupCallStateMachine`] for the host runtime to execute.
#[derive(Debug, Clone, PartialEq)]
pub enum GroupCallAction {
    /// Send a `GroupCallJoin` envelope to the SFU gateway.
    SendJoin(GroupCallJoin),
    /// Send a `GroupCallLeave` envelope to the SFU gateway.
    SendLeave(GroupCallLeave),
    /// Send an SDP offer/answer/renegotiate or ICE candidate to the SFU gateway.
    SendSignal(GroupCallSignal),
    /// Advertise a local mic/cam/screen track publication update.
    PublishTrack(TrackPublish),
    /// Send updated `last-N` / pinned / layer-cap subscriptions.
    UpdateSubscriptions(SubscriptionUpdate),
    /// Notify UI/listeners that [`GroupCallState`] changed.
    NotifyStateChanged(GroupCallState),
    /// Inform the media transform layer that SFrame rotated to `new_epoch`.
    RotateSframeEpoch {
        /// Active group conversation ID.
        group_id: ConversationId,
        /// New MLS epoch number.
        new_epoch: u64,
        /// Number of expired grace-window decryption keys evicted during rotation.
        evicted_keys: usize,
    },
    /// Tear down the local receiver/decoder pipeline for a removed peer.
    DropPeerReceiver {
        /// Active group conversation ID.
        group_id: ConversationId,
        /// Evicted remote peer endpoint.
        peer: EndpointId,
        /// Eviction reason string.
        reason: String,
    },
    /// Stop all local media capture, close peer connection, and clear SFrame state.
    TeardownMedia {
        /// Group conversation ID being torn down.
        group_id: ConversationId,
        /// Machine-readable teardown reason.
        reason: String,
    },
}

/// Errors returned by invalid [`GroupCallStateMachine`] operations.
#[derive(Debug, Error)]
pub enum GroupCallError {
    /// Operation is not valid in the current call state.
    #[error("cannot perform `{op}` while group call is in state `{state}`")]
    InvalidTransition {
        /// Current state label.
        state: &'static str,
        /// Attempted operation name.
        op: &'static str,
    },
    /// Event referenced a different group than the active call.
    #[error("event group_id does not match the active group call")]
    GroupMismatch,
    /// Underlying SFrame session error.
    #[error(transparent)]
    Sframe(#[from] SframeError),
}

/// Deterministic, sans-I/O state machine for a participant in a Stentor group call.
pub struct GroupCallStateMachine {
    local_endpoint: EndpointId,
    state: GroupCallState,
    roster: Vec<RoomParticipantInfo>,
    published_tracks: Vec<TrackPublish>,
    last_n: u32,
    pinned: Option<EndpointId>,
    active_speaker: Option<EndpointId>,
    grace_window_ms: u64,
    sframe: Option<SframeSession>,
}

impl GroupCallStateMachine {
    /// Create a new state machine in [`GroupCallState::Idle`].
    #[must_use]
    pub fn new(local_endpoint: EndpointId) -> Self {
        Self {
            local_endpoint,
            state: GroupCallState::Idle,
            roster: Vec::new(),
            published_tracks: Vec::new(),
            last_n: DEFAULT_LAST_N,
            pinned: None,
            active_speaker: None,
            grace_window_ms: DEFAULT_EPOCH_GRACE_MS,
            sframe: None,
        }
    }

    /// Return the local account and device endpoint identity.
    #[must_use]
    pub const fn local_endpoint(&self) -> EndpointId {
        self.local_endpoint
    }

    /// Return the current group call state.
    #[must_use]
    pub const fn state(&self) -> &GroupCallState {
        &self.state
    }

    /// Return the current remote participant roster.
    #[must_use]
    pub fn roster(&self) -> &[RoomParticipantInfo] {
        &self.roster
    }

    /// Return the locally published track descriptors.
    #[must_use]
    pub fn published_tracks(&self) -> &[TrackPublish] {
        &self.published_tracks
    }

    /// Return the active `last-N` video subscription cap.
    #[must_use]
    pub const fn last_n(&self) -> u32 {
        self.last_n
    }

    /// Return the currently pinned participant, if any.
    #[must_use]
    pub const fn pinned(&self) -> Option<EndpointId> {
        self.pinned
    }

    /// Return the current active speaker, if any.
    #[must_use]
    pub const fn active_speaker(&self) -> Option<EndpointId> {
        self.active_speaker
    }

    /// Return the current MLS epoch if in a room, otherwise `None`.
    #[must_use]
    pub fn mls_epoch(&self) -> Option<u64> {
        match &self.state {
            GroupCallState::Joining { mls_epoch, .. }
            | GroupCallState::Connected { mls_epoch, .. } => Some(*mls_epoch),
            GroupCallState::Evicted { new_mls_epoch, .. } => Some(*new_mls_epoch),
            GroupCallState::Idle | GroupCallState::Leaving { .. } => None,
        }
    }

    /// Mutable access to the attached [`SframeSession`], if initialized.
    #[must_use]
    pub fn sframe_mut(&mut self) -> Option<&mut SframeSession> {
        self.sframe.as_mut()
    }

    /// Shared access to the attached [`SframeSession`], if initialized.
    #[must_use]
    pub fn sframe(&self) -> Option<&SframeSession> {
        self.sframe.as_ref()
    }

    /// Attach or replace the SFrame session used for epoch rotation and key eviction.
    pub fn attach_sframe(&mut self, session: SframeSession) {
        self.grace_window_ms = session.grace_window_ms();
        self.sframe = Some(session);
    }

    /// Configure the grace window duration (milliseconds) used when initializing SFrame sessions.
    pub fn set_grace_window_ms(&mut self, grace_window_ms: u64) {
        self.grace_window_ms = grace_window_ms;
    }

    /// Initiate joining a group call room.
    pub fn join(
        &mut self,
        group_id: ConversationId,
        join_token: Vec<u8>,
        mls_epoch: u64,
        audio_enabled: bool,
        video_enabled: bool,
        now_ms: u64,
    ) -> Result<Vec<GroupCallAction>, GroupCallError> {
        if !matches!(
            self.state,
            GroupCallState::Idle | GroupCallState::Evicted { .. }
        ) {
            return Err(GroupCallError::InvalidTransition {
                state: self.state.label(),
                op: "join",
            });
        }

        self.roster.clear();
        self.published_tracks.clear();
        self.pinned = None;
        self.active_speaker = None;

        let next = GroupCallState::Joining {
            group_id,
            mls_epoch,
            started_at_ms: now_ms,
        };
        self.state = next.clone();

        Ok(vec![
            GroupCallAction::SendJoin(GroupCallJoin {
                group_id: Bytes::copy_from_slice(group_id.as_bytes()),
                join_token: Bytes::from(join_token),
                mls_epoch,
                audio_enabled,
                video_enabled,
            }),
            GroupCallAction::NotifyStateChanged(next),
        ])
    }

    /// Mark the room connection established (e.g., after receiving the SFU SDP answer).
    pub fn on_connected(&mut self, now_ms: u64) -> Result<Vec<GroupCallAction>, GroupCallError> {
        let (group_id, mls_epoch) = match self.state {
            GroupCallState::Joining {
                group_id,
                mls_epoch,
                ..
            } => (group_id, mls_epoch),
            _ => {
                return Err(GroupCallError::InvalidTransition {
                    state: self.state.label(),
                    op: "on_connected",
                });
            }
        };

        let next = GroupCallState::Connected {
            group_id,
            mls_epoch,
            connected_at_ms: now_ms,
        };
        self.state = next.clone();

        let mut actions = vec![GroupCallAction::NotifyStateChanged(next)];
        if !self.roster.is_empty() {
            actions.push(GroupCallAction::UpdateSubscriptions(
                self.build_subscription_update(group_id),
            ));
        }
        Ok(actions)
    }

    /// Leave the active group call cleanly and zeroize any attached SFrame session.
    pub fn leave(
        &mut self,
        reason: impl Into<String>,
    ) -> Result<Vec<GroupCallAction>, GroupCallError> {
        let group_id = match self.state {
            GroupCallState::Joining { group_id, .. }
            | GroupCallState::Connected { group_id, .. } => group_id,
            _ => {
                return Err(GroupCallError::InvalidTransition {
                    state: self.state.label(),
                    op: "leave",
                });
            }
        };

        let reason = reason.into();
        if let Some(sf) = self.sframe.as_mut() {
            sf.zeroize();
        }
        self.sframe = None;
        self.roster.clear();
        self.published_tracks.clear();
        self.pinned = None;
        self.active_speaker = None;

        let next = GroupCallState::Leaving {
            group_id,
            reason: reason.clone(),
        };
        self.state = next.clone();

        Ok(vec![
            GroupCallAction::SendLeave(GroupCallLeave {
                group_id: Bytes::copy_from_slice(group_id.as_bytes()),
                reason: reason.clone(),
            }),
            GroupCallAction::TeardownMedia { group_id, reason },
            GroupCallAction::NotifyStateChanged(next),
        ])
    }

    /// Finish teardown after leaving or eviction, returning to [`GroupCallState::Idle`].
    pub fn reset_to_idle(&mut self) -> Vec<GroupCallAction> {
        if let Some(sf) = self.sframe.as_mut() {
            sf.zeroize();
        }
        self.sframe = None;
        self.roster.clear();
        self.published_tracks.clear();
        self.pinned = None;
        self.active_speaker = None;
        self.state = GroupCallState::Idle;
        vec![GroupCallAction::NotifyStateChanged(GroupCallState::Idle)]
    }

    /// Emit a signaling frame (SDP offer/answer/renegotiate or ICE candidate).
    pub fn send_signal(
        &self,
        kind: GroupCallSignalKind,
        sdp_or_candidate: impl Into<String>,
    ) -> Result<GroupCallAction, GroupCallError> {
        let (group_id, mls_epoch) = self.active_group_and_epoch("send_signal")?;
        Ok(GroupCallAction::SendSignal(GroupCallSignal {
            group_id: Bytes::copy_from_slice(group_id.as_bytes()),
            kind: kind as i32,
            sdp_or_candidate: sdp_or_candidate.into(),
            mls_epoch,
        }))
    }

    /// Publish or update a local audio, camera video, or screen-share track.
    ///
    /// Automatically applies default simulcast layer specs for camera video and
    /// `content_hint: "detail"` for screen-share tracks when omitted.
    pub fn publish_track(
        &mut self,
        mid: impl Into<String>,
        kind: TrackKind,
        enabled: bool,
        layers: Option<Vec<SimulcastLayerSpec>>,
        content_hint: Option<String>,
    ) -> Result<GroupCallAction, GroupCallError> {
        let (group_id, _) = self.active_group_and_epoch("publish_track")?;
        let mid = mid.into();

        let (resolved_layers, resolved_hint) = match kind {
            TrackKind::Audio => (layers.unwrap_or_default(), content_hint.unwrap_or_default()),
            TrackKind::Video => (
                layers.unwrap_or_else(default_camera_simulcast_layers),
                content_hint.unwrap_or_else(|| "motion".into()),
            ),
            TrackKind::Screen => (
                layers.unwrap_or_else(default_screen_simulcast_layers),
                content_hint.unwrap_or_else(|| "detail".into()),
            ),
            TrackKind::Unspecified => {
                (layers.unwrap_or_default(), content_hint.unwrap_or_default())
            }
        };

        let publish = TrackPublish {
            group_id: Bytes::copy_from_slice(group_id.as_bytes()),
            mid: mid.clone(),
            kind: kind as i32,
            enabled,
            layers: resolved_layers,
            content_hint: resolved_hint,
        };

        if let Some(existing) = self.published_tracks.iter_mut().find(|t| t.mid == mid) {
            *existing = publish.clone();
        } else {
            self.published_tracks.push(publish.clone());
        }

        Ok(GroupCallAction::PublishTrack(publish))
    }

    /// Advance the group MLS epoch, ratchet the attached SFrame session (if any),
    /// and evict expired grace-window keys.
    pub fn on_epoch_advanced(
        &mut self,
        new_epoch: u64,
        exporter_secret: &[u8],
        now_ms: u64,
    ) -> Result<Vec<GroupCallAction>, GroupCallError> {
        let (group_id, _) = self.active_group_and_epoch("on_epoch_advanced")?;

        let evicted_keys = if let Some(sf) = self.sframe.as_mut() {
            let evicted_before = sf.evict_expired_keys(now_ms);
            sf.rotate_epoch(new_epoch, exporter_secret, now_ms)?;
            evicted_before
        } else {
            0
        };

        match &mut self.state {
            GroupCallState::Joining { mls_epoch, .. }
            | GroupCallState::Connected { mls_epoch, .. } => {
                *mls_epoch = new_epoch;
            }
            _ => {}
        }

        Ok(vec![
            GroupCallAction::RotateSframeEpoch {
                group_id,
                new_epoch,
                evicted_keys,
            },
            GroupCallAction::NotifyStateChanged(self.state.clone()),
        ])
    }

    /// Evict expired grace-window keys on the attached SFrame session.
    pub fn evict_expired_keys(&mut self, now_ms: u64) -> usize {
        self.sframe
            .as_mut()
            .map_or(0, |sf| sf.evict_expired_keys(now_ms))
    }

    /// Update the desired `last-N` video subscription cap and emit a [`SubscriptionUpdate`].
    pub fn update_subscriptions(&mut self, last_n: u32) -> Result<GroupCallAction, GroupCallError> {
        let (group_id, _) = self.active_group_and_epoch("update_subscriptions")?;
        self.last_n = last_n;
        Ok(GroupCallAction::UpdateSubscriptions(
            self.build_subscription_update(group_id),
        ))
    }

    /// Pin or unpin a participant and emit an updated [`SubscriptionUpdate`].
    pub fn pin_participant(
        &mut self,
        target: Option<EndpointId>,
    ) -> Result<GroupCallAction, GroupCallError> {
        let (group_id, _) = self.active_group_and_epoch("pin_participant")?;
        self.pinned = target;
        Ok(GroupCallAction::UpdateSubscriptions(
            self.build_subscription_update(group_id),
        ))
    }

    /// Apply a `RoomRoster` snapshot from the SFU and recompute subscriptions.
    pub fn on_roster_update(
        &mut self,
        roster: &RoomRoster,
    ) -> Result<Vec<GroupCallAction>, GroupCallError> {
        let (group_id, _) = self.active_group_and_epoch("on_roster_update")?;
        if roster.group_id.as_ref() != group_id.as_bytes() {
            return Err(GroupCallError::GroupMismatch);
        }

        self.roster = roster
            .participants
            .iter()
            .filter_map(RoomParticipantInfo::from_proto)
            .collect();

        let speaker_account = AccountId::try_from_slice(&roster.active_speaker_account).ok();
        let speaker_device = DeviceId::try_from_slice(&roster.active_speaker_device).ok();
        self.active_speaker = match (speaker_account, speaker_device) {
            (Some(acc), Some(dev)) => Some(EndpointId::new(acc, dev)),
            _ => None,
        };

        // Clear pin if the pinned peer left the roster.
        if let Some(pinned) = self.pinned
            && !self.roster.iter().any(|p| p.endpoint == pinned)
        {
            self.pinned = None;
        }

        Ok(vec![GroupCallAction::UpdateSubscriptions(
            self.build_subscription_update(group_id),
        )])
    }

    /// Handle a `MemberEvicted` event from the SFU.
    ///
    /// Transitions to [`GroupCallState::Evicted`] and zeroizes SFrame keys if
    /// the local account/device was evicted; otherwise removes the evicted peer
    /// from the roster and emits [`GroupCallAction::DropPeerReceiver`] plus an
    /// updated [`SubscriptionUpdate`].
    pub fn on_member_evicted(
        &mut self,
        evicted: &MemberEvicted,
        now_ms: u64,
    ) -> Result<Vec<GroupCallAction>, GroupCallError> {
        let (group_id, _) = self.active_group_and_epoch("on_member_evicted")?;
        if evicted.group_id.as_ref() != group_id.as_bytes() {
            return Err(GroupCallError::GroupMismatch);
        }

        let evicted_account = AccountId::try_from_slice(&evicted.evicted_account)
            .map_err(|_| GroupCallError::GroupMismatch)?;
        let evicted_device = if evicted.evicted_device.is_empty() {
            None
        } else {
            DeviceId::try_from_slice(&evicted.evicted_device).ok()
        };

        let is_self = evicted_account == self.local_endpoint.account_id
            && evicted_device.is_none_or(|d| d == self.local_endpoint.device_id);

        if is_self {
            if let Some(sf) = self.sframe.as_mut() {
                sf.zeroize();
            }
            self.sframe = None;
            self.roster.clear();
            self.published_tracks.clear();
            self.pinned = None;
            self.active_speaker = None;

            let next = GroupCallState::Evicted {
                group_id,
                new_mls_epoch: evicted.new_mls_epoch,
                reason: evicted.reason.clone(),
            };
            self.state = next.clone();

            return Ok(vec![
                GroupCallAction::TeardownMedia {
                    group_id,
                    reason: evicted.reason.clone(),
                },
                GroupCallAction::NotifyStateChanged(next),
            ]);
        }

        let mut removed_peers = Vec::new();
        self.roster.retain(|p| {
            let matches = p.endpoint.account_id == evicted_account
                && evicted_device.is_none_or(|d| p.endpoint.device_id == d);
            if matches {
                removed_peers.push(p.endpoint);
            }
            !matches
        });

        if let Some(pinned) = self.pinned
            && removed_peers.contains(&pinned)
        {
            self.pinned = None;
        }
        if let Some(speaker) = self.active_speaker
            && removed_peers.contains(&speaker)
        {
            self.active_speaker = None;
        }

        if let Some(sf) = self.sframe.as_mut() {
            sf.evict_expired_keys(now_ms);
        }

        let mut actions = Vec::with_capacity(removed_peers.len() + 1);
        for peer in removed_peers {
            actions.push(GroupCallAction::DropPeerReceiver {
                group_id,
                peer,
                reason: evicted.reason.clone(),
            });
        }
        actions.push(GroupCallAction::UpdateSubscriptions(
            self.build_subscription_update(group_id),
        ));
        Ok(actions)
    }

    fn active_group_and_epoch(
        &self,
        op: &'static str,
    ) -> Result<(ConversationId, u64), GroupCallError> {
        match self.state {
            GroupCallState::Joining {
                group_id,
                mls_epoch,
                ..
            }
            | GroupCallState::Connected {
                group_id,
                mls_epoch,
                ..
            } => Ok((group_id, mls_epoch)),
            _ => Err(GroupCallError::InvalidTransition {
                state: self.state.label(),
                op,
            }),
        }
    }

    fn build_subscription_update(&self, group_id: ConversationId) -> SubscriptionUpdate {
        let mut subscriptions = Vec::new();
        let cap = self.last_n as usize;

        let push_unique = |list: &mut Vec<TrackSubscription>,
                           endpoint: EndpointId,
                           max_layer: SimulcastLayer,
                           pinned: bool| {
            if endpoint == self.local_endpoint {
                return;
            }
            let already = list.iter().any(|s| {
                s.target_account.as_ref() == endpoint.account_id.as_bytes()
                    && s.target_device.as_ref() == endpoint.device_id.as_bytes()
            });
            if already {
                return;
            }
            list.push(TrackSubscription {
                target_account: Bytes::copy_from_slice(endpoint.account_id.as_bytes()),
                target_device: Bytes::copy_from_slice(endpoint.device_id.as_bytes()),
                mid: String::new(),
                max_layer: max_layer as i32,
                pinned,
            });
        };

        // 1. Pinned participant always gets priority and High layer.
        if let Some(pinned) = self.pinned
            && self.roster.iter().any(|p| p.endpoint == pinned)
        {
            push_unique(&mut subscriptions, pinned, SimulcastLayer::High, true);
        }

        // 2. Active speaker gets High layer.
        if subscriptions.len() < cap
            && let Some(speaker) = self.active_speaker
            && self.roster.iter().any(|p| p.endpoint == speaker)
        {
            push_unique(&mut subscriptions, speaker, SimulcastLayer::High, false);
        }

        // 3. Screen-sharing peers stay prioritized at High layer.
        for p in &self.roster {
            if subscriptions.len() >= cap {
                break;
            }
            if p.screen_sharing {
                push_unique(&mut subscriptions, p.endpoint, SimulcastLayer::High, false);
            }
        }

        // 4. Remaining video peers fill up to `last_n`.
        let fallback_layer = if self.last_n <= 4 {
            SimulcastLayer::Mid
        } else {
            SimulcastLayer::Low
        };
        for p in &self.roster {
            if subscriptions.len() >= cap {
                break;
            }
            if p.video_enabled {
                push_unique(&mut subscriptions, p.endpoint, fallback_layer, false);
            }
        }

        SubscriptionUpdate {
            group_id: Bytes::copy_from_slice(group_id.as_bytes()),
            last_n: self.last_n,
            subscriptions,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stentor_crypto::sframe::SFRAME_SECRET_LEN;

    fn ep() -> EndpointId {
        EndpointId::new(AccountId::new_v7(), DeviceId::new_v7())
    }

    fn proto_participant(endpoint: EndpointId, video: bool, screen: bool) -> RoomParticipant {
        RoomParticipant {
            account_id: Bytes::copy_from_slice(endpoint.account_id.as_bytes()),
            device_id: Bytes::copy_from_slice(endpoint.device_id.as_bytes()),
            audio_enabled: true,
            video_enabled: video,
            screen_sharing: screen,
            speaking: false,
            mls_epoch: 1,
        }
    }

    #[test]
    fn join_connect_publish_tracks_and_leave() {
        let local = ep();
        let group_id = ConversationId::new_v7();
        let mut sm = GroupCallStateMachine::new(local);

        let join_actions = sm
            .join(group_id, vec![1, 2], 1, true, true, 100)
            .expect("join");
        assert!(matches!(join_actions[0], GroupCallAction::SendJoin(_)));
        assert!(matches!(sm.state(), GroupCallState::Joining { .. }));

        let conn_actions = sm.on_connected(150).expect("connected");
        assert!(matches!(
            conn_actions[0],
            GroupCallAction::NotifyStateChanged(GroupCallState::Connected { .. })
        ));

        // Audio, camera (3 simulcast layers), and screen share (detail hint).
        match sm
            .publish_track("0", TrackKind::Audio, true, None, None)
            .expect("audio")
        {
            GroupCallAction::PublishTrack(p) => {
                assert_eq!(p.kind, TrackKind::Audio as i32);
                assert!(p.layers.is_empty());
            }
            other => panic!("unexpected: {other:?}"),
        }
        match sm
            .publish_track("1", TrackKind::Video, true, None, None)
            .expect("video")
        {
            GroupCallAction::PublishTrack(p) => {
                assert_eq!(p.layers.len(), 3);
                assert_eq!(p.content_hint, "motion");
            }
            other => panic!("unexpected: {other:?}"),
        }
        match sm
            .publish_track("2", TrackKind::Screen, true, None, None)
            .expect("screen")
        {
            GroupCallAction::PublishTrack(p) => {
                assert_eq!(p.kind, TrackKind::Screen as i32);
                assert_eq!(p.content_hint, "detail");
                assert_eq!(p.layers.len(), 1);
            }
            other => panic!("unexpected: {other:?}"),
        }

        let leave_actions = sm.leave("user_hangup").expect("leave");
        assert!(matches!(leave_actions[0], GroupCallAction::SendLeave(_)));
        assert!(matches!(
            leave_actions[1],
            GroupCallAction::TeardownMedia { .. }
        ));
        assert!(matches!(sm.state(), GroupCallState::Leaving { .. }));
    }

    #[test]
    fn epoch_rotation_evicts_expired_grace_keys() {
        let local = ep();
        let group_id = ConversationId::new_v7();
        let mut sm = GroupCallStateMachine::new(local);
        let mut sf = SframeSession::new(1, 0, &[0x11; SFRAME_SECRET_LEN], 5_000).expect("sf");
        sf.register_remote_sender(2).expect("reg");
        sm.attach_sframe(sf);

        sm.join(group_id, Vec::new(), 0, true, false, 0)
            .expect("join");
        sm.on_connected(10).expect("conn");

        let rot1 = sm
            .on_epoch_advanced(1, &[0x22; SFRAME_SECRET_LEN], 1_000)
            .expect("rot 1");
        assert!(matches!(
            rot1[0],
            GroupCallAction::RotateSframeEpoch {
                new_epoch: 1,
                evicted_keys: 0,
                ..
            }
        ));
        assert_eq!(sm.mls_epoch(), Some(1));

        // After epoch 0 grace deadline (6_000), rotating to epoch 2 evicts epoch 0's key.
        let rot2 = sm
            .on_epoch_advanced(2, &[0x33; SFRAME_SECRET_LEN], 6_500)
            .expect("rot 2");
        assert!(matches!(
            rot2[0],
            GroupCallAction::RotateSframeEpoch {
                new_epoch: 2,
                evicted_keys: 1,
                ..
            }
        ));
        assert_eq!(sm.mls_epoch(), Some(2));
    }

    #[test]
    fn roster_last_n_active_speaker_screen_priority_and_pinning() {
        let local = ep();
        let peer_a = ep();
        let peer_b = ep();
        let peer_c = ep();
        let group_id = ConversationId::new_v7();
        let mut sm = GroupCallStateMachine::new(local);
        sm.join(group_id, Vec::new(), 1, true, true, 0)
            .expect("join");
        sm.on_connected(50).expect("conn");
        sm.update_subscriptions(2).expect("last_n=2");

        let roster = RoomRoster {
            group_id: Bytes::copy_from_slice(group_id.as_bytes()),
            mls_epoch: 1,
            participants: vec![
                proto_participant(local, true, false),
                proto_participant(peer_a, true, false),
                proto_participant(peer_b, true, true), // screen share
                proto_participant(peer_c, true, false),
            ],
            active_speaker_account: Bytes::copy_from_slice(peer_c.account_id.as_bytes()),
            active_speaker_device: Bytes::copy_from_slice(peer_c.device_id.as_bytes()),
        };

        let actions = sm.on_roster_update(&roster).expect("roster");
        match &actions[0] {
            GroupCallAction::UpdateSubscriptions(sub) => {
                assert_eq!(sub.last_n, 2);
                assert_eq!(sub.subscriptions.len(), 2);
                // Active speaker peer_c first, screen-sharer peer_b second; local excluded.
                assert_eq!(
                    sub.subscriptions[0].target_account.as_ref(),
                    peer_c.account_id.as_bytes()
                );
                assert_eq!(sub.subscriptions[0].max_layer, SimulcastLayer::High as i32);
                assert_eq!(
                    sub.subscriptions[1].target_account.as_ref(),
                    peer_b.account_id.as_bytes()
                );
                assert_eq!(sub.subscriptions[1].max_layer, SimulcastLayer::High as i32);
            }
            other => panic!("unexpected: {other:?}"),
        }

        // Pin peer_a -> pinned participant takes slot 0.
        match sm.pin_participant(Some(peer_a)).expect("pin") {
            GroupCallAction::UpdateSubscriptions(sub) => {
                assert_eq!(
                    sub.subscriptions[0].target_account.as_ref(),
                    peer_a.account_id.as_bytes()
                );
                assert!(sub.subscriptions[0].pinned);
                assert_eq!(
                    sub.subscriptions[1].target_account.as_ref(),
                    peer_c.account_id.as_bytes()
                );
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn member_evicted_handles_peer_and_self_eviction() {
        let local = ep();
        let peer_a = ep();
        let group_id = ConversationId::new_v7();
        let mut sm = GroupCallStateMachine::new(local);
        sm.join(group_id, Vec::new(), 1, true, true, 0)
            .expect("join");
        sm.on_connected(50).expect("conn");

        let roster = RoomRoster {
            group_id: Bytes::copy_from_slice(group_id.as_bytes()),
            mls_epoch: 1,
            participants: vec![
                proto_participant(local, true, false),
                proto_participant(peer_a, true, false),
            ],
            active_speaker_account: Bytes::new(),
            active_speaker_device: Bytes::new(),
        };
        sm.on_roster_update(&roster).expect("roster");
        sm.pin_participant(Some(peer_a)).expect("pin");

        // Peer eviction drops peer from roster and clears pin.
        let peer_evict = MemberEvicted {
            group_id: Bytes::copy_from_slice(group_id.as_bytes()),
            evicted_account: Bytes::copy_from_slice(peer_a.account_id.as_bytes()),
            evicted_device: Bytes::copy_from_slice(peer_a.device_id.as_bytes()),
            new_mls_epoch: 2,
            reason: "membership_removed".into(),
        };
        let actions = sm.on_member_evicted(&peer_evict, 200).expect("peer evict");
        assert!(matches!(
            actions[0],
            GroupCallAction::DropPeerReceiver { peer, .. } if peer == peer_a
        ));
        assert!(sm.pinned().is_none());
        assert_eq!(sm.roster().len(), 1);

        // Self eviction transitions cleanly to Evicted and tears down media.
        let self_evict = MemberEvicted {
            group_id: Bytes::copy_from_slice(group_id.as_bytes()),
            evicted_account: Bytes::copy_from_slice(local.account_id.as_bytes()),
            evicted_device: Bytes::new(),
            new_mls_epoch: 3,
            reason: "membership_removed".into(),
        };
        let actions = sm.on_member_evicted(&self_evict, 300).expect("self evict");
        assert!(matches!(actions[0], GroupCallAction::TeardownMedia { .. }));
        assert!(matches!(
            sm.state(),
            GroupCallState::Evicted {
                new_mls_epoch: 3,
                ..
            }
        ));
        assert!(sm.roster().is_empty());
    }
}
