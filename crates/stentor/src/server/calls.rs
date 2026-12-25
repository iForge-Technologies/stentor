//! 1:1 call signaling registry, two-stage atomic accept CAS, and TURN credential endpoint.
//!
//! **Blind server invariant (ADR-0016):** this module inspects only `call_id`,
//! `target_account`, `target_device`, and `CallSignalKind`. It never parses,
//! logs, or persists `CallSignal.ciphertext`.

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use dashmap::DashMap;
use serde::Serialize;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use stentor_core::{AccountId, CallId, DeviceId, Redacted, config::TurnsMode};
use stentor_proto::{
    self as proto, CallSignal, CallSignalKind, encode_envelope, envelope, make_envelope,
    validate_uuid_bytes,
};
use tracing::{debug, warn};

use crate::server::{AppState, auth::require_auth, hub::PushResult, turn};

/// Default upper bound on concurrent in-memory call sessions.
pub const MAX_ACTIVE_CALLS: usize = 16_384;

/// Lifecycle state of a server-tracked 1:1 call session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallSessionState {
    /// Stage 1: ringing callee device(s), awaiting atomic first `ACCEPT`.
    Ringing,
    /// Stage 2: accepted by winning device; direct signaling pinned.
    Accepted {
        /// Winning callee device ID.
        winner_device: DeviceId,
    },
    /// Terminal state.
    Ended,
}

/// Ephemeral call metadata held in [`CallRegistry`] (strictly blind — zero SDP/ICE/ciphertext).
#[derive(Debug, Clone)]
pub struct ActiveCall {
    /// Call session UUIDv7.
    pub call_id: CallId,
    /// Initiating account ID.
    pub caller_account: AccountId,
    /// Initiating device ID.
    pub caller_device: DeviceId,
    /// Target callee account ID.
    pub callee_account: AccountId,
    /// Callee devices notified during Stage 1 `RING`.
    pub ringing_devices: Vec<DeviceId>,
    /// Callee devices that have sent `DECLINE`.
    pub declined_devices: Vec<DeviceId>,
    /// Callee devices that have reported `BUSY`.
    pub busy_devices: Vec<DeviceId>,
    /// Winning callee device once accepted.
    pub accepted_device: Option<DeviceId>,
    /// Current state.
    pub state: CallSessionState,
    /// Creation timestamp (ms since Unix epoch).
    pub created_at_ms: u64,
}

/// Outcome of an atomic first-`Accept`-wins compare-and-set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcceptClaim {
    /// This device won the accept race.
    Won {
        /// Caller account to notify.
        caller_account: AccountId,
        /// Caller device to notify.
        caller_device: DeviceId,
        /// Callee account owning the sibling devices.
        callee_account: AccountId,
        /// Other callee devices that must receive `ANSWERED_ELSEWHERE` + cancel push.
        sibling_devices: Vec<DeviceId>,
    },
    /// Another callee device already won the accept race.
    AlreadyClaimed {
        /// Callee account ID.
        callee_account: AccountId,
        /// Winning callee device ID.
        winner_device: DeviceId,
    },
    /// Call session was not found or has already ended.
    NotFound,
}

/// Outcome of recording a `DECLINE` or `BUSY` from one callee device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RejectOutcome {
    /// Other callee devices are still ringing; wait before ending the call.
    StillRinging,
    /// Every notified callee device rejected/busy; caller should be notified and call ended.
    AllRejected {
        /// Caller account ID.
        caller_account: AccountId,
        /// Caller device ID.
        caller_device: DeviceId,
        /// Callee account ID.
        callee_account: AccountId,
        /// True if at least one callee device reported `BUSY`.
        any_busy: bool,
        /// All notified callee devices (for content-free cancel push).
        all_callee_devices: Vec<DeviceId>,
    },
}

/// Bounded in-memory registry of active 1:1 call signaling sessions.
#[derive(Clone)]
pub struct CallRegistry {
    calls: Arc<DashMap<Vec<u8>, ActiveCall>>,
    max_calls: usize,
}

impl Default for CallRegistry {
    fn default() -> Self {
        Self::new(MAX_ACTIVE_CALLS)
    }
}

impl CallRegistry {
    /// Create a new bounded call registry.
    #[must_use]
    pub fn new(max_calls: usize) -> Self {
        Self {
            calls: Arc::new(DashMap::new()),
            max_calls: max_calls.max(1),
        }
    }

    /// Register a new Stage 1 `RING` session. Returns `false` if duplicate or at capacity.
    pub fn register_ring(
        &self,
        call_id: CallId,
        caller_account: AccountId,
        caller_device: DeviceId,
        callee_account: AccountId,
        callee_devices: Vec<DeviceId>,
        now_ms: u64,
    ) -> bool {
        use dashmap::mapref::entry::Entry;
        if self.calls.len() >= self.max_calls {
            return false;
        }
        let key = call_id.to_vec();
        match self.calls.entry(key) {
            Entry::Occupied(_) => false,
            Entry::Vacant(vac) => {
                vac.insert(ActiveCall {
                    call_id,
                    caller_account,
                    caller_device,
                    callee_account,
                    ringing_devices: callee_devices,
                    declined_devices: Vec::new(),
                    busy_devices: Vec::new(),
                    accepted_device: None,
                    state: CallSessionState::Ringing,
                    created_at_ms: now_ms,
                });
                metrics::gauge!("stentor_calls_active").set(self.calls.len() as f64);
                true
            }
        }
    }

    /// Atomically claim acceptance of a ringing call (first-`Accept`-wins CAS).
    pub fn claim_accept(&self, call_id: &[u8], device_id: DeviceId) -> AcceptClaim {
        let Some(mut entry) = self.calls.get_mut(call_id) else {
            return AcceptClaim::NotFound;
        };
        let call = entry.value_mut();
        match call.state {
            CallSessionState::Ringing => {
                call.state = CallSessionState::Accepted {
                    winner_device: device_id,
                };
                call.accepted_device = Some(device_id);
                let sibling_devices = call
                    .ringing_devices
                    .iter()
                    .copied()
                    .filter(|d| *d != device_id)
                    .collect();
                AcceptClaim::Won {
                    caller_account: call.caller_account,
                    caller_device: call.caller_device,
                    callee_account: call.callee_account,
                    sibling_devices,
                }
            }
            CallSessionState::Accepted { winner_device } => AcceptClaim::AlreadyClaimed {
                callee_account: call.callee_account,
                winner_device,
            },
            CallSessionState::Ended => AcceptClaim::NotFound,
        }
    }

    /// Record a `DECLINE` or `BUSY` signal from a callee device while ringing.
    pub fn record_decline_or_busy(
        &self,
        call_id: &[u8],
        device_id: DeviceId,
        is_busy: bool,
    ) -> Option<RejectOutcome> {
        let remove_info = {
            let mut entry = self.calls.get_mut(call_id)?;
            let call = entry.value_mut();
            if call.state != CallSessionState::Ringing {
                return None;
            }
            if is_busy {
                if !call.busy_devices.contains(&device_id) {
                    call.busy_devices.push(device_id);
                }
            } else if !call.declined_devices.contains(&device_id) {
                call.declined_devices.push(device_id);
            }
            let remaining = call
                .ringing_devices
                .iter()
                .any(|d| !call.declined_devices.contains(d) && !call.busy_devices.contains(d));
            if remaining {
                None
            } else {
                call.state = CallSessionState::Ended;
                Some((
                    call.caller_account,
                    call.caller_device,
                    call.callee_account,
                    !call.busy_devices.is_empty(),
                    call.ringing_devices.clone(),
                ))
            }
        };

        if let Some((caller_account, caller_device, callee_account, any_busy, all_callee_devices)) =
            remove_info
        {
            self.calls.remove(call_id);
            metrics::gauge!("stentor_calls_active").set(self.calls.len() as f64);
            Some(RejectOutcome::AllRejected {
                caller_account,
                caller_device,
                callee_account,
                any_busy,
                all_callee_devices,
            })
        } else {
            Some(RejectOutcome::StillRinging)
        }
    }

    /// End and remove a call session from the registry.
    pub fn end_call(&self, call_id: &[u8]) -> Option<ActiveCall> {
        let removed = self.calls.remove(call_id).map(|(_, v)| v);
        metrics::gauge!("stentor_calls_active").set(self.calls.len() as f64);
        removed
    }

    /// Look up a snapshot of an active call session.
    #[must_use]
    pub fn get(&self, call_id: &[u8]) -> Option<ActiveCall> {
        self.calls.get(call_id).map(|e| e.value().clone())
    }

    /// Return the current number of tracked calls.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.calls.len()
    }

    /// Evict ringing calls whose age exceeds `ring_timeout_ms`.
    pub fn evict_expired(&self, now_ms: u64, ring_timeout_ms: u64) -> Vec<ActiveCall> {
        let expired_keys: Vec<Vec<u8>> = self
            .calls
            .iter()
            .filter(|e| {
                e.value().state == CallSessionState::Ringing
                    && now_ms.saturating_sub(e.value().created_at_ms) >= ring_timeout_ms
            })
            .map(|e| e.key().clone())
            .collect();
        let mut out = Vec::with_capacity(expired_keys.len());
        for k in expired_keys {
            if let Some((_, call)) = self.calls.remove(&k) {
                out.push(call);
            }
        }
        if !out.is_empty() {
            metrics::gauge!("stentor_calls_active").set(self.calls.len() as f64);
        }
        out
    }
}

/// JSON response for `POST /v1/calls/turn-credentials`.
#[derive(Serialize)]
pub struct TurnCredentialsResponse {
    /// STUN/TURN/TURNS server URIs derived from server configuration.
    pub uris: Vec<String>,
    /// Ephemeral `draft-uberti-behave-turn-rest-00` username.
    pub username: String,
    /// Ephemeral HMAC-SHA1 password (base64).
    pub password: String,
    /// Credential TTL in seconds.
    pub ttl_secs: u64,
    /// Unix expiration timestamp in seconds.
    pub expires_at_secs: u64,
    /// Configured TURNS TLS topology mode.
    pub turns_mode: TurnsMode,
}

impl std::fmt::Debug for TurnCredentialsResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TurnCredentialsResponse")
            .field("uris", &self.uris)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("ttl_secs", &self.ttl_secs)
            .field("expires_at_secs", &self.expires_at_secs)
            .field("turns_mode", &self.turns_mode)
            .finish()
    }
}

fn extract_port(addr: &str) -> Option<u16> {
    if let Ok(sock) = addr.parse::<SocketAddr>() {
        return Some(sock.port());
    }
    addr.rsplit_once(':')?.1.parse::<u16>().ok()
}

fn format_uri_host(public_ip: &str) -> String {
    if public_ip.contains(':') && !public_ip.starts_with('[') {
        format!("[{public_ip}]")
    } else {
        public_ip.to_string()
    }
}

/// `POST /v1/calls/turn-credentials` — requires Bearer authentication.
pub async fn turn_credentials_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let ctx = match require_auth(&state, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };

    let cfg = &state.config.calls;
    let host = format_uri_host(&cfg.public_ip);
    let mut uris = Vec::with_capacity(4);
    if let Some(udp_port) = extract_port(&cfg.turn_listen_udp) {
        uris.push(format!("stun:{host}:{udp_port}"));
        uris.push(format!("turn:{host}:{udp_port}?transport=udp"));
    }
    if let Some(tcp_port) = extract_port(&cfg.turn_listen_tcp) {
        uris.push(format!("turn:{host}:{tcp_port}?transport=tcp"));
    }
    if cfg.turns_mode != TurnsMode::Off
        && let Some(turns_port) = extract_port(&cfg.turns_listen)
    {
        uris.push(format!("turns:{host}:{turns_port}?transport=tcp"));
    }

    let now_secs = state.clock.now_ms() / 1_000;
    let creds = turn::generate_turn_credentials(
        state.turn_secret.as_slice(),
        ctx.account_id,
        cfg.credential_ttl_secs,
        now_secs,
    );

    metrics::counter!("stentor_turn_credentials_issued_total").increment(1);
    (
        StatusCode::OK,
        Json(TurnCredentialsResponse {
            uris,
            username: creds.username,
            password: creds.password,
            ttl_secs: creds.ttl_secs,
            expires_at_secs: creds.expires_at_secs,
            turns_mode: cfg.turns_mode,
        }),
    )
        .into_response()
}

fn encode_call_frame(
    state: &AppState,
    sender_account: AccountId,
    sender_device: DeviceId,
    call_id: CallId,
    kind: CallSignalKind,
    ciphertext: Bytes,
) -> Option<Bytes> {
    let call_id_bytes = Bytes::copy_from_slice(call_id.as_bytes());
    let env = make_envelope(
        call_id_bytes.clone(),
        envelope::Body::CallSignal(CallSignal {
            call_id: call_id_bytes,
            target_device: Bytes::copy_from_slice(sender_device.as_bytes()),
            ciphertext,
            kind: kind as i32,
            target_account: Bytes::copy_from_slice(sender_account.as_bytes()),
        }),
    );
    encode_envelope(&env, state.config.gateway.max_frame_bytes).ok()
}

fn send_call_frame(
    state: &AppState,
    dest_device: DeviceId,
    sender_account: AccountId,
    sender_device: DeviceId,
    call_id: CallId,
    kind: CallSignalKind,
    ciphertext: Bytes,
) -> PushResult {
    // On relayed outbound frames, target_account/target_device identify the authenticated sender
    // so recipients can correlate glare tie-breaking and pin the Stage 2 winner device.
    let Some(frame) = encode_call_frame(
        state,
        sender_account,
        sender_device,
        call_id,
        kind,
        ciphertext,
    ) else {
        return PushResult::Backpressure;
    };
    state.hub.try_send(dest_device, frame)
}

fn send_ws_error(
    state: &AppState,
    dest_device: DeviceId,
    req_id: Bytes,
    code: proto::ErrorCode,
    message: impl Into<String>,
) {
    let env = make_envelope(
        req_id,
        envelope::Body::Error(proto::Error {
            code: code as i32,
            message: message.into(),
            retryable: false,
            retry_after_ms: 0,
        }),
    );
    if let Ok(frame) = encode_envelope(&env, state.config.gateway.max_frame_bytes) {
        let _ = state.hub.try_send(dest_device, frame);
    }
}

/// Handle an inbound WebSocket `CallSignal` on the priority lane (strictly blind to `ciphertext`).
pub async fn handle_ws_call_signal(
    state: &AppState,
    sender_account: AccountId,
    sender_device: DeviceId,
    req_id: Bytes,
    signal: CallSignal,
) {
    let call_id = match validate_uuid_bytes("call_id", &signal.call_id) {
        Ok(bytes) => CallId::from_bytes(bytes),
        Err(err) => {
            send_ws_error(
                state,
                sender_device,
                req_id,
                proto::ErrorCode::InvalidFrame,
                err.to_string(),
            );
            return;
        }
    };

    let kind = CallSignalKind::try_from(signal.kind).unwrap_or(CallSignalKind::Unspecified);
    let ciphertext = signal.ciphertext;
    let now_ms = state.clock.now_ms();

    // Opportunistic eviction of expired rings so long-lived servers stay bounded.
    let ring_timeout_ms = state.config.calls.ring_timeout_secs.saturating_mul(1_000);
    let expired = state.call_registry.evict_expired(now_ms, ring_timeout_ms);
    for call in expired {
        for dev in &call.ringing_devices {
            let _ = send_call_frame(
                state,
                *dev,
                call.caller_account,
                call.caller_device,
                call.call_id,
                CallSignalKind::Hangup,
                Bytes::new(),
            );
        }
        let _ = send_call_frame(
            state,
            call.caller_device,
            call.callee_account,
            DeviceId::from_bytes([0u8; 16]),
            call.call_id,
            CallSignalKind::Hangup,
            Bytes::new(),
        );
        if !call.ringing_devices.is_empty() {
            let _ = state
                .wake_notifier
                .notify_call_cancel(call.callee_account, &call.ringing_devices, call.call_id)
                .await;
        }
    }

    match kind {
        CallSignalKind::Ring => {
            metrics::counter!("stentor_call_signals_total", "kind" => "ring").increment(1);
            let target_account = match validate_uuid_bytes("target_account", &signal.target_account)
            {
                Ok(b) => AccountId::from_bytes(b),
                Err(err) => {
                    send_ws_error(
                        state,
                        sender_device,
                        req_id,
                        proto::ErrorCode::InvalidFrame,
                        err.to_string(),
                    );
                    return;
                }
            };

            let mut dev_set: HashSet<DeviceId> = state
                .hub
                .online_devices_for(target_account)
                .into_iter()
                .collect();
            if let Ok(stored) = state.storage.list_active_devices(target_account).await {
                dev_set.extend(stored);
            }
            dev_set.remove(&sender_device);
            let target_devices: Vec<DeviceId> = dev_set.into_iter().collect();

            if !state.call_registry.register_ring(
                call_id,
                sender_account,
                sender_device,
                target_account,
                target_devices.clone(),
                now_ms,
            ) {
                send_ws_error(
                    state,
                    sender_device,
                    req_id,
                    proto::ErrorCode::RateLimited,
                    "call registry full or duplicate call_id",
                );
                return;
            }

            debug!(
                call = %Redacted(call_id.as_bytes()),
                targets = target_devices.len(),
                "fanning out call RING"
            );

            if let Some(frame) = encode_call_frame(
                state,
                sender_account,
                sender_device,
                call_id,
                CallSignalKind::Ring,
                ciphertext,
            ) {
                for dev in &target_devices {
                    let _ = state.hub.try_send(*dev, frame.clone());
                }
            }

            if !target_devices.is_empty() {
                let expires_secs = u32::try_from(state.config.calls.ring_timeout_secs)
                    .unwrap_or(45)
                    .max(1);
                if let Err(err) = state
                    .wake_notifier
                    .notify_call_ring(target_account, &target_devices, call_id, expires_secs)
                    .await
                {
                    warn!(error = %err, "content-free call ring wake notification failed");
                }
            }
        }
        CallSignalKind::Accept => {
            metrics::counter!("stentor_call_signals_total", "kind" => "accept").increment(1);
            match state
                .call_registry
                .claim_accept(call_id.as_bytes(), sender_device)
            {
                AcceptClaim::Won {
                    caller_account: _,
                    caller_device,
                    callee_account,
                    sibling_devices,
                } => {
                    let _ = send_call_frame(
                        state,
                        caller_device,
                        sender_account,
                        sender_device,
                        call_id,
                        CallSignalKind::Accept,
                        ciphertext,
                    );
                    for sibling in &sibling_devices {
                        let _ = send_call_frame(
                            state,
                            *sibling,
                            sender_account,
                            sender_device,
                            call_id,
                            CallSignalKind::AnsweredElsewhere,
                            Bytes::new(),
                        );
                    }
                    if !sibling_devices.is_empty() {
                        let _ = state
                            .wake_notifier
                            .notify_call_cancel(callee_account, &sibling_devices, call_id)
                            .await;
                    }
                }
                AcceptClaim::AlreadyClaimed {
                    callee_account: _,
                    winner_device,
                } => {
                    let _ = send_call_frame(
                        state,
                        sender_device,
                        sender_account,
                        winner_device,
                        call_id,
                        CallSignalKind::AnsweredElsewhere,
                        Bytes::new(),
                    );
                }
                AcceptClaim::NotFound => {
                    send_ws_error(
                        state,
                        sender_device,
                        req_id,
                        proto::ErrorCode::NotFound,
                        "call not found or already ended",
                    );
                }
            }
        }
        CallSignalKind::Decline | CallSignalKind::Busy => {
            let is_busy = kind == CallSignalKind::Busy;
            let metric_kind = if is_busy { "busy" } else { "decline" };
            metrics::counter!("stentor_call_signals_total", "kind" => metric_kind).increment(1);
            match state.call_registry.record_decline_or_busy(
                call_id.as_bytes(),
                sender_device,
                is_busy,
            ) {
                Some(RejectOutcome::StillRinging) => {}
                Some(RejectOutcome::AllRejected {
                    caller_account: _,
                    caller_device,
                    callee_account,
                    any_busy,
                    all_callee_devices,
                }) => {
                    let out_kind = if any_busy {
                        CallSignalKind::Busy
                    } else {
                        CallSignalKind::Decline
                    };
                    let _ = send_call_frame(
                        state,
                        caller_device,
                        sender_account,
                        sender_device,
                        call_id,
                        out_kind,
                        ciphertext,
                    );
                    if !all_callee_devices.is_empty() {
                        let _ = state
                            .wake_notifier
                            .notify_call_cancel(callee_account, &all_callee_devices, call_id)
                            .await;
                    }
                }
                None => {
                    route_direct(
                        state,
                        sender_account,
                        sender_device,
                        call_id,
                        kind,
                        &signal.target_device,
                        &signal.target_account,
                        ciphertext,
                    );
                }
            }
        }
        CallSignalKind::Hangup => {
            metrics::counter!("stentor_call_signals_total", "kind" => "hangup").increment(1);
            if let Some(call) = state.call_registry.end_call(call_id.as_bytes()) {
                match call.state {
                    CallSessionState::Ringing => {
                        for dev in &call.ringing_devices {
                            if *dev != sender_device {
                                let _ = send_call_frame(
                                    state,
                                    *dev,
                                    sender_account,
                                    sender_device,
                                    call_id,
                                    CallSignalKind::Hangup,
                                    ciphertext.clone(),
                                );
                            }
                        }
                        if sender_device != call.caller_device {
                            let _ = send_call_frame(
                                state,
                                call.caller_device,
                                sender_account,
                                sender_device,
                                call_id,
                                CallSignalKind::Hangup,
                                ciphertext,
                            );
                        }
                        if !call.ringing_devices.is_empty() {
                            let _ = state
                                .wake_notifier
                                .notify_call_cancel(
                                    call.callee_account,
                                    &call.ringing_devices,
                                    call_id,
                                )
                                .await;
                        }
                    }
                    CallSessionState::Accepted { winner_device } => {
                        let peer_dev = if sender_device == call.caller_device {
                            winner_device
                        } else {
                            call.caller_device
                        };
                        let _ = send_call_frame(
                            state,
                            peer_dev,
                            sender_account,
                            sender_device,
                            call_id,
                            CallSignalKind::Hangup,
                            ciphertext,
                        );
                    }
                    CallSessionState::Ended => {}
                }
            } else {
                route_direct(
                    state,
                    sender_account,
                    sender_device,
                    call_id,
                    CallSignalKind::Hangup,
                    &signal.target_device,
                    &signal.target_account,
                    ciphertext,
                );
            }
        }
        other => {
            metrics::counter!("stentor_call_signals_total", "kind" => "direct").increment(1);
            route_direct(
                state,
                sender_account,
                sender_device,
                call_id,
                other,
                &signal.target_device,
                &signal.target_account,
                ciphertext,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn route_direct(
    state: &AppState,
    sender_account: AccountId,
    sender_device: DeviceId,
    call_id: CallId,
    kind: CallSignalKind,
    raw_target_device: &[u8],
    raw_target_account: &[u8],
    ciphertext: Bytes,
) {
    if !raw_target_device.is_empty() {
        if let Ok(dev_bytes) = validate_uuid_bytes("target_device", raw_target_device) {
            let dest = DeviceId::from_bytes(dev_bytes);
            let _ = send_call_frame(
                state,
                dest,
                sender_account,
                sender_device,
                call_id,
                kind,
                ciphertext,
            );
        }
        return;
    }

    if !raw_target_account.is_empty()
        && let Ok(acc_bytes) = validate_uuid_bytes("target_account", raw_target_account)
    {
        let target_account = AccountId::from_bytes(acc_bytes);
        for dev in state.hub.online_devices_for(target_account) {
            if dev != sender_device {
                let _ = send_call_frame(
                    state,
                    dev,
                    sender_account,
                    sender_device,
                    call_id,
                    kind,
                    ciphertext.clone(),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn call_registry_first_accept_wins_and_lists_siblings() {
        let reg = CallRegistry::new(16);
        let call_id = CallId::new_v7();
        let caller_acc = AccountId::new_v7();
        let caller_dev = DeviceId::new_v7();
        let callee_acc = AccountId::new_v7();
        let d1 = DeviceId::new_v7();
        let d2 = DeviceId::new_v7();
        let d3 = DeviceId::new_v7();

        assert!(reg.register_ring(
            call_id,
            caller_acc,
            caller_dev,
            callee_acc,
            vec![d1, d2, d3],
            1_000,
        ));
        assert!(!reg.register_ring(call_id, caller_acc, caller_dev, callee_acc, vec![d1], 1_001,));

        let claim1 = reg.claim_accept(call_id.as_bytes(), d2);
        assert_eq!(
            claim1,
            AcceptClaim::Won {
                caller_account: caller_acc,
                caller_device: caller_dev,
                callee_account: callee_acc,
                sibling_devices: vec![d1, d3],
            }
        );

        let claim2 = reg.claim_accept(call_id.as_bytes(), d1);
        assert_eq!(
            claim2,
            AcceptClaim::AlreadyClaimed {
                callee_account: callee_acc,
                winner_device: d2,
            }
        );

        assert_eq!(
            reg.claim_accept(CallId::new_v7().as_bytes(), d1),
            AcceptClaim::NotFound
        );
    }

    #[test]
    fn call_registry_decline_and_busy_wait_until_all_devices_respond() {
        let reg = CallRegistry::new(16);
        let call_id = CallId::new_v7();
        let caller_acc = AccountId::new_v7();
        let caller_dev = DeviceId::new_v7();
        let callee_acc = AccountId::new_v7();
        let d1 = DeviceId::new_v7();
        let d2 = DeviceId::new_v7();

        reg.register_ring(
            call_id,
            caller_acc,
            caller_dev,
            callee_acc,
            vec![d1, d2],
            1_000,
        );
        assert_eq!(
            reg.record_decline_or_busy(call_id.as_bytes(), d1, false),
            Some(RejectOutcome::StillRinging)
        );
        assert_eq!(
            reg.record_decline_or_busy(call_id.as_bytes(), d2, true),
            Some(RejectOutcome::AllRejected {
                caller_account: caller_acc,
                caller_device: caller_dev,
                callee_account: callee_acc,
                any_busy: true,
                all_callee_devices: vec![d1, d2],
            })
        );
        assert_eq!(reg.active_count(), 0);
    }

    #[test]
    fn call_registry_evicts_expired_rings_only() {
        let reg = CallRegistry::new(16);
        let c1 = CallId::new_v7();
        let c2 = CallId::new_v7();
        let acc = AccountId::new_v7();
        let dev = DeviceId::new_v7();

        reg.register_ring(c1, acc, dev, acc, vec![dev], 1_000);
        reg.register_ring(c2, acc, dev, acc, vec![dev], 5_000);
        let _ = reg.claim_accept(c1.as_bytes(), dev); // accepted calls must not expire as rings

        let evicted = reg.evict_expired(50_000, 40_000);
        assert_eq!(evicted.len(), 1);
        assert_eq!(evicted[0].call_id, c2);
        assert_eq!(reg.active_count(), 1);
    }
}
