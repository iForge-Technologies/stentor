//! Content-free push dispatcher, coalescing, pruning, metrics, and HTTP routes (Phase 9).
//!
//! Enforces the blind-server invariant across all push providers:
//! - Only opaque wake signals (`type: "wake"`, `kind`, optional `call_id` for calls)
//!   are ever dispatched.
//! - Per-device coalescing suppresses burst `MessageWake` storms while allowing
//!   `CallRing` and `CallCancel` to bypass coalescing immediately.
//! - `PushError::EndpointGone` (HTTP 404/410) automatically prunes the stale
//!   registration row from [`stentor_storage::PushStore`].
//! - Prometheus metrics carry only bounded static labels (`provider`, `kind`, `reason`).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use dashmap::{DashMap, mapref::entry::Entry};
use serde::{Deserialize, Serialize};
use stentor_core::{
    AccountId, CallId, Clock, DeviceId,
    config::PushConfig,
    push::{
        CallWakeNotifier, PushError, PushFuture, PushKind, PushOutcome, PushPayload, PushProvider,
        PushTarget,
    },
};
use stentor_storage::{PushRegistrationRecord, Storage};
use tracing::{debug, warn};

use crate::server::AppState;
use crate::server::auth::require_auth;
use crate::server::push_providers::{
    apns::ApnsProvider,
    fcm::FcmProvider,
    http_client::{HttpPushClient, validate_registration_url},
    unifiedpush::UnifiedPushProvider,
    webpush::WebPushProvider,
};

const MAX_ENDPOINT_PAYLOAD_BYTES: usize = 4_096;
const MAX_FCM_TOKEN_BYTES: usize = 4_096;
const MAX_APNS_TOKEN_BYTES: usize = 512;

fn kind_label(kind: PushKind) -> &'static str {
    match kind {
        PushKind::MessageWake => "message_wake",
        PushKind::CallRing => "call_ring",
        PushKind::CallCancel => "call_cancel",
    }
}

fn provider_label(provider: &str) -> &'static str {
    match provider {
        "webpush" => "webpush",
        "unifiedpush" => "unifiedpush",
        "fcm" => "fcm",
        "apns" => "apns",
        _ => "unknown",
    }
}

fn error_reason(err: &PushError) -> &'static str {
    match err {
        PushError::EndpointGone => "endpoint_gone",
        PushError::RateLimited { .. } => "rate_limited",
        PushError::Disabled => "disabled",
        PushError::InvalidTarget(_) => "invalid_target",
        PushError::Transport(_) => "transport",
    }
}

/// Dispatcher routing content-free wake signals to configured push providers.
pub struct PushDispatcher {
    config: Arc<PushConfig>,
    storage: Arc<dyn Storage>,
    clock: Arc<dyn Clock>,
    providers: HashMap<String, Arc<dyn PushProvider>>,
    last_message_wake_ms: DashMap<DeviceId, u64>,
}

impl PushDispatcher {
    /// Build a [`PushDispatcher`] from server configuration.
    ///
    /// Adapters that are not explicitly enabled (including FCM and APNs) are
    /// never instantiated.
    #[must_use]
    pub fn from_config(
        config: Arc<PushConfig>,
        storage: Arc<dyn Storage>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        let mut providers: HashMap<String, Arc<dyn PushProvider>> = HashMap::new();

        if config.enabled {
            let client = HttpPushClient::new(
                Duration::from_secs(config.http_timeout_secs),
                config.max_retries,
                config.allow_private_endpoints,
            );

            let wants_provider = |name: &str| {
                config
                    .providers
                    .iter()
                    .any(|p| p.trim().eq_ignore_ascii_case(name))
            };

            if wants_provider("webpush")
                && let (Some(priv_key), Some(subject)) = (
                    config.push_vapid_private_key.as_deref(),
                    config.push_vapid_subject.as_deref(),
                )
            {
                match WebPushProvider::new(
                    client.clone(),
                    clock.clone(),
                    priv_key,
                    config.push_vapid_public_key.as_deref(),
                    subject.to_string(),
                ) {
                    Ok(p) => {
                        providers.insert("webpush".to_string(), Arc::new(p));
                    }
                    Err(err) => {
                        warn!(error = %err, "webpush provider disabled due to invalid configuration");
                    }
                }
            }

            if config.push_unifiedpush_enabled && wants_provider("unifiedpush") {
                providers.insert(
                    "unifiedpush".to_string(),
                    Arc::new(UnifiedPushProvider::new(
                        client.clone(),
                        config.push_unifiedpush_max_endpoint_bytes,
                        config.allow_private_endpoints,
                    )),
                );
            }

            if config.push_fcm_enabled {
                match FcmProvider::new(
                    client.clone(),
                    config.push_fcm_project_id.as_deref(),
                    config.push_fcm_endpoint_url.as_deref(),
                    config.push_fcm_bearer_token.as_deref(),
                    config.allow_private_endpoints,
                ) {
                    Ok(p) => {
                        providers.insert("fcm".to_string(), Arc::new(p));
                    }
                    Err(err) => {
                        warn!(error = %err, "fcm provider disabled due to incomplete configuration");
                    }
                }
            }

            if config.push_apns_enabled {
                match ApnsProvider::new(
                    client,
                    clock.clone(),
                    config.push_apns_endpoint_url.as_deref(),
                    config.push_apns_sandbox,
                    config.push_apns_topic.as_deref(),
                    config.push_apns_team_id.as_deref(),
                    config.push_apns_key_id.as_deref(),
                    config.push_apns_private_key_pem.as_deref(),
                    config.push_apns_bearer_token.as_deref(),
                    config.allow_private_endpoints,
                ) {
                    Ok(p) => {
                        providers.insert("apns".to_string(), Arc::new(p));
                    }
                    Err(err) => {
                        warn!(error = %err, "apns provider disabled due to incomplete configuration");
                    }
                }
            }
        }

        Self {
            config,
            storage,
            clock,
            providers,
            last_message_wake_ms: DashMap::new(),
        }
    }

    /// Return whether a given provider adapter is currently active.
    #[must_use]
    pub fn has_provider(&self, provider: &str) -> bool {
        self.providers.contains_key(provider)
    }

    fn should_coalesce_message_wake(&self, device_id: DeviceId, now_ms: u64) -> bool {
        let window_ms = self.config.coalesce_window_ms;
        if window_ms == 0 {
            return false;
        }
        match self.last_message_wake_ms.entry(device_id) {
            Entry::Occupied(mut occ) => {
                let prev = *occ.get();
                if now_ms >= prev && now_ms.saturating_sub(prev) < window_ms {
                    true
                } else {
                    occ.insert(now_ms);
                    false
                }
            }
            Entry::Vacant(vac) => {
                vac.insert(now_ms);
                false
            }
        }
    }

    /// Dispatch a content-free [`PushPayload`] to the given target devices.
    ///
    /// Returns the count of wakes accepted by upstream providers.
    pub async fn dispatch_to_devices(&self, devices: &[DeviceId], payload: &PushPayload) -> usize {
        if !self.config.enabled || devices.is_empty() {
            return 0;
        }
        if let Err(err) = payload.validate_content_free() {
            warn!(error = %err, "refused to dispatch invalid push payload");
            return 0;
        }

        let registrations = match self
            .storage
            .list_push_registrations_for_devices(devices)
            .await
        {
            Ok(regs) => regs,
            Err(err) => {
                warn!(error = %err, "failed to load push registrations");
                return 0;
            }
        };

        let k_label = kind_label(payload.kind);
        let now_ms = self.clock.now_ms();
        let mut accepted = 0usize;

        for reg in registrations {
            let p_label = provider_label(&reg.provider);

            // Message wakes are coalesced per device; call wakes always bypass coalescing.
            if payload.kind == PushKind::MessageWake
                && self.should_coalesce_message_wake(reg.device_id, now_ms)
            {
                metrics::counter!(
                    "stentor_push_coalesced_total",
                    "provider" => p_label,
                    "kind" => k_label,
                )
                .increment(1);
                continue;
            }

            let Some(adapter) = self.providers.get(&reg.provider) else {
                metrics::counter!(
                    "stentor_push_failed_total",
                    "provider" => p_label,
                    "kind" => k_label,
                    "reason" => "disabled",
                )
                .increment(1);
                continue;
            };

            let target = PushTarget {
                account_id: reg.account_id,
                device_id: reg.device_id,
                provider: reg.provider,
                endpoint_payload: reg.endpoint_payload,
            };

            match adapter.send(&target, payload).await {
                Ok(PushOutcome::Accepted) => {
                    accepted += 1;
                    metrics::counter!(
                        "stentor_push_sent_total",
                        "provider" => p_label,
                        "kind" => k_label,
                    )
                    .increment(1);
                }
                Ok(PushOutcome::Skipped | PushOutcome::Dropped) => {}
                Err(err) => {
                    let reason = error_reason(&err);
                    metrics::counter!(
                        "stentor_push_failed_total",
                        "provider" => p_label,
                        "kind" => k_label,
                        "reason" => reason,
                    )
                    .increment(1);

                    if matches!(err, PushError::EndpointGone) {
                        debug!(provider = p_label, "pruning expired push registration");
                        let _ = self.storage.delete_push_registration(reg.device_id).await;
                        self.last_message_wake_ms.remove(&reg.device_id);
                    } else {
                        debug!(provider = p_label, reason, "push wake delivery failed");
                    }
                }
            }
        }

        accepted
    }

    /// Emit content-free mailbox wake notifications for offline recipient devices.
    pub async fn notify_message_wake(&self, offline_devices: &[DeviceId]) -> usize {
        if !self.config.enabled || offline_devices.is_empty() {
            return 0;
        }
        let payload = PushPayload::message_wake(self.config.default_ttl_secs);
        self.dispatch_to_devices(offline_devices, &payload).await
    }
}

impl CallWakeNotifier for PushDispatcher {
    fn notify_call_ring<'a>(
        &'a self,
        _account_id: AccountId,
        devices: &'a [DeviceId],
        call_id: CallId,
        expires_in_secs: u32,
    ) -> PushFuture<'a, Result<usize, PushError>> {
        Box::pin(async move {
            let payload = PushPayload::call_ring(call_id, expires_in_secs.max(1));
            Ok(self.dispatch_to_devices(devices, &payload).await)
        })
    }

    fn notify_call_cancel<'a>(
        &'a self,
        _account_id: AccountId,
        devices: &'a [DeviceId],
        call_id: CallId,
    ) -> PushFuture<'a, Result<usize, PushError>> {
        Box::pin(async move {
            let payload = PushPayload::call_cancel(call_id);
            Ok(self.dispatch_to_devices(devices, &payload).await)
        })
    }
}

/// Request body for `POST /v1/push/tokens`.
#[derive(Debug, Deserialize)]
pub struct RegisterPushTokenRequest {
    /// Push provider name (`"webpush"`, `"unifiedpush"`, `"fcm"`, `"apns"`).
    pub provider: String,
    /// Provider-specific endpoint payload (JSON object or string).
    pub endpoint_payload: serde_json::Value,
}

#[derive(Debug, Serialize)]
struct RegisterPushTokenResponse {
    status: &'static str,
    provider: String,
}

#[derive(Debug, Serialize)]
struct DeletePushTokenResponse {
    status: &'static str,
    removed: bool,
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: String,
}

fn json_err(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ErrorBody { error: msg.into() })).into_response()
}

fn serialize_endpoint_payload(val: &serde_json::Value) -> Result<Vec<u8>, String> {
    match val {
        serde_json::Value::String(s) => Ok(s.trim().as_bytes().to_vec()),
        serde_json::Value::Object(_) => {
            serde_json::to_vec(val).map_err(|e| format!("invalid endpoint_payload JSON: {e}"))
        }
        _ => Err("endpoint_payload must be a JSON string or object".into()),
    }
}

fn validate_registration(cfg: &PushConfig, provider: &str, payload: &[u8]) -> Result<(), String> {
    if payload.is_empty() || payload.len() > MAX_ENDPOINT_PAYLOAD_BYTES {
        return Err(format!(
            "endpoint_payload must be between 1 and {MAX_ENDPOINT_PAYLOAD_BYTES} bytes"
        ));
    }

    match provider {
        "webpush" => {
            let sub = WebPushProvider::parse_subscription(payload).map_err(|e| e.to_string())?;
            validate_registration_url(&sub.endpoint, cfg.allow_private_endpoints)
                .map_err(|e| e.to_string())?;
            Ok(())
        }
        "unifiedpush" => {
            UnifiedPushProvider::extract_endpoint(
                payload,
                cfg.push_unifiedpush_max_endpoint_bytes,
                cfg.allow_private_endpoints,
            )
            .map_err(|e| e.to_string())?;
            Ok(())
        }
        "fcm" => {
            let tok = FcmProvider::extract_token(payload).map_err(|e| e.to_string())?;
            if tok.len() > MAX_FCM_TOKEN_BYTES {
                return Err("FCM token exceeds maximum length".into());
            }
            Ok(())
        }
        "apns" => {
            let tok = ApnsProvider::extract_token(payload).map_err(|e| e.to_string())?;
            if tok.len() > MAX_APNS_TOKEN_BYTES {
                return Err("APNs token exceeds maximum length".into());
            }
            Ok(())
        }
        _ => Err(format!("unsupported push provider: {provider}")),
    }
}

/// `POST /v1/push/tokens` — register or replace the current device's push endpoint.
pub async fn register_push_token_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RegisterPushTokenRequest>,
) -> Response {
    let auth = match require_auth(&state, &headers).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    let provider = req.provider.trim().to_ascii_lowercase();
    let payload_bytes = match serialize_endpoint_payload(&req.endpoint_payload) {
        Ok(b) => b,
        Err(msg) => return json_err(StatusCode::BAD_REQUEST, msg),
    };

    if let Err(msg) = validate_registration(&state.config.push, &provider, &payload_bytes) {
        return json_err(StatusCode::BAD_REQUEST, msg);
    }

    let now_ms = state.clock.now_ms();
    let existing_created = state
        .storage
        .get_push_registration(auth.device_id)
        .await
        .ok()
        .flatten()
        .map_or(now_ms, |r| r.created_at_ms);

    let record = PushRegistrationRecord {
        device_id: auth.device_id,
        account_id: auth.account_id,
        provider: provider.clone(),
        endpoint_payload: payload_bytes,
        updated_at_ms: now_ms,
        created_at_ms: existing_created,
    };

    if let Err(err) = state.storage.upsert_push_registration(&record).await {
        warn!(error = %err, "failed to store push registration");
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "storage error");
    }

    (
        StatusCode::OK,
        Json(RegisterPushTokenResponse {
            status: "registered",
            provider,
        }),
    )
        .into_response()
}

/// `DELETE /v1/push/tokens` — remove the current authenticated device's push registration.
pub async fn delete_push_token_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let auth = match require_auth(&state, &headers).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };

    match state
        .storage
        .delete_push_registration_for_account(auth.account_id, auth.device_id)
        .await
    {
        Ok(removed) => {
            state
                .push_dispatcher
                .last_message_wake_ms
                .remove(&auth.device_id);
            (
                StatusCode::OK,
                Json(DeletePushTokenResponse {
                    status: "deleted",
                    removed,
                }),
            )
                .into_response()
        }
        Err(err) => {
            warn!(error = %err, "failed to delete push registration");
            json_err(StatusCode::INTERNAL_SERVER_ERROR, "storage error")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_registration_enforces_ssrf_and_provider_allowlist() {
        let mut cfg = PushConfig {
            allow_private_endpoints: false,
            ..PushConfig::default()
        };

        assert!(validate_registration(&cfg, "unknown", b"https://example.com").is_err());
        assert!(validate_registration(&cfg, "unifiedpush", b"http://127.0.0.1:8080/hook").is_err());
        assert!(
            validate_registration(
                &cfg,
                "unifiedpush",
                b"http://169.254.169.254/latest/meta-data"
            )
            .is_err()
        );
        assert!(validate_registration(&cfg, "unifiedpush", b"http://10.0.0.1/hook").is_err());
        assert!(validate_registration(&cfg, "unifiedpush", b"http://[::1]/hook").is_err());
        assert!(
            validate_registration(&cfg, "unifiedpush", b"http://[::ffff:127.0.0.1]/hook").is_err()
        );
        assert!(validate_registration(&cfg, "unifiedpush", b"https://203.0.113.10/hook").is_ok());

        cfg.allow_private_endpoints = true;
        assert!(validate_registration(&cfg, "unifiedpush", b"http://127.0.0.1:8080/hook").is_ok());
    }

    #[test]
    fn provider_label_prevents_cardinality_explosion() {
        assert_eq!(provider_label("webpush"), "webpush");
        assert_eq!(provider_label("unifiedpush"), "unifiedpush");
        assert_eq!(provider_label("fcm"), "fcm");
        assert_eq!(provider_label("apns"), "apns");
        assert_eq!(provider_label("user-supplied-uuid-123"), "unknown");
    }
}
