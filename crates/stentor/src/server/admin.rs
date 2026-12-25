//! Phase 10 Admin HTTP API with constant-time RBAC and hash-chained audit logging.
//!
//! **Blind server invariant:** every endpoint in this module exposes strictly
//! operational metadata, aggregate storage counts, invite lifecycle controls,
//! and tamper-evident metadata-only audit entries. Message plaintext, passwords,
//! TOTP secrets, bearer tokens, E2EE keys, and recovery blobs are never returned
//! or written to the audit log.
//!
//! Mount [`admin_router`] under `/v1/admin` on the main Axum router.

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use serde::{Deserialize, Serialize};
use stentor_core::{AccountId, InviteId};
use stentor_crypto::hash_opaque_token;
use stentor_storage::{AuditLogRecord, StorageStats};
use subtle::ConstantTimeEq;
use tracing::{info, warn};

use crate::server::{
    AppState,
    auth::create_invite_code,
    privacy::{append_audit_event, hash_audit_record},
};

const DEFAULT_AUDIT_LIMIT: u32 = 50;
const MAX_AUDIT_LIMIT: u32 = 500;
const DEFAULT_INVITE_MAX_USES: u32 = 1;
const MAX_INVITE_MAX_USES: u32 = 10_000;
const DEFAULT_INVITE_TTL_HOURS: u64 = 24;
const MAX_INVITE_TTL_HOURS: u64 = 24 * 365;

/// Role resolved from constant-time bearer token verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminRole {
    /// Full administrative role (can suspend/delete users and delete invites).
    Admin,
    /// Restricted operator role (read-only views plus creating invites).
    Operator,
}

impl AdminRole {
    /// Return the stable audit `actor_kind` string for this role.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Operator => "operator",
        }
    }
}

/// Authenticated admin caller context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminAuth {
    /// Verified RBAC role.
    pub role: AdminRole,
    /// Redacted actor identifier derived from a prefix of the token digest.
    pub actor_id: String,
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: String,
}

fn json_err(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ErrorBody { error: msg.into() })).into_response()
}

fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    let raw = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    raw.strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn digest_prefix(digest_hex: &str) -> &str {
    let end = digest_hex.len().min(12);
    &digest_hex[..end]
}

fn ct_match_hex(candidate_hex: &str, configured_hash: Option<&str>) -> bool {
    let Some(expected) = configured_hash else {
        return false;
    };
    let normalized = expected.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return false;
    }
    candidate_hex.as_bytes().ct_eq(normalized.as_bytes()).into()
}

/// Verify `Authorization: Bearer <token>` against configured admin/operator SHA-256 digests.
///
/// Uses [`stentor_crypto::hash_opaque_token`] (domain-separated SHA-256) and
/// [`subtle::ConstantTimeEq`] without short-circuiting between roles.
/// Rejects all requests when `config.admin.admin_enabled` is `false`.
pub fn authenticate_admin(state: &AppState, headers: &HeaderMap) -> Result<AdminAuth, Response> {
    if !state.config.admin.admin_enabled {
        return Err(json_err(StatusCode::NOT_FOUND, "admin API is disabled"));
    }
    let token = extract_bearer(headers)
        .ok_or_else(|| json_err(StatusCode::UNAUTHORIZED, "missing admin bearer token"))?;
    let candidate = hash_opaque_token(token);

    let is_admin = ct_match_hex(&candidate, state.config.admin.admin_token_hash.as_deref());
    let is_operator = ct_match_hex(
        &candidate,
        state.config.admin.admin_operator_token_hash.as_deref(),
    );

    if is_admin {
        Ok(AdminAuth {
            role: AdminRole::Admin,
            actor_id: format!("admin:{}", digest_prefix(&candidate)),
        })
    } else if is_operator {
        Ok(AdminAuth {
            role: AdminRole::Operator,
            actor_id: format!("operator:{}", digest_prefix(&candidate)),
        })
    } else {
        Err(json_err(StatusCode::UNAUTHORIZED, "invalid admin token"))
    }
}

/// Require [`AdminRole::Admin`] for destructive or account-mutating operations.
pub fn require_admin_role(auth: &AdminAuth) -> Result<(), Response> {
    if auth.role == AdminRole::Admin {
        Ok(())
    } else {
        Err(json_err(
            StatusCode::FORBIDDEN,
            "admin role required for this action",
        ))
    }
}

/// Compute the canonical SHA-256 chain digest for an [`AuditLogRecord`].
///
/// Delegates to [`crate::server::privacy::hash_audit_record`] so entries written
/// by admin, account lifecycle, plugins, and webhooks share one hash chain.
#[must_use]
pub fn hash_audit_entry(entry: &AuditLogRecord) -> String {
    hash_audit_record(entry)
}

async fn record_audit(
    state: &AppState,
    auth: &AdminAuth,
    action: &str,
    target_kind: &str,
    target_id: &str,
    detail_json: serde_json::Value,
) -> Result<(), String> {
    let detail_str = detail_json.to_string();
    append_audit_event(
        state.storage.as_ref(),
        auth.role.as_str(),
        &auth.actor_id,
        action,
        target_kind,
        target_id,
        &detail_str,
        state.clock.as_ref(),
    )
    .await
    .map(|_| ())
    .map_err(|e| e.to_string())
}

/// Configured deployment limits and quotas exposed to admins.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminQuotasResponse {
    /// Maximum members per group.
    pub max_group_size: usize,
    /// Group size threshold above which individual receipts default off.
    pub group_receipt_cap: usize,
    /// Maximum single encrypted blob size in MiB.
    pub max_blob_mb: u64,
    /// Maximum cumulative encrypted blob storage per account in MiB.
    pub account_quota_mb: u64,
    /// Per-IP rate limit sustained requests per second.
    pub rate_limit_per_sec: u32,
    /// Per-IP rate limit burst capacity.
    pub rate_limit_burst: u32,
    /// Maximum concurrent WebSocket connections.
    pub max_connections: usize,
    /// Maximum concurrent SFU group call rooms.
    pub max_rooms: usize,
    /// Maximum participants allowed in a single SFU room.
    pub max_participants_per_room: usize,
    /// Maximum WebSocket protobuf frame size in bytes.
    pub max_frame_bytes: usize,
}

fn build_quotas(state: &AppState) -> AdminQuotasResponse {
    AdminQuotasResponse {
        max_group_size: state.config.limits.max_group_size,
        group_receipt_cap: state.config.limits.group_receipt_cap,
        max_blob_mb: state.config.blobs.max_blob_mb,
        account_quota_mb: state.config.blobs.account_quota_mb,
        rate_limit_per_sec: state.config.gateway.rate_limit_per_sec,
        rate_limit_burst: state.config.gateway.rate_limit_burst,
        max_connections: state.config.gateway.max_connections,
        max_rooms: state.config.sfu.max_rooms,
        max_participants_per_room: state.config.sfu.max_participants_per_room,
        max_frame_bytes: state.config.gateway.max_frame_bytes,
    }
}

/// Operational statistics response returned by `GET /v1/admin/stats`.
#[derive(Debug, Clone, Serialize)]
pub struct AdminStatsResponse {
    /// Service health indicator.
    pub status: &'static str,
    /// Caller's resolved RBAC role (`"admin"` or `"operator"`).
    pub role: &'static str,
    /// Active storage backend name (`"sqlite"` or `"postgres"`).
    pub storage_backend: &'static str,
    /// Active WebSocket gateway connections.
    pub active_ws_connections: usize,
    /// Active 1:1 call signaling sessions.
    pub active_calls: usize,
    /// Active SFU group call rooms.
    pub sfu_rooms_active: usize,
    /// Active SFU participants across all rooms.
    pub sfu_peers_active: usize,
    /// Active SFU forwarded media tracks.
    pub sfu_tracks_active: usize,
    /// Aggregate storage row counts (zero plaintext).
    pub storage: StorageStats,
    /// Configured operational quotas and limits.
    pub quotas: AdminQuotasResponse,
    /// Maximum retained audit log entries.
    pub admin_max_audit_entries: u64,
}

/// Non-secret user summary returned by `GET /v1/admin/users`.
///
/// Explicitly omits `password_hash`, `totp_secret`, bearer tokens, and E2EE keys.
#[derive(Debug, Clone, Serialize)]
pub struct AdminUserSummary {
    /// Account UUID string.
    pub id: String,
    /// Normalized account handle.
    pub username: String,
    /// Whether the account is suspended/disabled.
    pub disabled: bool,
    /// Creation timestamp (ms since Unix epoch).
    pub created_at_ms: u64,
    /// Total registered devices (active + revoked).
    pub device_count: usize,
    /// Active (non-revoked) devices.
    pub active_device_count: usize,
}

/// Request body for `POST /v1/admin/users/{id}/suspend`.
#[derive(Debug, Deserialize)]
pub struct SuspendUserRequest {
    /// `true` to disable/suspend the account, `false` to re-enable it.
    pub disabled: bool,
}

/// Response returned by `DELETE /v1/admin/users/{id}`.
#[derive(Debug, Serialize)]
pub struct DeleteUserResponse {
    /// Always `true` when the account row was deleted.
    pub deleted: bool,
    /// Number of device rows removed.
    pub devices_deleted: u64,
    /// Number of pending mailbox rows purged.
    pub mailbox_rows_deleted: u64,
    /// Number of push registrations removed.
    pub push_tokens_deleted: u64,
    /// Number of blob references removed.
    pub blob_refs_deleted: u64,
    /// Number of physical blob objects removed best-effort.
    pub blobs_purged: u64,
}

/// Metadata-only invite summary returned by `GET /v1/admin/invites`.
#[derive(Debug, Clone, Serialize)]
pub struct AdminInviteSummary {
    /// Invite UUID string.
    pub id: String,
    /// Leading prefix of the SHA-256 invite code hash (never raw code).
    pub code_hash_prefix: String,
    /// Maximum allowed redemptions.
    pub max_uses: u32,
    /// Current redemption count.
    pub uses: u32,
    /// Expiration timestamp (ms since Unix epoch).
    pub expires_at_ms: u64,
    /// Creation timestamp (ms since Unix epoch).
    pub created_at_ms: u64,
    /// Whether the invite has expired as of the current clock time.
    pub expired: bool,
}

/// Request body for `POST /v1/admin/invites`.
#[derive(Debug, Deserialize)]
pub struct CreateInviteRequest {
    /// Maximum allowed redemptions (default: `1`, capped at `10_000`).
    pub max_uses: Option<u32>,
    /// Lifetime in hours (default: `24`, capped at `8_760`).
    pub ttl_hours: Option<u64>,
}

/// Response returned by `POST /v1/admin/invites`.
#[derive(Debug, Serialize)]
pub struct CreateInviteResponse {
    /// Newly generated raw invite code (returned once; only its hash is stored).
    pub invite_code: String,
    /// Effective maximum redemptions.
    pub max_uses: u32,
    /// Effective lifetime in hours.
    pub ttl_hours: u64,
}

/// Query parameters for `GET /v1/admin/audit`.
#[derive(Debug, Deserialize)]
pub struct AuditQuery {
    /// Maximum entries to return (default: `50`, clamped `1..=500`).
    pub limit: Option<u32>,
    /// Return entries strictly older than this timestamp (ms since Unix epoch).
    pub before_ms: Option<u64>,
}

/// Paginated audit log response returned by `GET /v1/admin/audit`.
#[derive(Debug, Serialize)]
pub struct AdminAuditResponse {
    /// Metadata-only hash-chained audit entries ordered newest-first.
    pub entries: Vec<AuditLogRecord>,
    /// Number of entries included in this response.
    pub count: usize,
}

/// Build the Admin HTTP router meant to be nested at `/v1/admin`.
pub fn admin_router() -> Router<AppState> {
    Router::new()
        .route("/stats", get(stats_handler))
        .route("/quotas", get(quotas_handler))
        .route("/users", get(list_users_handler))
        .route("/users/{id}/suspend", post(suspend_user_handler))
        .route("/users/{id}", delete(delete_user_handler))
        .route(
            "/invites",
            get(list_invites_handler).post(create_invite_handler),
        )
        .route("/invites/{id}", delete(delete_invite_handler))
        .route("/audit", get(list_audit_handler))
}

/// `GET /v1/admin/stats` — operational health, counts, and limits (Admin or Operator).
pub async fn stats_handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let auth = match authenticate_admin(&state, &headers) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let storage = match state.storage.storage_stats().await {
        Ok(s) => s,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    (
        StatusCode::OK,
        Json(AdminStatsResponse {
            status: "ok",
            role: auth.role.as_str(),
            storage_backend: state.storage.backend_name(),
            active_ws_connections: state.hub.active_count(),
            active_calls: state.call_registry.active_count(),
            sfu_rooms_active: state.sfu.active_room_count(),
            sfu_peers_active: state.sfu.active_peer_count(),
            sfu_tracks_active: state.sfu.active_track_count(),
            storage,
            quotas: build_quotas(&state),
            admin_max_audit_entries: state.config.admin.admin_max_audit_entries,
        }),
    )
        .into_response()
}

/// `GET /v1/admin/quotas` — configured deployment limits (Admin or Operator).
pub async fn quotas_handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = authenticate_admin(&state, &headers) {
        return r;
    }
    (StatusCode::OK, Json(build_quotas(&state))).into_response()
}

/// `GET /v1/admin/users` — list account summaries without secrets (Admin or Operator).
pub async fn list_users_handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = authenticate_admin(&state, &headers) {
        return r;
    }
    let accounts = match state.storage.list_accounts().await {
        Ok(a) => a,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let account_ids: Vec<AccountId> = accounts.iter().map(|a| a.id).collect();
    let devices_by_account = match state.storage.list_devices_for_accounts(&account_ids).await {
        Ok(d) => d,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let mut users = Vec::with_capacity(accounts.len());
    for acc in accounts {
        let devices = devices_by_account
            .get(&acc.id)
            .map_or(&[][..], Vec::as_slice);
        let active_device_count = devices.iter().filter(|d| !d.revoked).count();
        users.push(AdminUserSummary {
            id: acc.id.to_string(),
            username: acc.username,
            disabled: acc.disabled,
            created_at_ms: acc.created_at_ms,
            device_count: devices.len(),
            active_device_count,
        });
    }
    (StatusCode::OK, Json(serde_json::json!({ "users": users }))).into_response()
}

/// `POST /v1/admin/users/{id}/suspend` — suspend or unsuspend an account (Admin only).
pub async fn suspend_user_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
    Json(req): Json<SuspendUserRequest>,
) -> Response {
    let auth = match authenticate_admin(&state, &headers) {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Err(r) = require_admin_role(&auth) {
        return r;
    }
    let account_id = match AccountId::parse_str(&id_str) {
        Ok(id) => id,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let existing = match state.storage.get_account_by_id(account_id).await {
        Ok(Some(a)) => a,
        Ok(None) => return json_err(StatusCode::NOT_FOUND, "account not found"),
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if let Err(e) = state
        .storage
        .set_account_disabled(account_id, req.disabled)
        .await
    {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    let action = if req.disabled {
        "account.suspend"
    } else {
        "account.unsuspend"
    };
    if let Err(e) = record_audit(
        &state,
        &auth,
        action,
        "account",
        &account_id.to_string(),
        serde_json::json!({ "disabled": req.disabled }),
    )
    .await
    {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    info!(actor = %auth.actor_id, action, "admin updated account status");
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "id": existing.id.to_string(),
            "disabled": req.disabled,
        })),
    )
        .into_response()
}

/// `DELETE /v1/admin/users/{id}` — cascade-delete an account and clean up blobs (Admin only).
pub async fn delete_user_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
) -> Response {
    let auth = match authenticate_admin(&state, &headers) {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Err(r) = require_admin_role(&auth) {
        return r;
    }
    let account_id = match AccountId::parse_str(&id_str) {
        Ok(id) => id,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let summary = match state.storage.delete_account_cascade(account_id).await {
        Ok(s) => s,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if !summary.account_deleted {
        return json_err(StatusCode::NOT_FOUND, "account not found");
    }

    let mut blobs_purged = 0u64;
    for blob_id in &summary.owned_blob_ids {
        let hex_id = hex::encode(blob_id);
        match state.blob_store.delete(&hex_id).await {
            Ok(true) => blobs_purged += 1,
            Ok(false) => {}
            Err(e) => {
                warn!(error = %e, "best-effort blob deletion failed during admin account delete");
            }
        }
    }

    if let Err(e) = record_audit(
        &state,
        &auth,
        "account.delete",
        "account",
        &account_id.to_string(),
        serde_json::json!({
            "devices_deleted": summary.devices_deleted,
            "mailbox_rows_deleted": summary.mailbox_rows_deleted,
            "push_registrations_deleted": summary.push_tokens_deleted,
            "blob_refs_deleted": summary.blob_refs_deleted,
            "blobs_purged": blobs_purged,
        }),
    )
    .await
    {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e);
    }

    info!(actor = %auth.actor_id, "admin cascade-deleted account");
    (
        StatusCode::OK,
        Json(DeleteUserResponse {
            deleted: true,
            devices_deleted: summary.devices_deleted,
            mailbox_rows_deleted: summary.mailbox_rows_deleted,
            push_tokens_deleted: summary.push_tokens_deleted,
            blob_refs_deleted: summary.blob_refs_deleted,
            blobs_purged,
        }),
    )
        .into_response()
}

/// `GET /v1/admin/invites` — list invite metadata without raw codes (Admin or Operator).
pub async fn list_invites_handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(r) = authenticate_admin(&state, &headers) {
        return r;
    }
    let invites = match state.storage.list_invites().await {
        Ok(i) => i,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let now_ms = state.clock.now_ms();
    let out: Vec<AdminInviteSummary> = invites
        .into_iter()
        .map(|inv| AdminInviteSummary {
            id: inv.id.to_string(),
            code_hash_prefix: digest_prefix(&inv.code_hash).to_string(),
            max_uses: inv.max_uses,
            uses: inv.uses,
            expires_at_ms: inv.expires_at_ms,
            created_at_ms: inv.created_at_ms,
            expired: inv.expires_at_ms <= now_ms,
        })
        .collect();
    (StatusCode::OK, Json(serde_json::json!({ "invites": out }))).into_response()
}

/// `POST /v1/admin/invites` — create a registration invite code (Admin or Operator).
pub async fn create_invite_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateInviteRequest>,
) -> Response {
    let auth = match authenticate_admin(&state, &headers) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let max_uses = req
        .max_uses
        .unwrap_or(DEFAULT_INVITE_MAX_USES)
        .clamp(1, MAX_INVITE_MAX_USES);
    let ttl_hours = req
        .ttl_hours
        .unwrap_or(DEFAULT_INVITE_TTL_HOURS)
        .clamp(1, MAX_INVITE_TTL_HOURS);
    let invite_code = match create_invite_code(&state, max_uses, ttl_hours).await {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let code_hash = hash_opaque_token(&invite_code);
    if let Err(e) = record_audit(
        &state,
        &auth,
        "invite.create",
        "invite",
        digest_prefix(&code_hash),
        serde_json::json!({
            "max_uses": max_uses,
            "ttl_hours": ttl_hours,
        }),
    )
    .await
    {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    info!(actor = %auth.actor_id, max_uses, ttl_hours, "admin created invite code");
    (
        StatusCode::CREATED,
        Json(CreateInviteResponse {
            invite_code,
            max_uses,
            ttl_hours,
        }),
    )
        .into_response()
}

/// `DELETE /v1/admin/invites/{id}` — revoke/delete an invite code (Admin only).
pub async fn delete_invite_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
) -> Response {
    let auth = match authenticate_admin(&state, &headers) {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Err(r) = require_admin_role(&auth) {
        return r;
    }
    let invite_id = match InviteId::parse_str(&id_str) {
        Ok(id) => id,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let deleted = match state.storage.delete_invite(invite_id).await {
        Ok(d) => d,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if !deleted {
        return json_err(StatusCode::NOT_FOUND, "invite not found");
    }
    if let Err(e) = record_audit(
        &state,
        &auth,
        "invite.delete",
        "invite",
        &invite_id.to_string(),
        serde_json::json!({}),
    )
    .await
    {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e);
    }
    info!(actor = %auth.actor_id, "admin deleted invite code");
    StatusCode::NO_CONTENT.into_response()
}

/// `GET /v1/admin/audit` — list paginated metadata-only audit log entries (Admin or Operator).
pub async fn list_audit_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<AuditQuery>,
) -> Response {
    if let Err(r) = authenticate_admin(&state, &headers) {
        return r;
    }
    let limit = query
        .limit
        .unwrap_or(DEFAULT_AUDIT_LIMIT)
        .clamp(1, MAX_AUDIT_LIMIT);
    let entries = match state
        .storage
        .list_audit_entries(limit, query.before_ms)
        .await
    {
        Ok(e) => e,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let count = entries.len();
    (StatusCode::OK, Json(AdminAuditResponse { entries, count })).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use stentor_core::MessageId;

    #[test]
    fn ct_match_hex_is_case_insensitive_and_rejects_empty() {
        let digest = hash_opaque_token("adm_secret_test_token");
        assert!(ct_match_hex(&digest, Some(&digest.to_ascii_uppercase())));
        assert!(ct_match_hex(&digest, Some(&format!("  {digest}  "))));
        assert!(!ct_match_hex(&digest, Some("")));
        assert!(!ct_match_hex(&digest, None));
        assert!(!ct_match_hex(&digest, Some("0000")));
    }

    #[test]
    fn audit_hash_is_deterministic_and_sensitive_to_prev_hash() {
        let base = AuditLogRecord {
            id: MessageId::new_v7(),
            actor_kind: "admin".into(),
            actor_id: "admin:abcdef123456".into(),
            action: "invite.create".into(),
            target_kind: "invite".into(),
            target_id: "inv123".into(),
            detail_json: r#"{"max_uses":2}"#.into(),
            prev_hash: "genesis".into(),
            entry_hash: String::new(),
            created_at_ms: 1_700_000_000_000,
        };
        let h1 = hash_audit_entry(&base);
        let h2 = hash_audit_entry(&base);
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64);

        let mut tampered = base;
        tampered.prev_hash = "deadbeef".into();
        assert_ne!(h1, hash_audit_entry(&tampered));
    }
}
