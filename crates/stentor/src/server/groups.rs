//! Phase 4 Groups Delivery Service HTTP endpoints.
//!
//! **Blind server invariant:** no plaintext group name, description, avatar,
//! or message content ever enters or leaves these endpoints. The DS stores only
//! opaque `RatchetTree` snapshots (with `tree_hash`), SHA-256 hashes of invite
//! tokens, and join requests carrying public MLS `KeyPackage` bytes.

use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use dashmap::DashMap;
use governor::{
    Quota, RateLimiter,
    clock::DefaultClock,
    state::{InMemoryState, NotKeyed},
};
use serde::{Deserialize, Serialize};
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::{Duration, Instant};
use stentor_core::{ConversationId, InviteId, MessageId, Redacted};
use stentor_crypto::{generate_opaque_token, hash_opaque_token};
use stentor_storage::{
    GroupInviteLinkRecord, GroupJoinRequestRecord, JoinRequestStatus, RatchetTreeRecord,
    StorageError,
};
use tracing::info;

use crate::server::{AppState, auth::require_auth};

const MAX_RATCHET_TREE_BYTES: usize = 4 * 1024 * 1024;
const MAX_TREE_HASH_BYTES: usize = 64;
const MAX_KP_BYTES: usize = 16 * 1024;
const DEFAULT_INVITE_TTL_SECS: u64 = 7 * 24 * 3600;
const MAX_INVITE_TTL_SECS: u64 = 365 * 24 * 3600;
const DEFAULT_INVITE_MAX_USES: u32 = 100;

type DirectLimiter = RateLimiter<NotKeyed, InMemoryState, DefaultClock>;
const STALE_GROUP_LIMITER_AGE: Duration = Duration::from_secs(120);

/// Bounded in-memory per-group token bucket rate limiter for MLS commits.
///
/// Helps large groups smooth commit storms without persisting transient state.
#[derive(Clone)]
pub struct GroupCommitLimiter {
    limiters: Arc<DashMap<ConversationId, (Arc<DirectLimiter>, Instant)>>,
    quota: Quota,
    max_entries: usize,
}

impl GroupCommitLimiter {
    /// Create a per-group commit limiter allowing `per_sec` sustained commits with `burst`.
    #[must_use]
    pub fn new(per_sec: u32, burst: u32) -> Self {
        let ps = NonZeroU32::new(per_sec.max(1)).unwrap_or(NonZeroU32::MIN);
        let b = NonZeroU32::new(burst.max(1)).unwrap_or(NonZeroU32::MIN);
        Self {
            limiters: Arc::new(DashMap::new()),
            quota: Quota::per_second(ps).allow_burst(b),
            max_entries: 65_536,
        }
    }

    /// Return `true` if a commit for `group_id` is permitted right now, `false` if throttled.
    #[must_use]
    pub fn check(&self, group_id: ConversationId) -> bool {
        let now = Instant::now();
        if self.limiters.len() >= self.max_entries && !self.limiters.contains_key(&group_id) {
            self.limiters.retain(|_, (_, last_seen)| {
                now.saturating_duration_since(*last_seen) < STALE_GROUP_LIMITER_AGE
            });
            if self.limiters.len() >= self.max_entries {
                metrics::counter!("stentor_group_commit_rate_limit_rejections_total").increment(1);
                return false;
            }
        }
        let limiter = {
            let mut entry = self
                .limiters
                .entry(group_id)
                .or_insert_with(|| (Arc::new(RateLimiter::direct(self.quota)), now));
            entry.1 = now;
            entry.0.clone()
        };
        let allowed = limiter.check().is_ok();
        if !allowed {
            metrics::counter!("stentor_group_commit_rate_limit_rejections_total").increment(1);
        }
        allowed
    }
}

#[derive(Debug, Serialize)]
struct ErrJson {
    error: String,
}

fn err_resp(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ErrJson { error: msg.into() })).into_response()
}

/// Request body for `PUT /v1/groups/{group_id}/ratchet-tree`.
#[derive(Debug, Deserialize)]
pub struct PutRatchetTreeRequest {
    /// MLS epoch associated with this tree snapshot.
    pub epoch: u64,
    /// Standard base64-encoded serialized public `RatchetTree`.
    pub tree_bytes_b64: String,
    /// Standard base64-encoded tree hash (verified by joiners against Welcome).
    pub tree_hash_b64: String,
}

/// Query string for `GET /v1/groups/{group_id}/ratchet-tree`.
#[derive(Debug, Deserialize)]
pub struct RatchetTreeQuery {
    /// Optional specific epoch; omits to fetch the latest snapshot.
    pub epoch: Option<u64>,
}

/// Request body for `POST /v1/groups/{group_id}/invites`.
#[derive(Debug, Deserialize)]
pub struct CreateGroupInviteRequest {
    /// Invite lifetime in seconds (defaults to 7 days, capped at 365 days).
    pub expires_in_secs: Option<u64>,
    /// Maximum allowed redemptions (defaults to 100).
    pub max_uses: Option<u32>,
    /// When true, joining creates a pending request requiring admin approval.
    #[serde(default)]
    pub requires_approval: bool,
}

/// Request body for `POST /v1/groups/invites/{token}/join`.
#[derive(Debug, Deserialize)]
pub struct JoinViaInviteRequest {
    /// Base64-encoded TLS-serialized MLS `KeyPackage` (required if `requires_approval = true`).
    pub key_package_b64: Option<String>,
}

/// Serializable representation of a pending/approved group join request.
#[derive(Debug, Serialize)]
pub struct JoinRequestDto {
    /// Unique join request UUID string.
    pub id: String,
    /// Target group UUID string.
    pub group_id: String,
    /// Invite link UUID string.
    pub invite_id: String,
    /// Applicant account UUID string.
    pub applicant_account: String,
    /// Applicant device UUID string.
    pub applicant_device: String,
    /// Standard base64-encoded TLS-serialized MLS `KeyPackage`.
    pub key_package_b64: String,
    /// Request status (`pending`, `approved`, `rejected`).
    pub status: JoinRequestStatus,
    /// Creation timestamp (ms).
    pub created_at_ms: u64,
}

fn join_request_to_dto(r: GroupJoinRequestRecord) -> JoinRequestDto {
    JoinRequestDto {
        id: r.id.to_string(),
        group_id: r.group_id.to_string(),
        invite_id: r.invite_id.to_string(),
        applicant_account: r.applicant_account.to_string(),
        applicant_device: r.applicant_device.to_string(),
        key_package_b64: STANDARD.encode(r.key_package_bytes),
        status: r.status,
        created_at_ms: r.created_at_ms,
    }
}

/// `PUT /v1/groups/{group_id}/ratchet-tree`
pub async fn put_ratchet_tree_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(gid_str): Path<String>,
    Json(req): Json<PutRatchetTreeRequest>,
) -> Response {
    let ctx = match require_auth(&state, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let group_id = match ConversationId::parse_str(&gid_str) {
        Ok(g) => g,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    if let Ok(members) = state.storage.list_conversation_members(group_id).await
        && !members.is_empty()
        && !members.contains(&ctx.account_id)
    {
        return err_resp(StatusCode::FORBIDDEN, "not a member of this group");
    }
    let Ok(tree_bytes) = STANDARD.decode(req.tree_bytes_b64.trim()) else {
        return err_resp(StatusCode::BAD_REQUEST, "invalid tree_bytes base64");
    };
    if tree_bytes.is_empty() || tree_bytes.len() > MAX_RATCHET_TREE_BYTES {
        return err_resp(StatusCode::BAD_REQUEST, "ratchet tree size out of bounds");
    }
    let Ok(tree_hash) = STANDARD.decode(req.tree_hash_b64.trim()) else {
        return err_resp(StatusCode::BAD_REQUEST, "invalid tree_hash base64");
    };
    if tree_hash.is_empty() || tree_hash.len() > MAX_TREE_HASH_BYTES {
        return err_resp(StatusCode::BAD_REQUEST, "tree_hash size out of bounds");
    }

    let size_bytes = tree_bytes.len();
    let rec = RatchetTreeRecord {
        group_id,
        epoch: req.epoch,
        tree_bytes,
        tree_hash: tree_hash.clone(),
        created_at_ms: state.clock.now_ms(),
    };
    if let Err(e) = state.storage.put_ratchet_tree(&rec).await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    metrics::counter!("stentor_groups_ratchet_trees_uploaded_total").increment(1);
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "group_id": group_id.to_string(),
            "epoch": req.epoch,
            "tree_hash_b64": STANDARD.encode(tree_hash),
            "size_bytes": size_bytes,
        })),
    )
        .into_response()
}

/// `GET /v1/groups/{group_id}/ratchet-tree`
pub async fn get_ratchet_tree_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(gid_str): Path<String>,
    Query(query): Query<RatchetTreeQuery>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers).await {
        return r;
    }
    let group_id = match ConversationId::parse_str(&gid_str) {
        Ok(g) => g,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    match state.storage.get_ratchet_tree(group_id, query.epoch).await {
        Ok(Some(rec)) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "group_id": rec.group_id.to_string(),
                "epoch": rec.epoch,
                "tree_bytes_b64": STANDARD.encode(rec.tree_bytes),
                "tree_hash_b64": STANDARD.encode(rec.tree_hash),
                "created_at_ms": rec.created_at_ms,
            })),
        )
            .into_response(),
        Ok(None) => err_resp(StatusCode::NOT_FOUND, "no ratchet tree snapshot found"),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// `POST /v1/groups/{group_id}/invites`
pub async fn create_group_invite_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(gid_str): Path<String>,
    Json(req): Json<CreateGroupInviteRequest>,
) -> Response {
    let ctx = match require_auth(&state, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let group_id = match ConversationId::parse_str(&gid_str) {
        Ok(g) => g,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let max_uses = req.max_uses.unwrap_or(DEFAULT_INVITE_MAX_USES);
    if max_uses == 0 {
        return err_resp(StatusCode::BAD_REQUEST, "max_uses must be >= 1");
    }
    let ttl_secs = req
        .expires_in_secs
        .unwrap_or(DEFAULT_INVITE_TTL_SECS)
        .clamp(1, MAX_INVITE_TTL_SECS);
    let now_ms = state.clock.now_ms();
    let expires_at_ms = now_ms.saturating_add(ttl_secs.saturating_mul(1000));

    let token = match generate_opaque_token(state.rng.as_ref(), "grp") {
        Ok(t) => t,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let token_hash = hash_opaque_token(token.expose());
    let invite_id = InviteId::new_v7();
    let link = GroupInviteLinkRecord {
        id: invite_id,
        group_id,
        token_hash,
        created_by_account: ctx.account_id,
        requires_approval: req.requires_approval,
        expires_at_ms,
        max_uses,
        uses: 0,
        revoked: false,
        created_at_ms: now_ms,
    };
    if let Err(e) = state.storage.create_group_invite_link(&link).await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    metrics::counter!("stentor_groups_invites_created_total").increment(1);
    info!(
        group = %Redacted(group_id.as_bytes()),
        requires_approval = req.requires_approval,
        "group invite link created"
    );
    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "invite_id": invite_id.to_string(),
            "group_id": group_id.to_string(),
            "token": token.expose(),
            "expires_at_ms": expires_at_ms,
            "max_uses": max_uses,
            "requires_approval": req.requires_approval,
        })),
    )
        .into_response()
}

/// `POST /v1/groups/invites/{token}/join`
pub async fn join_group_via_invite_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(token): Path<String>,
    body: Option<Json<JoinViaInviteRequest>>,
) -> Response {
    let ctx = match require_auth(&state, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    if token.trim().is_empty() || token.len() > 256 {
        return err_resp(StatusCode::BAD_REQUEST, "invalid invite token");
    }
    let token_hash = hash_opaque_token(token.trim());
    let now_ms = state.clock.now_ms();

    let preview = match state
        .storage
        .get_group_invite_link_by_hash(&token_hash)
        .await
    {
        Ok(Some(l)) => l,
        Ok(None) => return err_resp(StatusCode::NOT_FOUND, "invite link not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if preview.revoked || preview.expires_at_ms <= now_ms || preview.uses >= preview.max_uses {
        return err_resp(
            StatusCode::CONFLICT,
            "invite link is revoked, expired, or exhausted",
        );
    }

    // Respect configured max_group_size cap before consuming the invite.
    if let Ok(members) = state
        .storage
        .list_conversation_members(preview.group_id)
        .await
        && members.len() >= state.config.limits.max_group_size
        && !members.contains(&ctx.account_id)
    {
        return err_resp(StatusCode::FORBIDDEN, "group has reached max_group_size");
    }

    // Validate KeyPackage before consuming an approval-required invite link.
    let kp_bytes = if preview.requires_approval {
        let Some(b64) = body
            .as_ref()
            .and_then(|Json(r)| r.key_package_b64.as_deref())
        else {
            return err_resp(
                StatusCode::BAD_REQUEST,
                "key_package_b64 is required for approval-gated invite links",
            );
        };
        let Ok(bytes) = STANDARD.decode(b64.trim()) else {
            return err_resp(StatusCode::BAD_REQUEST, "invalid key_package_b64");
        };
        if bytes.is_empty() || bytes.len() > MAX_KP_BYTES {
            return err_resp(StatusCode::BAD_REQUEST, "key package size out of bounds");
        }
        Some(bytes)
    } else {
        None
    };

    let link = match state
        .storage
        .consume_group_invite_link(&token_hash, now_ms)
        .await
    {
        Ok(l) => l,
        Err(StorageError::Conflict(msg)) => return err_resp(StatusCode::CONFLICT, msg),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    if link.requires_approval {
        let req_id = MessageId::new_v7();
        let rec = GroupJoinRequestRecord {
            id: req_id,
            group_id: link.group_id,
            invite_id: link.id,
            applicant_account: ctx.account_id,
            applicant_device: ctx.device_id,
            key_package_bytes: kp_bytes.unwrap_or_default(),
            status: JoinRequestStatus::Pending,
            created_at_ms: now_ms,
        };
        if let Err(e) = state.storage.create_join_request(&rec).await {
            return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
        metrics::counter!("stentor_groups_join_requests_created_total").increment(1);
        return (
            StatusCode::ACCEPTED,
            Json(serde_json::json!({
                "status": "pending_approval",
                "request_id": req_id.to_string(),
                "group_id": link.group_id.to_string(),
            })),
        )
            .into_response();
    }

    let group_info = state
        .storage
        .get_latest_group_info(link.group_id)
        .await
        .ok()
        .flatten();
    let ratchet_tree = state
        .storage
        .get_ratchet_tree(link.group_id, None)
        .await
        .ok()
        .flatten();

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "status": "ready_for_external_commit",
            "group_id": link.group_id.to_string(),
            "group_info_b64": group_info.map(|b| STANDARD.encode(b)),
            "ratchet_tree_b64": ratchet_tree.as_ref().map(|t| STANDARD.encode(&t.tree_bytes)),
            "tree_hash_b64": ratchet_tree.as_ref().map(|t| STANDARD.encode(&t.tree_hash)),
        })),
    )
        .into_response()
}

/// `GET /v1/groups/{group_id}/join-requests`
pub async fn list_join_requests_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(gid_str): Path<String>,
) -> Response {
    let ctx = match require_auth(&state, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let group_id = match ConversationId::parse_str(&gid_str) {
        Ok(g) => g,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    if let Ok(members) = state.storage.list_conversation_members(group_id).await
        && !members.is_empty()
        && !members.contains(&ctx.account_id)
    {
        return err_resp(StatusCode::FORBIDDEN, "not a member of this group");
    }
    match state.storage.list_pending_join_requests(group_id).await {
        Ok(reqs) => {
            let out: Vec<JoinRequestDto> = reqs.into_iter().map(join_request_to_dto).collect();
            (StatusCode::OK, Json(out)).into_response()
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// `POST /v1/groups/{group_id}/join-requests/{req_id}/approve`
pub async fn approve_join_request_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((gid_str, req_id_str)): Path<(String, String)>,
) -> Response {
    let ctx = match require_auth(&state, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let group_id = match ConversationId::parse_str(&gid_str) {
        Ok(g) => g,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let req_id = match MessageId::parse_str(&req_id_str) {
        Ok(id) => id,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    if let Ok(members) = state.storage.list_conversation_members(group_id).await {
        if !members.is_empty() && !members.contains(&ctx.account_id) {
            return err_resp(StatusCode::FORBIDDEN, "not a member of this group");
        }
        if members.len() >= state.config.limits.max_group_size {
            return err_resp(StatusCode::FORBIDDEN, "group has reached max_group_size");
        }
    }

    match state
        .storage
        .resolve_join_request(group_id, req_id, JoinRequestStatus::Approved)
        .await
    {
        Ok(Some(updated)) => {
            let _ = state
                .storage
                .add_conversation_member(group_id, updated.applicant_account, state.clock.now_ms())
                .await;
            metrics::counter!("stentor_groups_join_requests_approved_total").increment(1);
            (StatusCode::OK, Json(join_request_to_dto(updated))).into_response()
        }
        Ok(None) => err_resp(StatusCode::NOT_FOUND, "pending join request not found"),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_commit_limiter_throttles_after_burst() {
        let limiter = GroupCommitLimiter::new(1, 2);
        let g1 = ConversationId::new_v7();
        let g2 = ConversationId::new_v7();
        assert!(limiter.check(g1));
        assert!(limiter.check(g1));
        assert!(!limiter.check(g1));
        // Independent group maintains its own token bucket.
        assert!(limiter.check(g2));
    }
}
