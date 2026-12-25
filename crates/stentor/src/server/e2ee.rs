//! E2EE Delivery Service HTTP endpoints (Phase 3).
//!
//! **Blind server invariant:** every endpoint in this module handles public
//! cryptographic material (KeyPackages, device certificates, `GroupInfo`) or
//! opaque ciphertext (commits, welcomes, recovery backups). Private keys and
//! message plaintext never enter or leave the server.

use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use stentor_core::{AccountId, ConversationId, DeviceId, MessageId, Redacted};
use stentor_proto::{Deliver, RetentionClass, encode_envelope, envelope, make_envelope};
use stentor_storage::{
    DeviceCertRecord, EnqueueMessage, GroupCommitRecord, KeyPackageRecord, RetentionKind,
    StorageError,
};
use tracing::info;

use crate::server::{AppState, auth::require_auth, hub::PushResult};

const MAX_KEY_PACKAGES_PER_UPLOAD: usize = 100;
const MAX_KP_BYTES: usize = 16 * 1024;
const MAX_COMMIT_BYTES: usize = 256 * 1024;
const MAX_RECOVERY_BYTES: usize = 128 * 1024;

#[derive(Debug, Serialize)]
struct ErrJson {
    error: String,
}

fn err_resp(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ErrJson { error: msg.into() })).into_response()
}

/// Request item for uploading a public MLS `KeyPackage`.
#[derive(Debug, Deserialize)]
pub struct UploadKeyPackageItem {
    /// Standard base64-encoded TLS-serialized MLS `KeyPackage`.
    pub key_package_b64: String,
    /// True if this is a reusable `last_resort` fallback package.
    #[serde(default)]
    pub is_last_resort: bool,
}

/// Request body for `POST /v1/keys/packages`.
#[derive(Debug, Deserialize)]
pub struct UploadKeyPackagesRequest {
    /// KeyPackages to publish for the authenticated device.
    pub packages: Vec<UploadKeyPackageItem>,
}

/// Response item returned by `GET /v1/keys/packages/{account_id}`.
#[derive(Debug, Serialize)]
pub struct ClaimedKeyPackageDto {
    /// Owning account ID.
    pub account_id: String,
    /// Owning device ID.
    pub device_id: String,
    /// Standard base64-encoded TLS-serialized MLS `KeyPackage`.
    pub key_package_b64: String,
    /// True when the server fell back to a `last_resort` package.
    pub last_resort_used: bool,
}

/// Request body for `POST /v1/keys/device-cert`.
#[derive(Debug, Deserialize)]
pub struct UploadDeviceCertRequest {
    /// Account root Ed25519 identity public key (base64, 32 bytes).
    pub identity_pk_b64: String,
    /// Device Ed25519 signing public key (base64, 32 bytes).
    pub device_signing_pk_b64: String,
    /// JSON-serialized signed `DeviceCertificate`.
    pub certificate_json: String,
    /// Certificate expiration timestamp (ms).
    pub expires_at_ms: u64,
}

/// Response item returned by `GET /v1/keys/devices/{account_id}`.
#[derive(Debug, Serialize)]
pub struct DeviceCertDto {
    /// Certified device UUID string.
    pub device_id: String,
    /// Account UUID string.
    pub account_id: String,
    /// Root account identity public key (base64).
    pub identity_pk_b64: String,
    /// Device signing public key (base64).
    pub device_signing_pk_b64: String,
    /// Signed `DeviceCertificate` JSON string.
    pub certificate_json: String,
    /// Expiration timestamp (ms).
    pub expires_at_ms: u64,
}

/// Request body for `PUT /v1/keys/recovery`.
#[derive(Debug, Deserialize)]
pub struct PutRecoveryRequest {
    /// Base64-encoded client-encrypted recovery backup blob.
    pub encrypted_blob_b64: String,
}

/// Request body for `POST /v1/groups/{group_id}/commit`.
#[derive(Debug, Deserialize)]
pub struct SubmitGroupCommitRequest {
    /// Authoritative epoch expected before applying this commit (CAS precondition).
    pub expected_epoch: u64,
    /// Standard base64-encoded TLS-serialized MLS commit bytes.
    pub commit_b64: String,
    /// Optional base64-encoded TLS-serialized MLS Welcome bytes.
    pub welcome_b64: Option<String>,
    /// Optional base64-encoded TLS-serialized MLS `GroupInfo` bytes.
    pub group_info_b64: Option<String>,
    /// Accounts added/updated as members of this group (routing state only).
    #[serde(default)]
    pub member_accounts: Vec<String>,
    /// Accounts removed from this group by this commit (triggers SFU peer eviction).
    #[serde(default)]
    pub removed_accounts: Vec<String>,
}

/// Query string for `GET /v1/groups/{group_id}/commits`.
#[derive(Debug, Deserialize)]
pub struct CommitsQuery {
    /// Return commits strictly greater than this epoch.
    #[serde(default)]
    pub after_epoch: u64,
}

/// Serialized MLS commit record returned by DS endpoints.
#[derive(Debug, Serialize)]
pub struct GroupCommitDto {
    /// Group UUID string.
    pub group_id: String,
    /// Epoch produced by this commit.
    pub epoch: u64,
    /// Sender account UUID string.
    pub sender_account: String,
    /// Sender device UUID string.
    pub sender_device: String,
    /// Base64 commit bytes.
    pub commit_b64: String,
    /// Optional base64 Welcome bytes.
    pub welcome_b64: Option<String>,
    /// Optional base64 `GroupInfo` bytes.
    pub group_info_b64: Option<String>,
    /// Server advisory timestamp (ms).
    pub server_ts_ms: u64,
}

/// `POST /v1/keys/packages`
pub async fn upload_key_packages_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UploadKeyPackagesRequest>,
) -> Response {
    let ctx = match require_auth(&state, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    if req.packages.is_empty() || req.packages.len() > MAX_KEY_PACKAGES_PER_UPLOAD {
        return err_resp(
            StatusCode::BAD_REQUEST,
            format!("packages count must be between 1 and {MAX_KEY_PACKAGES_PER_UPLOAD}"),
        );
    }
    let now_ms = state.clock.now_ms();
    let mut records = Vec::with_capacity(req.packages.len());
    for item in req.packages {
        let Ok(bytes) = STANDARD.decode(item.key_package_b64.trim()) else {
            return err_resp(StatusCode::BAD_REQUEST, "invalid base64 key package");
        };
        if bytes.is_empty() || bytes.len() > MAX_KP_BYTES {
            return err_resp(StatusCode::BAD_REQUEST, "key package size out of bounds");
        }
        records.push(KeyPackageRecord {
            id: MessageId::new_v7(),
            account_id: ctx.account_id,
            device_id: ctx.device_id,
            key_package_bytes: bytes,
            is_last_resort: item.is_last_resort,
            created_at_ms: now_ms,
        });
    }
    if let Err(e) = state.storage.upload_key_packages(&records).await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    metrics::counter!("stentor_e2ee_key_packages_uploaded_total").increment(records.len() as u64);
    StatusCode::NO_CONTENT.into_response()
}

/// `GET /v1/keys/packages/count`
pub async fn count_key_packages_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let ctx = match require_auth(&state, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    match state
        .storage
        .count_single_use_key_packages(ctx.device_id)
        .await
    {
        Ok(remaining) => (
            StatusCode::OK,
            Json(serde_json::json!({ "remaining_single_use": remaining })),
        )
            .into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// `GET /v1/keys/packages/{account_id}`
pub async fn claim_key_packages_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(acc_str): Path<String>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers).await {
        return r;
    }
    let account_id = match AccountId::parse_str(&acc_str) {
        Ok(a) => a,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let claimed = match state.storage.claim_account_key_packages(account_id).await {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let out: Vec<ClaimedKeyPackageDto> = claimed
        .into_iter()
        .map(|k| ClaimedKeyPackageDto {
            account_id: k.account_id.to_string(),
            device_id: k.device_id.to_string(),
            key_package_b64: STANDARD.encode(k.key_package_bytes),
            last_resort_used: k.last_resort_used,
        })
        .collect();
    metrics::counter!("stentor_e2ee_key_packages_claimed_total").increment(out.len() as u64);
    (StatusCode::OK, Json(out)).into_response()
}

/// `POST /v1/keys/device-cert`
pub async fn upload_device_cert_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UploadDeviceCertRequest>,
) -> Response {
    let ctx = match require_auth(&state, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let Ok(identity_pk) = STANDARD.decode(req.identity_pk_b64.trim()) else {
        return err_resp(StatusCode::BAD_REQUEST, "invalid identity_pk base64");
    };
    let Ok(device_signing_pk) = STANDARD.decode(req.device_signing_pk_b64.trim()) else {
        return err_resp(StatusCode::BAD_REQUEST, "invalid device_signing_pk base64");
    };
    if identity_pk.len() != 32 || device_signing_pk.len() != 32 {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "Ed25519 public keys must be 32 bytes",
        );
    }
    let rec = DeviceCertRecord {
        device_id: ctx.device_id,
        account_id: ctx.account_id,
        identity_pk,
        device_signing_pk,
        certificate_json: req.certificate_json,
        expires_at_ms: req.expires_at_ms,
        created_at_ms: state.clock.now_ms(),
    };
    if let Err(e) = state.storage.put_device_certificate(&rec).await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    StatusCode::NO_CONTENT.into_response()
}

/// `GET /v1/keys/devices/{account_id}`
pub async fn list_device_certs_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(acc_str): Path<String>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers).await {
        return r;
    }
    let account_id = match AccountId::parse_str(&acc_str) {
        Ok(a) => a,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let certs = match state.storage.list_device_certificates(account_id).await {
        Ok(c) => c,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let out: Vec<DeviceCertDto> = certs
        .into_iter()
        .map(|c| DeviceCertDto {
            device_id: c.device_id.to_string(),
            account_id: c.account_id.to_string(),
            identity_pk_b64: STANDARD.encode(c.identity_pk),
            device_signing_pk_b64: STANDARD.encode(c.device_signing_pk),
            certificate_json: c.certificate_json,
            expires_at_ms: c.expires_at_ms,
        })
        .collect();
    (StatusCode::OK, Json(out)).into_response()
}

/// `PUT /v1/keys/recovery`
pub async fn put_recovery_blob_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PutRecoveryRequest>,
) -> Response {
    let ctx = match require_auth(&state, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let Ok(blob) = STANDARD.decode(req.encrypted_blob_b64.trim()) else {
        return err_resp(StatusCode::BAD_REQUEST, "invalid recovery blob base64");
    };
    if blob.is_empty() || blob.len() > MAX_RECOVERY_BYTES {
        return err_resp(StatusCode::BAD_REQUEST, "recovery blob size out of bounds");
    }
    if let Err(e) = state
        .storage
        .put_recovery_blob(ctx.account_id, &blob, state.clock.now_ms())
        .await
    {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    StatusCode::NO_CONTENT.into_response()
}

/// `GET /v1/keys/recovery`
pub async fn get_recovery_blob_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let ctx = match require_auth(&state, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    match state.storage.get_recovery_blob(ctx.account_id).await {
        Ok(Some(blob)) => (
            StatusCode::OK,
            Json(serde_json::json!({ "encrypted_blob_b64": STANDARD.encode(blob) })),
        )
            .into_response(),
        Ok(None) => err_resp(StatusCode::NOT_FOUND, "no recovery backup stored"),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

fn commit_to_dto(c: GroupCommitRecord) -> GroupCommitDto {
    GroupCommitDto {
        group_id: c.group_id.to_string(),
        epoch: c.epoch,
        sender_account: c.sender_account.to_string(),
        sender_device: c.sender_device.to_string(),
        commit_b64: STANDARD.encode(c.commit_bytes),
        welcome_b64: c.welcome_bytes.map(|b| STANDARD.encode(b)),
        group_info_b64: c.group_info_bytes.map(|b| STANDARD.encode(b)),
        server_ts_ms: c.server_ts_ms,
    }
}

/// `POST /v1/groups/{group_id}/commit` — atomic CAS commit ordering + handshake fan-out.
pub async fn submit_group_commit_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(gid_str): Path<String>,
    Json(req): Json<SubmitGroupCommitRequest>,
) -> Response {
    let ctx = match require_auth(&state, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let group_id = match ConversationId::parse_str(&gid_str) {
        Ok(g) => g,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    if !state.group_commit_limiter.check(group_id) {
        return err_resp(
            StatusCode::TOO_MANY_REQUESTS,
            "group commit rate limit exceeded; retry shortly",
        );
    }
    let Ok(commit_bytes) = STANDARD.decode(req.commit_b64.trim()) else {
        return err_resp(StatusCode::BAD_REQUEST, "invalid commit base64");
    };
    if commit_bytes.is_empty() || commit_bytes.len() > MAX_COMMIT_BYTES {
        return err_resp(StatusCode::BAD_REQUEST, "commit size out of bounds");
    }
    let welcome_bytes = match req.welcome_b64 {
        Some(b64) => match STANDARD.decode(b64.trim()) {
            Ok(b) if b.len() <= MAX_COMMIT_BYTES => Some(b),
            _ => return err_resp(StatusCode::BAD_REQUEST, "invalid welcome payload"),
        },
        None => None,
    };
    let group_info_bytes = match req.group_info_b64 {
        Some(b64) => match STANDARD.decode(b64.trim()) {
            Ok(b) if b.len() <= MAX_COMMIT_BYTES => Some(b),
            _ => return err_resp(StatusCode::BAD_REQUEST, "invalid group_info payload"),
        },
        None => None,
    };

    let now_ms = state.clock.now_ms();
    let hs_ttl_ms = u64::from(state.config.mailbox.handshake_ttl_days) * 86_400_000;
    let rec = GroupCommitRecord {
        group_id,
        epoch: req.expected_epoch,
        sender_account: ctx.account_id,
        sender_device: ctx.device_id,
        commit_bytes: commit_bytes.clone(),
        welcome_bytes,
        group_info_bytes,
        server_ts_ms: now_ms,
        expires_at_ms: now_ms.saturating_add(hs_ttl_ms),
    };

    match state
        .storage
        .commit_group_epoch(req.expected_epoch, &rec)
        .await
    {
        Ok(new_epoch) => {
            // Update routing membership metadata (server never reads content).
            let existing_members = state
                .storage
                .list_conversation_members(group_id)
                .await
                .unwrap_or_default();
            let mut member_set: HashSet<AccountId> = existing_members.into_iter().collect();
            let max_group_size = state.config.limits.max_group_size;
            if member_set.insert(ctx.account_id) {
                let _ = state
                    .storage
                    .add_conversation_member(group_id, ctx.account_id, now_ms)
                    .await;
            }
            for raw_acc in req.member_accounts {
                if member_set.len() >= max_group_size {
                    break;
                }
                if let Ok(acc_id) = AccountId::parse_str(&raw_acc)
                    && member_set.insert(acc_id)
                {
                    let _ = state
                        .storage
                        .add_conversation_member(group_id, acc_id, now_ms)
                        .await;
                }
            }
            for raw_removed in &req.removed_accounts {
                if let Ok(acc_id) = AccountId::parse_str(raw_removed) {
                    let _ = state
                        .storage
                        .remove_conversation_member(group_id, acc_id)
                        .await;
                    member_set.remove(&acc_id);
                    state
                        .sfu
                        .evict_member_and_broadcast(
                            &state,
                            group_id,
                            acc_id,
                            new_epoch,
                            "membership_removed",
                        )
                        .await;
                }
            }

            // Enqueue commit bytes onto sibling/peer mailboxes under Handshake retention class.
            let member_vec: Vec<AccountId> = member_set.iter().copied().collect();
            let mut seen_devices: HashSet<DeviceId> = HashSet::new();
            let mut targets: Vec<DeviceId> = Vec::new();
            if let Ok(devs) = state
                .storage
                .list_active_devices_for_accounts(&member_vec)
                .await
            {
                for d in devs {
                    if d != ctx.device_id && seen_devices.insert(d) {
                        targets.push(d);
                    }
                }
            }
            if !targets.is_empty() {
                let msg_id = MessageId::new_v7();
                let commit_shared = Bytes::from(commit_bytes);
                let msg_id_bytes = Bytes::copy_from_slice(msg_id.as_bytes());
                let group_id_bytes = Bytes::copy_from_slice(group_id.as_bytes());
                let sender_acc_bytes = Bytes::copy_from_slice(ctx.account_id.as_bytes());
                let sender_dev_bytes = Bytes::copy_from_slice(ctx.device_id.as_bytes());
                if let Ok(outcome) = state
                    .storage
                    .enqueue_message(&EnqueueMessage {
                        client_msg_id: msg_id,
                        conversation_id: group_id,
                        sender_account: ctx.account_id,
                        sender_device: ctx.device_id,
                        target_devices: targets,
                        ciphertext: commit_shared.to_vec(),
                        retention: RetentionKind::Handshake,
                        server_ts_ms: now_ms,
                        expires_at_ms: now_ms.saturating_add(hs_ttl_ms),
                    })
                    .await
                {
                    for (dev, seq) in outcome.delivered_to {
                        let deliver = make_envelope(
                            msg_id_bytes.clone(),
                            envelope::Body::Deliver(Deliver {
                                mailbox_seq: seq,
                                client_msg_id: msg_id_bytes.clone(),
                                conversation_id: group_id_bytes.clone(),
                                sender_account: sender_acc_bytes.clone(),
                                sender_device: sender_dev_bytes.clone(),
                                ciphertext: commit_shared.clone(),
                                server_ts_ms: now_ms,
                                retention: RetentionClass::Handshake as i32,
                                franking_tag: Bytes::new(),
                            }),
                        );
                        if let Ok(frame) =
                            encode_envelope(&deliver, state.config.gateway.max_frame_bytes)
                            && state.hub.try_send(dev, frame) == PushResult::Sent
                        {
                            metrics::counter!("stentor_messages_pushed_live_total").increment(1);
                        }
                    }
                }
            }

            metrics::counter!("stentor_e2ee_group_commits_total").increment(1);
            info!(
                group = %Redacted(group_id.as_bytes()),
                epoch = new_epoch,
                "mls group commit accepted"
            );
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "group_id": group_id.to_string(),
                    "epoch": new_epoch,
                })),
            )
                .into_response()
        }
        Err(StorageError::EpochConflict { expected, actual }) => {
            metrics::counter!("stentor_e2ee_epoch_conflicts_total").increment(1);
            let sync = state
                .storage
                .fetch_group_commits(group_id, expected)
                .await
                .ok();
            let missed: Vec<GroupCommitDto> = sync
                .as_ref()
                .map(|s| s.commits.clone().into_iter().map(commit_to_dto).collect())
                .unwrap_or_default();
            let truncated = sync.as_ref().is_some_and(|s| s.truncated_gap);
            let latest_gi = sync
                .and_then(|s| s.latest_group_info)
                .map(|b| STANDARD.encode(b));
            (
                StatusCode::CONFLICT,
                Json(serde_json::json!({
                    "error": "epoch_conflict",
                    "expected_epoch": expected,
                    "actual_epoch": actual,
                    "truncated_gap": truncated,
                    "missed_commits": missed,
                    "latest_group_info_b64": latest_gi,
                })),
            )
                .into_response()
        }
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// `GET /v1/groups/{group_id}/commits?after_epoch=N`
pub async fn fetch_group_commits_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(gid_str): Path<String>,
    Query(query): Query<CommitsQuery>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers).await {
        return r;
    }
    let group_id = match ConversationId::parse_str(&gid_str) {
        Ok(g) => g,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    match state
        .storage
        .fetch_group_commits(group_id, query.after_epoch)
        .await
    {
        Ok(sync) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "current_epoch": sync.current_epoch,
                "truncated_gap": sync.truncated_gap,
                "commits": sync.commits.into_iter().map(commit_to_dto).collect::<Vec<_>>(),
                "latest_group_info_b64": sync.latest_group_info.map(|b| STANDARD.encode(b)),
            })),
        )
            .into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// `GET /v1/groups/{group_id}/group-info`
pub async fn get_group_info_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(gid_str): Path<String>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers).await {
        return r;
    }
    let group_id = match ConversationId::parse_str(&gid_str) {
        Ok(g) => g,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    match state.storage.get_latest_group_info(group_id).await {
        Ok(Some(gi)) => (
            StatusCode::OK,
            Json(serde_json::json!({ "group_info_b64": STANDARD.encode(gi) })),
        )
            .into_response(),
        Ok(None) => err_resp(StatusCode::NOT_FOUND, "no group info stored"),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}
