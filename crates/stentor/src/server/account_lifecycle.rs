//! Phase 10 GDPR-style self-service account export and deletion lifecycle handlers.
//!
//! **Blind server invariant:** export payloads contain ONLY non-secret account
//! metadata (no passwords, TOTP secrets, token hashes, private keys, or plaintext).
//! Account deletion cascades across DB rows, performs best-effort physical blob
//! removal for unreferenced owned blobs, and records a metadata-only audit entry.

use axum::{
    Json, Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get},
};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::server::{AppState, auth::require_auth, privacy::append_audit_event};

const CONFIRM_DELETE_HEADER: &str = "x-stentor-confirm-delete";
const CONFIRM_DELETE_VALUE: &str = "DELETE";

#[derive(Debug, Serialize)]
struct ErrJson {
    error: String,
}

fn err_resp(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ErrJson { error: msg.into() })).into_response()
}

/// Optional JSON body accepted by `DELETE /v1/account` for explicit confirmation.
#[derive(Debug, Deserialize)]
pub struct DeleteAccountRequest {
    /// Must equal `"DELETE"` if not supplied via `X-Stentor-Confirm-Delete`.
    pub confirm: Option<String>,
}

/// Build a sub-router intended to be nested under `/v1/account`.
///
/// Routes:
/// - `GET /export` -> [`export_account_handler`]
/// - `DELETE /` -> [`delete_account_handler`]
pub fn account_lifecycle_router() -> Router<AppState> {
    Router::new()
        .route("/export", get(export_account_handler))
        .route("/", delete(delete_account_handler))
}

fn is_delete_confirmed(headers: &HeaderMap, body: &Bytes) -> bool {
    let header_ok = headers
        .get(CONFIRM_DELETE_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .is_some_and(|v| v == CONFIRM_DELETE_VALUE);
    if header_ok {
        return true;
    }
    if body.is_empty() {
        return false;
    }
    serde_json::from_slice::<DeleteAccountRequest>(body)
        .ok()
        .and_then(|req| req.confirm)
        .map(|s| s.trim().to_string())
        .is_some_and(|v| v == CONFIRM_DELETE_VALUE)
}

/// `GET /v1/account/export` — export strictly non-secret metadata for the authenticated account.
pub async fn export_account_handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match require_auth(&state, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };

    let now_ms = state.clock.now_ms();
    let export = match state
        .storage
        .export_account_metadata(ctx.account_id, now_ms)
        .await
    {
        Ok(Some(rec)) => rec,
        Ok(None) => return err_resp(StatusCode::NOT_FOUND, "account not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let account_id_str = ctx.account_id.to_string();
    let detail_json = serde_json::json!({
        "devices": export.devices.len(),
        "conversations": export.conversation_ids.len(),
        "blobs": export.blob_count,
    })
    .to_string();
    if let Err(err) = append_audit_event(
        state.storage.as_ref(),
        "account",
        &account_id_str,
        "account.export",
        "account",
        &account_id_str,
        &detail_json,
        state.clock.as_ref(),
    )
    .await
    {
        warn!(error = %err, "failed to append account.export audit log entry");
    }

    (StatusCode::OK, Json(export)).into_response()
}

/// `DELETE /v1/account` — cascade-delete the authenticated account and its owned data.
///
/// Requires explicit confirmation via header `X-Stentor-Confirm-Delete: DELETE`
/// or JSON body `{"confirm":"DELETE"}`.
pub async fn delete_account_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ctx = match require_auth(&state, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };

    if !is_delete_confirmed(&headers, &body) {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "account deletion requires X-Stentor-Confirm-Delete: DELETE or {\"confirm\":\"DELETE\"}",
        );
    }

    let summary = match state.storage.delete_account_cascade(ctx.account_id).await {
        Ok(s) => s,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    if !summary.account_deleted {
        return err_resp(StatusCode::NOT_FOUND, "account not found");
    }

    let mut blobs_deleted_physically: u64 = 0;
    for blob_id in &summary.owned_blob_ids {
        // Only remove physical ciphertext if no metadata row remains referencing it.
        if let Ok(None) = state.storage.get_blob(blob_id).await {
            let hex_id = hex::encode(blob_id);
            match state.blob_store.delete(&hex_id).await {
                Ok(true) => blobs_deleted_physically = blobs_deleted_physically.saturating_add(1),
                Ok(false) => {}
                Err(err) => {
                    warn!(error = %err, "best-effort blob deletion failed during account delete");
                }
            }
        }
    }

    let account_id_str = ctx.account_id.to_string();
    let detail_json = serde_json::json!({
        "devices_deleted": summary.devices_deleted,
        "mailbox_rows_deleted": summary.mailbox_rows_deleted,
        "push_registrations_deleted": summary.push_tokens_deleted,
        "blob_refs_deleted": summary.blob_refs_deleted,
        "owned_blobs": summary.owned_blob_ids.len(),
        "blobs_deleted_physically": blobs_deleted_physically,
    })
    .to_string();
    if let Err(err) = append_audit_event(
        state.storage.as_ref(),
        "account",
        &account_id_str,
        "account.delete",
        "account",
        &account_id_str,
        &detail_json,
        state.clock.as_ref(),
    )
    .await
    {
        warn!(error = %err, "failed to append account.delete audit log entry");
    }

    (StatusCode::OK, Json(summary)).into_response()
}
