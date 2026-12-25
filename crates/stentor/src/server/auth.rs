//! Account registration, Argon2id login, opaque device tokens, TOTP, and invite handling.

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use stentor_core::{
    AccountId, DeviceId, InviteId, Redacted, config::RegistrationMode, ids::normalize_username,
};
use stentor_crypto::{
    generate_opaque_token, hash_opaque_token, hash_password, verify_opaque_token, verify_password,
};
use stentor_storage::{AccountRecord, DeviceRecord, InviteRecord, TokenRecord};
use totp_rs::{Algorithm, Builder as TotpBuilder, Secret};
use tracing::info;

use crate::server::AppState;

/// Authenticated session context extracted from a Bearer token.
#[derive(Debug, Clone)]
pub struct AuthContext {
    /// Authenticated account ID.
    pub account_id: AccountId,
    /// Authenticated device ID.
    pub device_id: DeviceId,
    /// SHA-256 hash of the presented token (used for rotation/revocation).
    pub token_hash: String,
}

/// Request body for `POST /v1/auth/register`.
#[derive(Deserialize)]
pub struct RegisterRequest {
    /// Desired account handle (normalized to lowercase).
    pub username: String,
    /// Account password (hashed with Argon2id; never stored in plaintext).
    pub password: String,
    /// Optional human-readable label for the initial device.
    pub device_label: Option<String>,
    /// Required when server registration mode is `invite-only`.
    pub invite_code: Option<String>,
}

impl std::fmt::Debug for RegisterRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegisterRequest")
            .field("username", &Redacted::str(&self.username))
            .field("password", &"[REDACTED]")
            .field("device_label", &self.device_label)
            .field(
                "invite_code",
                &self.invite_code.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Request body for `POST /v1/auth/login`.
#[derive(Deserialize)]
pub struct LoginRequest {
    /// Account handle.
    pub username: String,
    /// Account password.
    pub password: String,
    /// Optional human-readable label for the newly registered device.
    pub device_label: Option<String>,
    /// 6-digit TOTP code when TOTP is enabled on the account.
    pub totp_code: Option<String>,
}

impl std::fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginRequest")
            .field("username", &Redacted::str(&self.username))
            .field("password", &"[REDACTED]")
            .field("device_label", &self.device_label)
            .field("totp_code", &self.totp_code.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Successful registration or login response issuing an opaque device bearer token.
#[derive(Serialize)]
pub struct AuthResponse {
    /// Unique account UUID string.
    pub account_id: String,
    /// Normalized account handle.
    pub username: String,
    /// Unique device UUID string.
    pub device_id: String,
    /// Newly issued opaque bearer token (returned once; only hash is persisted).
    pub device_token: String,
    /// Token expiration timestamp (ms since Unix epoch).
    pub expires_at_ms: u64,
}

impl std::fmt::Debug for AuthResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthResponse")
            .field("account_id", &self.account_id)
            .field("username", &Redacted::str(&self.username))
            .field("device_id", &self.device_id)
            .field("device_token", &"[REDACTED]")
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

/// Public summary of a registered device returned by `GET /v1/auth/devices`.
#[derive(Debug, Serialize)]
pub struct DeviceSummary {
    /// Unique device UUID string.
    pub device_id: String,
    /// User-facing device label.
    pub label: String,
    /// Whether this device has been revoked.
    pub revoked: bool,
    /// Last authenticated activity timestamp (ms).
    pub last_seen_ms: u64,
    /// Creation timestamp (ms).
    pub created_at_ms: u64,
}

/// Account handle lookup response returned by `GET /v1/accounts/{username}`.
#[derive(Debug, Serialize)]
pub struct AccountLookupResponse {
    /// Unique account UUID string.
    pub account_id: String,
    /// Normalized account handle.
    pub username: String,
}

/// TOTP enrollment payload returned by `POST /v1/auth/totp/setup`.
#[derive(Serialize)]
pub struct TotpSetupResponse {
    /// Base32-encoded shared secret.
    pub secret_base32: String,
    /// Standard `otpauth://` provisioning URI.
    pub otpauth_url: String,
}

impl std::fmt::Debug for TotpSetupResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TotpSetupResponse")
            .field("secret_base32", &"[REDACTED]")
            .field("otpauth_url", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: String,
}

fn json_err(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ErrorBody { error: msg.into() })).into_response()
}

fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    let val = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    val.strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Verify an opaque bearer token against storage and return the [`AuthContext`].
pub async fn authenticate_token(
    state: &AppState,
    raw_token: &str,
) -> Result<AuthContext, &'static str> {
    let hash = hash_opaque_token(raw_token);
    let rec = state
        .storage
        .get_token(&hash)
        .await
        .map_err(|_| "storage error")?
        .ok_or("invalid token")?;

    // Constant-time verification against stored digest.
    if !verify_opaque_token(raw_token, &rec.token_hash) {
        return Err("invalid token");
    }
    if rec.revoked {
        return Err("token revoked");
    }
    let now_ms = state.clock.now_ms();
    if rec.expires_at_ms <= now_ms {
        return Err("token expired");
    }
    let acc = state
        .storage
        .get_account_by_id(rec.account_id)
        .await
        .map_err(|_| "storage error")?
        .ok_or("account not found")?;
    if acc.disabled {
        return Err("account disabled");
    }
    let dev = state
        .storage
        .get_device(rec.device_id)
        .await
        .map_err(|_| "storage error")?
        .ok_or("device not found")?;
    if dev.revoked {
        return Err("device revoked");
    }
    let _ = state.storage.touch_device(rec.device_id, now_ms).await;
    Ok(AuthContext {
        account_id: rec.account_id,
        device_id: rec.device_id,
        token_hash: rec.token_hash,
    })
}

pub(crate) async fn require_auth(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<AuthContext, Response> {
    let token = extract_bearer(headers)
        .ok_or_else(|| json_err(StatusCode::UNAUTHORIZED, "missing bearer token"))?;
    authenticate_token(state, token)
        .await
        .map_err(|msg| json_err(StatusCode::UNAUTHORIZED, msg))
}

/// Issue a new device record + hashed opaque token pair.
pub async fn issue_device_token(
    state: &AppState,
    account_id: AccountId,
    label: &str,
) -> Result<(DeviceId, String, u64), String> {
    let now_ms = state.clock.now_ms();
    let device_id = DeviceId::new_v7();
    let dev = DeviceRecord {
        id: device_id,
        account_id,
        label: label.chars().take(64).collect(),
        revoked: false,
        last_seen_ms: now_ms,
        created_at_ms: now_ms,
    };
    state
        .storage
        .create_device(&dev)
        .await
        .map_err(|e| e.to_string())?;

    let token = generate_opaque_token(state.rng.as_ref(), "st").map_err(|e| e.to_string())?;
    let ttl_ms = u64::from(state.config.auth.token_ttl_days) * 86_400_000;
    let expires_at_ms = now_ms.saturating_add(ttl_ms);
    let token_rec = TokenRecord {
        token_hash: hash_opaque_token(token.expose()),
        account_id,
        device_id,
        expires_at_ms,
        revoked: false,
        created_at_ms: now_ms,
    };
    state
        .storage
        .create_token(&token_rec)
        .await
        .map_err(|e| e.to_string())?;

    Ok((device_id, token.expose().to_string(), expires_at_ms))
}

/// Create a new invite code and persist only its SHA-256 hash.
pub async fn create_invite_code(
    state: &AppState,
    max_uses: u32,
    ttl_hours: u64,
) -> Result<String, String> {
    let code = generate_opaque_token(state.rng.as_ref(), "inv").map_err(|e| e.to_string())?;
    let now_ms = state.clock.now_ms();
    let rec = InviteRecord {
        id: InviteId::new_v7(),
        code_hash: hash_opaque_token(code.expose()),
        max_uses: max_uses.max(1),
        uses: 0,
        expires_at_ms: now_ms.saturating_add(ttl_hours.saturating_mul(3_600_000)),
        created_at_ms: now_ms,
    };
    state
        .storage
        .create_invite(&rec)
        .await
        .map_err(|e| e.to_string())?;
    Ok(code.expose().to_string())
}

/// `POST /v1/auth/register`
pub async fn register_handler(
    State(state): State<AppState>,
    Json(req): Json<RegisterRequest>,
) -> Response {
    let now_ms = state.clock.now_ms();
    match state.config.auth.registration {
        RegistrationMode::Closed => {
            return json_err(StatusCode::FORBIDDEN, "registration is closed");
        }
        RegistrationMode::InviteOnly => {
            let Some(code) = req.invite_code.as_deref() else {
                return json_err(StatusCode::FORBIDDEN, "invite code required");
            };
            let code_hash = hash_opaque_token(code.trim());
            if state
                .storage
                .consume_invite(&code_hash, now_ms)
                .await
                .is_err()
            {
                return json_err(
                    StatusCode::FORBIDDEN,
                    "invalid, expired, or used invite code",
                );
            }
        }
        RegistrationMode::Open => {}
    }

    let username = match normalize_username(&req.username) {
        Ok(u) => u,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
    };
    if req.password.len() < state.config.auth.min_password_len {
        return json_err(
            StatusCode::BAD_REQUEST,
            format!(
                "password must be at least {} characters",
                state.config.auth.min_password_len
            ),
        );
    }

    let password_hash = match hash_password(&req.password, state.rng.as_ref()) {
        Ok(h) => h,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let account_id = AccountId::new_v7();
    let acc = AccountRecord {
        id: account_id,
        username: username.clone(),
        password_hash,
        totp_secret: None,
        disabled: false,
        created_at_ms: now_ms,
    };
    if let Err(e) = state.storage.create_account(&acc).await {
        return json_err(StatusCode::CONFLICT, e.to_string());
    }

    let label = req.device_label.as_deref().unwrap_or("default");
    let (device_id, device_token, expires_at_ms) =
        match issue_device_token(&state, account_id, label).await {
            Ok(v) => v,
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
        };

    metrics::counter!("stentor_auth_registrations_total").increment(1);
    info!(account = %Redacted(account_id.as_bytes()), "account registered");

    (
        StatusCode::CREATED,
        Json(AuthResponse {
            account_id: account_id.to_string(),
            username,
            device_id: device_id.to_string(),
            device_token,
            expires_at_ms,
        }),
    )
        .into_response()
}

/// `POST /v1/auth/login`
pub async fn login_handler(
    State(state): State<AppState>,
    Json(req): Json<LoginRequest>,
) -> Response {
    let username = match normalize_username(&req.username) {
        Ok(u) => u,
        Err(_) => return json_err(StatusCode::UNAUTHORIZED, "invalid credentials"),
    };
    let acc = match state.storage.get_account_by_username(&username).await {
        Ok(Some(a)) => a,
        Ok(None) => return json_err(StatusCode::UNAUTHORIZED, "invalid credentials"),
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if acc.disabled {
        return json_err(StatusCode::FORBIDDEN, "account disabled");
    }
    let ok = verify_password(&req.password, &acc.password_hash).unwrap_or_default();
    if !ok {
        metrics::counter!("stentor_auth_login_failures_total").increment(1);
        return json_err(StatusCode::UNAUTHORIZED, "invalid credentials");
    }

    if let Some(ref secret_b32) = acc.totp_secret {
        let Some(ref code) = req.totp_code else {
            return json_err(StatusCode::UNAUTHORIZED, "totp code required");
        };
        if !verify_totp_code(secret_b32, code) {
            metrics::counter!("stentor_auth_login_failures_total").increment(1);
            return json_err(StatusCode::UNAUTHORIZED, "invalid totp code");
        }
    }

    let label = req.device_label.as_deref().unwrap_or("default");
    let (device_id, device_token, expires_at_ms) =
        match issue_device_token(&state, acc.id, label).await {
            Ok(v) => v,
            Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e),
        };

    metrics::counter!("stentor_auth_logins_total").increment(1);
    info!(account = %Redacted(acc.id.as_bytes()), "device logged in");

    (
        StatusCode::OK,
        Json(AuthResponse {
            account_id: acc.id.to_string(),
            username: acc.username,
            device_id: device_id.to_string(),
            device_token,
            expires_at_ms,
        }),
    )
        .into_response()
}

/// `POST /v1/auth/devices/rotate`
pub async fn rotate_token_handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match require_auth(&state, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let new_tok = match generate_opaque_token(state.rng.as_ref(), "st") {
        Ok(t) => t,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let now_ms = state.clock.now_ms();
    let expires_at_ms =
        now_ms.saturating_add(u64::from(state.config.auth.token_ttl_days) * 86_400_000);
    let rec = TokenRecord {
        token_hash: hash_opaque_token(new_tok.expose()),
        account_id: ctx.account_id,
        device_id: ctx.device_id,
        expires_at_ms,
        revoked: false,
        created_at_ms: now_ms,
    };
    if let Err(e) = state.storage.rotate_token(&ctx.token_hash, &rec).await {
        return json_err(StatusCode::UNAUTHORIZED, e.to_string());
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "device_id": ctx.device_id.to_string(),
            "device_token": new_tok.expose(),
            "expires_at_ms": expires_at_ms,
        })),
    )
        .into_response()
}

/// `GET /v1/auth/devices`
pub async fn list_devices_handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match require_auth(&state, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let devs = match state.storage.list_devices(ctx.account_id).await {
        Ok(d) => d,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let out: Vec<DeviceSummary> = devs
        .into_iter()
        .map(|d| DeviceSummary {
            device_id: d.id.to_string(),
            label: d.label,
            revoked: d.revoked,
            last_seen_ms: d.last_seen_ms,
            created_at_ms: d.created_at_ms,
        })
        .collect();
    (StatusCode::OK, Json(out)).into_response()
}

/// `DELETE /v1/auth/devices/{id}`
pub async fn revoke_device_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
) -> Response {
    let ctx = match require_auth(&state, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let dev_id = match DeviceId::parse_str(&id_str) {
        Ok(d) => d,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
    };
    if let Err(e) = state.storage.revoke_device(ctx.account_id, dev_id).await {
        return json_err(StatusCode::NOT_FOUND, e.to_string());
    }
    StatusCode::NO_CONTENT.into_response()
}

/// `POST /v1/auth/totp/setup`
pub async fn totp_setup_handler(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ctx = match require_auth(&state, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let acc = match state.storage.get_account_by_id(ctx.account_id).await {
        Ok(Some(a)) => a,
        Ok(None) => return json_err(StatusCode::NOT_FOUND, "account not found"),
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let mut secret_bytes = [0u8; 20];
    if let Err(e) = state.rng.fill_bytes(&mut secret_bytes) {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    let secret = Secret::from(secret_bytes.to_vec());
    zeroize::Zeroize::zeroize(&mut secret_bytes);
    let secret_b32 = secret.to_base32();
    let totp = match TotpBuilder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_secret(secret)
        .with_account_name(acc.username.clone())
        .with_issuer(Some("Stentor"))
        .build()
    {
        Ok(t) => t,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let otpauth_url = match totp.to_url() {
        Ok(u) => u,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if let Err(e) = state
        .storage
        .set_account_totp(ctx.account_id, Some(&secret_b32))
        .await
    {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    (
        StatusCode::OK,
        Json(TotpSetupResponse {
            secret_base32: secret_b32,
            otpauth_url,
        }),
    )
        .into_response()
}

/// `GET /v1/accounts/{username}` — handle lookup for starting 1:1 conversations.
pub async fn lookup_account_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(raw_username): Path<String>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers).await {
        return r;
    }
    let username = match normalize_username(&raw_username) {
        Ok(u) => u,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
    };
    match state.storage.get_account_by_username(&username).await {
        Ok(Some(acc)) => (
            StatusCode::OK,
            Json(AccountLookupResponse {
                account_id: acc.id.to_string(),
                username: acc.username,
            }),
        )
            .into_response(),
        Ok(None) => json_err(StatusCode::NOT_FOUND, "account not found"),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

fn verify_totp_code(secret_b32: &str, code: &str) -> bool {
    let Ok(secret) = Secret::try_from_base32(secret_b32) else {
        return false;
    };
    let Ok(totp) = TotpBuilder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_secret(secret)
        .with_account_name("user")
        .build()
    else {
        return false;
    };
    totp.check_current(code.trim()).is_some()
}
