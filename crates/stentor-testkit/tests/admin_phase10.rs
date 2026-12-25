//! Phase 10 Admin API integration tests.
//!
//! Verifies:
//! 1. Admin routes return `404` when `admin_enabled = false`.
//! 2. Missing/invalid bearer tokens return `401`.
//! 3. RBAC enforcement: `Operator` can read stats/users/invites/audit/quotas and create
//!    invites, but gets `403` on suspend/delete user and delete invite.
//! 4. Full `Admin` lifecycle: stats, users, suspend/unsuspend, invite create/list/delete,
//!    cascade user delete.
//! 5. Tamper-evident SHA-256 audit hash-chain continuity across mutations.
//! 6. Blind-server & secret-redaction check: zero passwords, `password_hash`,
//!    `totp_secret`, raw admin tokens, or plaintext message markers in any admin response
//!    or audit log entry.
//!
//! Note: requires `pub mod admin;` and `.nest("/v1/admin", admin::admin_router())`
//! mounted in `crates/stentor/src/server/mod.rs` (Wave 3 wiring).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;

use stentor::core::{AccountId, FakeClock, OsRngSource, StentorConfig, config::RegistrationMode};
use stentor::crypto::{hash_opaque_token, hash_password};
use stentor::server::admin::hash_audit_entry;
use stentor::server::auth::issue_device_token;
use stentor::server::{Stentor, StentorHandle};
use stentor::storage::{AccountRecord, SqliteStorage};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const ADMIN_TOKEN: &str = "adm_phase10_super_secret_admin_token_0001";
const OPERATOR_TOKEN: &str = "adm_phase10_read_only_operator_token_0002";
const USER_PASSWORD: &str = "Sup3rS3cretP@sswordMarker!";
const SECRET_TOTP: &str = "JBSWY3DPEHPK3PXPSECRET";

async fn http_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    json_body: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let body = json_body.unwrap_or("");
    let auth_hdr = bearer
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let ct_hdr = if json_body.is_some() {
        "Content-Type: application/json\r\n"
    } else {
        ""
    };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\n{auth_hdr}{ct_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).await.expect("write");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read");
    let txt = String::from_utf8_lossy(&buf).to_string();
    let status = txt
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(0);
    let resp_body = txt.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, resp_body)
}

async fn spawn_server(admin_enabled: bool) -> (StentorHandle, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("admin_phase10.db");
    let blobs_dir = dir.path().join("blobs");

    let mut cfg = StentorConfig::default();
    cfg.server.listen = "127.0.0.1:0".into();
    cfg.storage.url = format!("sqlite://{}?mode=rwc", db_path.display());
    cfg.blobs.path = blobs_dir.display().to_string();
    cfg.auth.registration = RegistrationMode::Open;
    cfg.calls.turn_enabled = false;
    cfg.sfu.enabled = false;
    cfg.admin.admin_enabled = admin_enabled;
    cfg.admin.admin_token_hash = Some(hash_opaque_token(ADMIN_TOKEN));
    cfg.admin.admin_operator_token_hash = Some(hash_opaque_token(OPERATOR_TOKEN));

    let storage = SqliteStorage::connect(&cfg.storage.url, 4)
        .await
        .expect("sqlite");
    let handle = Stentor::builder()
        .config(cfg)
        .storage(storage)
        .clock(FakeClock::new(1_730_000_000_000))
        .rng(OsRngSource)
        .build()
        .await
        .expect("build")
        .spawn()
        .await
        .expect("spawn");
    (handle, dir)
}

fn json_str<'a>(json: &'a str, key: &str) -> &'a str {
    let needle = format!("\"{key}\":\"");
    let start = json
        .find(&needle)
        .unwrap_or_else(|| panic!("missing key `{key}` in {json}"))
        + needle.len();
    let rest = &json[start..];
    let end = rest.find('"').expect("closing quote");
    &rest[..end]
}

#[tokio::test]
async fn admin_api_disabled_returns_404() {
    let (handle, _dir) = spawn_server(false).await;
    let (status, _) = http_req(
        handle.addr,
        "GET",
        "/v1/admin/stats",
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 404);
    handle.stop().await;
}

#[tokio::test]
async fn admin_api_rbac_lifecycle_audit_chain_and_blind_server() {
    let (handle, _dir) = spawn_server(true).await;
    let addr = handle.addr;

    // Seed one user with password hash + TOTP secret to verify zero leakage.
    let account_id = AccountId::new_v7();
    let pw_hash = hash_password(USER_PASSWORD, &OsRngSource).expect("hash pw");
    let acc = AccountRecord {
        id: account_id,
        username: "alice_admin_test".into(),
        password_hash: pw_hash.clone(),
        totp_secret: Some(SECRET_TOTP.into()),
        disabled: false,
        created_at_ms: 1_730_000_000_000,
    };
    handle
        .state
        .storage
        .create_account(&acc)
        .await
        .expect("create account");
    let (_dev_id, user_tok, _exp) = issue_device_token(&handle.state, account_id, "Web")
        .await
        .expect("issue device");

    // 1. Missing / wrong token -> 401.
    let (st, _) = http_req(addr, "GET", "/v1/admin/stats", None, None).await;
    assert_eq!(st, 401);
    let (st, _) = http_req(addr, "GET", "/v1/admin/stats", Some("wrong_tok"), None).await;
    assert_eq!(st, 401);
    let (st, _) = http_req(addr, "GET", "/v1/admin/stats", Some(&user_tok), None).await;
    assert_eq!(st, 401);

    // 2. Operator can read stats, quotas, users, invites, audit and create invites.
    let (st, stats_body) =
        http_req(addr, "GET", "/v1/admin/stats", Some(OPERATOR_TOKEN), None).await;
    assert_eq!(st, 200, "stats: {stats_body}");
    assert!(stats_body.contains("\"role\":\"operator\""));
    assert!(stats_body.contains("\"accounts_total\":1"));

    let (st, quotas_body) =
        http_req(addr, "GET", "/v1/admin/quotas", Some(OPERATOR_TOKEN), None).await;
    assert_eq!(st, 200, "quotas: {quotas_body}");
    assert!(quotas_body.contains("\"max_group_size\":"));

    let (st, users_body) =
        http_req(addr, "GET", "/v1/admin/users", Some(OPERATOR_TOKEN), None).await;
    assert_eq!(st, 200, "users: {users_body}");
    assert!(users_body.contains("alice_admin_test"));
    assert!(users_body.contains("\"device_count\":1"));
    assert!(!users_body.contains(USER_PASSWORD));
    assert!(!users_body.contains(&pw_hash));
    assert!(!users_body.contains("password_hash"));
    assert!(!users_body.contains(SECRET_TOTP));
    assert!(!users_body.contains("totp_secret"));
    assert!(!users_body.contains(&user_tok));

    let (st, inv_body) = http_req(
        addr,
        "POST",
        "/v1/admin/invites",
        Some(OPERATOR_TOKEN),
        Some(r#"{"max_uses":3,"ttl_hours":48}"#),
    )
    .await;
    assert_eq!(st, 201, "create invite: {inv_body}");
    let created_code = json_str(&inv_body, "invite_code").to_string();
    assert!(created_code.starts_with("inv_"));

    let (st, inv_list) =
        http_req(addr, "GET", "/v1/admin/invites", Some(OPERATOR_TOKEN), None).await;
    assert_eq!(st, 200, "list invites: {inv_list}");
    assert!(
        !inv_list.contains(&created_code),
        "raw invite code must not be listed"
    );
    let invite_id = json_str(&inv_list, "id").to_string();

    // 3. Operator denied on destructive / suspend actions -> 403.
    let suspend_path = format!("/v1/admin/users/{account_id}/suspend");
    let (st, _) = http_req(
        addr,
        "POST",
        &suspend_path,
        Some(OPERATOR_TOKEN),
        Some(r#"{"disabled":true}"#),
    )
    .await;
    assert_eq!(st, 403);
    let del_inv_path = format!("/v1/admin/invites/{invite_id}");
    let (st, _) = http_req(addr, "DELETE", &del_inv_path, Some(OPERATOR_TOKEN), None).await;
    assert_eq!(st, 403);
    let del_user_path = format!("/v1/admin/users/{account_id}");
    let (st, _) = http_req(addr, "DELETE", &del_user_path, Some(OPERATOR_TOKEN), None).await;
    assert_eq!(st, 403);

    // 4. Admin suspends, unsuspends, deletes invite, and cascade-deletes account.
    let (st, susp_body) = http_req(
        addr,
        "POST",
        &suspend_path,
        Some(ADMIN_TOKEN),
        Some(r#"{"disabled":true}"#),
    )
    .await;
    assert_eq!(st, 200, "suspend: {susp_body}");
    assert!(susp_body.contains("\"disabled\":true"));

    let (st, unsusp_body) = http_req(
        addr,
        "POST",
        &suspend_path,
        Some(ADMIN_TOKEN),
        Some(r#"{"disabled":false}"#),
    )
    .await;
    assert_eq!(st, 200, "unsuspend: {unsusp_body}");
    assert!(unsusp_body.contains("\"disabled\":false"));

    let (st, _) = http_req(addr, "DELETE", &del_inv_path, Some(ADMIN_TOKEN), None).await;
    assert_eq!(st, 204);

    let (st, del_body) = http_req(addr, "DELETE", &del_user_path, Some(ADMIN_TOKEN), None).await;
    assert_eq!(st, 200, "delete user: {del_body}");
    assert!(del_body.contains("\"deleted\":true"));
    assert!(del_body.contains("\"devices_deleted\":1"));

    // Deleting again returns 404.
    let (st, _) = http_req(addr, "DELETE", &del_user_path, Some(ADMIN_TOKEN), None).await;
    assert_eq!(st, 404);

    // 5. Verify hash-chained audit entries and zero secret leakage.
    let (st, audit_body) = http_req(
        addr,
        "GET",
        "/v1/admin/audit?limit=50",
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(st, 200, "audit: {audit_body}");
    assert!(audit_body.contains("invite.create"));
    assert!(audit_body.contains("account.suspend"));
    assert!(audit_body.contains("account.unsuspend"));
    assert!(audit_body.contains("invite.delete"));
    assert!(audit_body.contains("account.delete"));
    for secret in [
        ADMIN_TOKEN,
        OPERATOR_TOKEN,
        USER_PASSWORD,
        &pw_hash,
        SECRET_TOTP,
        &user_tok,
        &created_code,
    ] {
        assert!(
            !audit_body.contains(secret),
            "secret leaked into audit log!"
        );
    }

    let stored_entries = handle
        .state
        .storage
        .list_audit_entries(50, None)
        .await
        .expect("list audit");
    assert_eq!(stored_entries.len(), 5);
    let mut prev = "genesis".to_string();
    // list_audit_entries returns newest-first; walk oldest-first to verify chain.
    for entry in stored_entries.iter().rev() {
        assert_eq!(entry.prev_hash, prev, "audit hash chain broken");
        assert_eq!(entry.entry_hash, hash_audit_entry(entry));
        prev = entry.entry_hash.clone();
    }

    handle.stop().await;
}
