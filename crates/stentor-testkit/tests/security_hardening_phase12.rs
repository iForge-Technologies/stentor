//! Phase 12 internal security hardening verification suite.
//!
//! Verifies:
//! 1. `Debug` output redacts all secrets across `StentorConfig` and newly hardened
//!    auth, TURN, QR-linking, storage, and abuse-report structs.
//! 2. Constant-time verification helpers (opaque tokens, webhook HMAC, message
//!    franking, and call-link tokens) reject tampered, bit-flipped, and truncated
//!    inputs consistently.
//! 3. Unified audit hash-chain detects single-byte tampering in `detail_json`,
//!    `prev_hash`, `entry_hash`, metadata fields, and entry reordering.
//! 4. `insecure-test-cipher` release compile-ban guard is present and `Redacted`
//!    hides raw identifiers.

use std::path::PathBuf;

use stentor::server::{
    auth::{AuthResponse, LoginRequest, RegisterRequest, TotpSetupResponse},
    calls::TurnCredentialsResponse,
    privacy::{
        FrankingKey, GENESIS_AUDIT_HASH, compute_audit_entry_hash, compute_franking_commitment,
        compute_franking_tag, hash_audit_record, verify_abuse_report, verify_audit_chain,
        verify_audit_chain_newest_first, verify_franking_tag,
    },
    turn::TurnCredentials,
    webhooks::{sign_webhook_payload, verify_webhook_signature},
};
use stentor_client_core::{
    call_links::{CallLinkManager, CallLinkPolicy},
    profile::{AbuseReport, ReportReason},
};
use stentor_core::{
    AccountId, DeviceId, MessageId, Redacted, SeededRng,
    config::{StentorConfig, TurnsMode, WebhookEndpointConfig},
};
use stentor_crypto::{
    LinkingQrPayload, constant_time_eq, generate_opaque_token, hash_opaque_token,
    verify_opaque_token,
};
use stentor_storage::{AccountRecord, AuditLogRecord};

fn assert_absent(haystack: &str, needle: &str, label: &str) {
    assert!(
        !haystack.contains(needle),
        "{label} leaked secret substring into Debug output: {haystack}"
    );
}

#[test]
fn config_debug_redacts_all_secret_fields() {
    let mut cfg = StentorConfig::default();

    let s3_access = "AKIA_SENTINEL_ACCESS_991";
    let s3_secret = "S3_SENTINEL_SECRET_882";
    let turn_secret = "TURN_SENTINEL_HMAC_773";
    let vapid_priv = "VAPID_SENTINEL_PRIV_664";
    let fcm_token = "FCM_SENTINEL_BEARER_555";
    let apns_pem = "APNS_SENTINEL_PRIVATE_KEY_446";
    let apns_jwt = "APNS_SENTINEL_JWT_337";
    let admin_hash = "deadbeef_admin_hash_sentinel_228";
    let operator_hash = "cafebabe_operator_hash_sentinel_119";
    let franking_key = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
    let wh_secret = "WHSEC_SENTINEL_SIGNING_000";

    cfg.blobs.s3_access_key = Some(s3_access.into());
    cfg.blobs.s3_secret_key = Some(s3_secret.into());
    cfg.calls.turn_shared_secret = Some(turn_secret.into());
    cfg.push.push_vapid_private_key = Some(vapid_priv.into());
    cfg.push.push_fcm_bearer_token = Some(fcm_token.into());
    cfg.push.push_apns_private_key_pem = Some(apns_pem.into());
    cfg.push.push_apns_bearer_token = Some(apns_jwt.into());
    cfg.admin.admin_token_hash = Some(admin_hash.into());
    cfg.admin.admin_operator_token_hash = Some(operator_hash.into());
    cfg.privacy.franking_key_hex = Some(franking_key.into());
    cfg.plugins.webhooks.push(WebhookEndpointConfig {
        id: "audit-hook".into(),
        url: "https://hooks.example.org/events".into(),
        secret: wh_secret.into(),
        events: vec!["room_created".into()],
        enabled: true,
    });

    let rendered = format!("{cfg:?}");
    for (secret, label) in [
        (s3_access, "blobs.s3_access_key"),
        (s3_secret, "blobs.s3_secret_key"),
        (turn_secret, "calls.turn_shared_secret"),
        (vapid_priv, "push.push_vapid_private_key"),
        (fcm_token, "push.push_fcm_bearer_token"),
        (apns_pem, "push.push_apns_private_key_pem"),
        (apns_jwt, "push.push_apns_bearer_token"),
        (admin_hash, "admin.admin_token_hash"),
        (operator_hash, "admin.admin_operator_token_hash"),
        (franking_key, "privacy.franking_key_hex"),
        (wh_secret, "plugins.webhooks[0].secret"),
    ] {
        assert_absent(&rendered, secret, label);
    }
    assert!(rendered.contains("[REDACTED]"));
}

#[test]
fn runtime_secret_structs_redact_debug_output() {
    let reg = RegisterRequest {
        username: "alice_private_handle".into(),
        password: "super-secret-password-1!".into(),
        device_label: Some("laptop".into()),
        invite_code: Some("INV-SECRET-CODE-99".into()),
    };
    let reg_dbg = format!("{reg:?}");
    assert_absent(&reg_dbg, "alice_private_handle", "RegisterRequest.username");
    assert_absent(
        &reg_dbg,
        "super-secret-password-1!",
        "RegisterRequest.password",
    );
    assert_absent(
        &reg_dbg,
        "INV-SECRET-CODE-99",
        "RegisterRequest.invite_code",
    );

    let login = LoginRequest {
        username: "bob_private_handle".into(),
        password: "login-secret-pass-2!".into(),
        device_label: None,
        totp_code: Some("654321".into()),
    };
    let login_dbg = format!("{login:?}");
    assert_absent(&login_dbg, "bob_private_handle", "LoginRequest.username");
    assert_absent(&login_dbg, "login-secret-pass-2!", "LoginRequest.password");
    assert_absent(&login_dbg, "654321", "LoginRequest.totp_code");

    let auth_resp = AuthResponse {
        account_id: "acc-1".into(),
        username: "carol_private_handle".into(),
        device_id: "dev-1".into(),
        device_token: "st_raw_device_bearer_token_xyz".into(),
        expires_at_ms: 999,
    };
    let auth_dbg = format!("{auth_resp:?}");
    assert_absent(&auth_dbg, "carol_private_handle", "AuthResponse.username");
    assert_absent(
        &auth_dbg,
        "st_raw_device_bearer_token_xyz",
        "AuthResponse.device_token",
    );

    let totp = TotpSetupResponse {
        secret_base32: "JBSWY3DPEHPK3PXP".into(),
        otpauth_url: "otpauth://totp/Stentor:alice?secret=JBSWY3DPEHPK3PXP".into(),
    };
    let totp_dbg = format!("{totp:?}");
    assert_absent(&totp_dbg, "JBSWY3DPEHPK3PXP", "TotpSetupResponse");

    let turn_creds = TurnCredentials {
        username: "1700000000:acc".into(),
        password: "turn-hmac-password-sentinel".into(),
        ttl_secs: 3600,
        expires_at_secs: 1_700_000_000,
    };
    assert_absent(
        &format!("{turn_creds:?}"),
        "turn-hmac-password-sentinel",
        "TurnCredentials.password",
    );

    let turn_resp = TurnCredentialsResponse {
        uris: vec!["turns:turn.example.org:5349".into()],
        username: "1700000000:acc".into(),
        password: "turn-resp-password-sentinel".into(),
        ttl_secs: 3600,
        expires_at_secs: 1_700_000_000,
        turns_mode: TurnsMode::Port5349,
    };
    assert_absent(
        &format!("{turn_resp:?}"),
        "turn-resp-password-sentinel",
        "TurnCredentialsResponse.password",
    );

    let pairing_token = vec![0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44];
    let qr = LinkingQrPayload {
        ephemeral_pk: vec![1u8; 32],
        pairing_token,
        endpoint: "https://chat.example.org".into(),
        new_device_id: DeviceId::new_v7(),
        new_device_signing_pk: vec![2u8; 32],
    };
    let qr_dbg = format!("{qr:?}");
    assert_absent(&qr_dbg, "170, 187, 204", "LinkingQrPayload.pairing_token");
    assert!(qr_dbg.contains("[REDACTED]"));

    let account = AccountRecord {
        id: AccountId::new_v7(),
        username: "dave".into(),
        password_hash: "$argon2id$v=19$sentinel_hash".into(),
        totp_secret: Some("TOTP_SENTINEL_BASE32".into()),
        disabled: false,
        created_at_ms: 100,
    };
    let acc_dbg = format!("{account:?}");
    assert_absent(&acc_dbg, "sentinel_hash", "AccountRecord.password_hash");
    assert_absent(
        &acc_dbg,
        "TOTP_SENTINEL_BASE32",
        "AccountRecord.totp_secret",
    );

    let report = AbuseReport {
        report_id: "rep-1".into(),
        reported_account: "eve".into(),
        conversation_id: Some("conv-1".into()),
        target_msg_id: Some("msg-1".into()),
        reason: ReportReason::Harassment,
        note: Some("private-reporter-note".into()),
        franking_commitment_hex: Some("abcd".into()),
        franking_revealed_plaintext: Some("sensitive-reported-body".into()),
        created_at_ms: 100,
    };
    let rep_dbg = format!("{report:?}");
    assert_absent(&rep_dbg, "private-reporter-note", "AbuseReport.note");
    assert_absent(
        &rep_dbg,
        "sensitive-reported-body",
        "AbuseReport.franking_revealed_plaintext",
    );
}

#[test]
fn constant_time_verifiers_reject_tampered_and_truncated_inputs() {
    let rng = SeededRng::new(2026);

    // 1. Opaque token verification
    let tok = generate_opaque_token(&rng, "st").expect("generate token");
    let tok_hash = hash_opaque_token(tok.expose());
    assert!(verify_opaque_token(tok.expose(), &tok_hash));
    assert_eq!(format!("{tok:?}"), "OpaqueToken([REDACTED])");
    let mut bad_tok = tok.expose().to_string();
    bad_tok.pop();
    assert!(!verify_opaque_token(&bad_tok, &tok_hash));
    assert!(!verify_opaque_token(
        tok.expose(),
        &tok_hash[..tok_hash.len() - 2]
    ));
    assert!(!verify_opaque_token(tok.expose(), ""));
    assert!(!constant_time_eq(b"abcdef", b"abcde"));
    assert!(!constant_time_eq(b"abcdef", b"abcdeg"));
    assert!(constant_time_eq(b"abcdef", b"abcdef"));

    // 2. Webhook HMAC-SHA256 verification
    let secret = "whsec_phase12_test_key";
    let ts = 1_760_000_000u64;
    let event_id = "01960000-0000-7000-8000-000000000001";
    let body = r#"{"kind":"room_created","room_id":"r1"}"#;
    let sig = sign_webhook_payload(secret, ts, event_id, body);
    assert!(verify_webhook_signature(secret, ts, event_id, body, &sig));
    assert!(!verify_webhook_signature(
        secret,
        ts,
        event_id,
        body,
        &sig[..sig.len() - 1]
    ));
    let mut flipped_sig = sig.clone().into_bytes();
    let last = flipped_sig.len() - 1;
    flipped_sig[last] = if flipped_sig[last] == b'0' {
        b'1'
    } else {
        b'0'
    };
    assert!(!verify_webhook_signature(
        secret,
        ts,
        event_id,
        body,
        std::str::from_utf8(&flipped_sig).expect("utf8")
    ));
    assert!(!verify_webhook_signature(
        secret,
        ts + 1,
        event_id,
        body,
        &sig
    ));
    assert!(!verify_webhook_signature(
        secret,
        ts,
        event_id,
        r#"{"kind":"room_deleted","room_id":"r1"}"#,
        &sig
    ));
    assert!(!verify_webhook_signature(
        "wrong-secret",
        ts,
        event_id,
        body,
        &sig
    ));

    // 3. Opt-in message franking commitment + HMAC tag verification
    let key = FrankingKey::generate(&rng).expect("franking key");
    assert_eq!(format!("{key:?}"), "FrankingKey([REDACTED])");
    let plaintext = b"hello world";
    let nonce = [0x42u8; 32];
    let commitment = compute_franking_commitment(plaintext, &nonce);
    let conv_id = b"conv-phase12";
    let server_ts = 1_760_000_123u64;
    let tag = compute_franking_tag(&key, &commitment, conv_id, server_ts);

    assert!(verify_franking_tag(
        &key,
        &commitment,
        conv_id,
        server_ts,
        &tag
    ));
    assert!(!verify_franking_tag(
        &key,
        &commitment,
        conv_id,
        server_ts,
        &tag[..31]
    ));
    let mut bad_tag = tag;
    bad_tag[0] ^= 0x01;
    assert!(!verify_franking_tag(
        &key,
        &commitment,
        conv_id,
        server_ts,
        &bad_tag
    ));
    assert!(verify_abuse_report(
        &key,
        plaintext,
        &nonce,
        &commitment,
        &tag,
        conv_id,
        server_ts
    ));
    assert!(!verify_abuse_report(
        &key,
        b"hello worlD",
        &nonce,
        &commitment,
        &tag,
        conv_id,
        server_ts
    ));
    let mut bad_nonce = nonce;
    bad_nonce[15] ^= 0x80;
    assert!(!verify_abuse_report(
        &key,
        plaintext,
        &bad_nonce,
        &commitment,
        &tag,
        conv_id,
        server_ts
    ));

    // 4. Call-link token verification & Debug redaction
    let mut mgr = CallLinkManager::new();
    let policy = CallLinkPolicy {
        allow_guests: true,
        require_approval: false,
        expires_at_ms: Some(10_000),
        max_participants: 8,
        video: true,
    };
    let generated = mgr
        .create_link(&rng, "link-1", "Team Sync", "alice", policy, 1_000)
        .expect("create link");
    let raw = generated.expose_token().to_string();
    assert_absent(
        &format!("{generated:?}"),
        &raw,
        "GeneratedCallLink.raw_token",
    );
    assert!(
        mgr.join_as_guest("link-1", &raw[..raw.len() - 1], "Guest", 2_000)
            .is_err()
    );
    let mut wrong_raw = raw.clone();
    wrong_raw.pop();
    wrong_raw.push(if raw.ends_with('A') { 'B' } else { 'A' });
    assert!(
        mgr.join_as_guest("link-1", &wrong_raw, "Guest", 2_000)
            .is_err()
    );
    assert!(mgr.join_as_guest("link-1", &raw, "Guest", 2_000).is_ok());
}

fn make_audit_entry(prev_hash: &str, action: &str, detail_json: &str, ts: u64) -> AuditLogRecord {
    let id = MessageId::new_v7();
    let entry_hash = compute_audit_entry_hash(
        prev_hash,
        &id,
        "admin",
        "admin:deadbeef",
        action,
        "invite",
        "inv-1",
        detail_json,
        ts,
    );
    AuditLogRecord {
        id,
        actor_kind: "admin".into(),
        actor_id: "admin:deadbeef".into(),
        action: action.into(),
        target_kind: "invite".into(),
        target_id: "inv-1".into(),
        detail_json: detail_json.into(),
        prev_hash: prev_hash.into(),
        entry_hash,
        created_at_ms: ts,
    }
}

#[test]
fn audit_hash_chain_detects_single_byte_tampering_and_reordering() {
    let e0 = make_audit_entry(GENESIS_AUDIT_HASH, "invite.create", r#"{"max_uses":1}"#, 10);
    let e1 = make_audit_entry(&e0.entry_hash, "user.suspend", r#"{"disabled":true}"#, 20);
    let e2 = make_audit_entry(
        &e1.entry_hash,
        "plugin.register",
        r#"{"name":"metrics"}"#,
        30,
    );

    assert_eq!(hash_audit_record(&e0), e0.entry_hash);
    let chain = vec![e0, e1, e2];
    assert_eq!(verify_audit_chain(&chain), Ok(()));

    let newest_first: Vec<_> = chain.iter().rev().cloned().collect();
    assert_eq!(verify_audit_chain_newest_first(&newest_first), Ok(()));

    // Tamper detail_json by one byte
    let mut bad_detail = chain.clone();
    bad_detail[1].detail_json = r#"{"disabled":falsE}"#.into();
    assert_eq!(verify_audit_chain(&bad_detail), Err(1));

    // Tamper prev_hash by one nibble
    let mut bad_prev = chain.clone();
    let ch = bad_prev[2].prev_hash.pop().expect("non-empty");
    bad_prev[2]
        .prev_hash
        .push(if ch == '0' { '1' } else { '0' });
    assert_eq!(verify_audit_chain(&bad_prev), Err(2));

    // Tamper entry_hash by one nibble
    let mut bad_hash = chain.clone();
    let ch = bad_hash[0].entry_hash.pop().expect("non-empty");
    bad_hash[0]
        .entry_hash
        .push(if ch == 'a' { 'b' } else { 'a' });
    assert_eq!(verify_audit_chain(&bad_hash), Err(0));

    // Reorder entries
    let reordered = vec![chain[1].clone(), chain[0].clone(), chain[2].clone()];
    assert_eq!(verify_audit_chain(&reordered), Err(0));

    // Newest-first tamper index maps accurately
    let mut bad_nf = newest_first;
    bad_nf[0].detail_json = r#"{"name":"tamper"}"#.into();
    assert_eq!(verify_audit_chain_newest_first(&bad_nf), Err(0));
}

#[test]
fn insecure_test_cipher_compile_ban_and_redacted_formatter() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let crypto_lib = manifest_dir
        .parent()
        .expect("crates dir")
        .join("stentor-crypto/src/lib.rs");
    let src = std::fs::read_to_string(&crypto_lib).expect("read stentor-crypto/src/lib.rs");
    assert!(src.contains("#![forbid(unsafe_code)]"));
    assert!(
        src.contains(r#"#[cfg(all(feature = "insecure-test-cipher", not(debug_assertions)))]"#)
    );
    assert!(src.contains("compile_error!("));

    let raw = "alice_real_username_or_ip_10.0.0.99";
    let disp = format!("{}", Redacted::str(raw));
    let dbg = format!("{:?}", Redacted::str(raw));
    assert_eq!(disp, dbg);
    assert!(disp.starts_with('#'));
    assert_eq!(disp.len(), 9);
    assert!(!disp.contains("alice"));
    assert!(!disp.contains("10.0.0.99"));
    assert_eq!(disp, format!("{}", Redacted::str(raw)));
    assert_ne!(disp, format!("{}", Redacted::str("different_identifier")));
}
