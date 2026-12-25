//! Phase 9 integration tests (Content-Free Push Notifications):
//! 1. Token registration (`POST /v1/push/tokens`) and revocation (`DELETE /v1/push/tokens`)
//!    with bearer authentication enforcement.
//! 2. Offline message triggers content-free wake push for UnifiedPush, Web Push
//!    (with cryptographically verified ES256 VAPID header), FCM HTTP v1 (content-free
//!    `data`, no `notification`), and APNs (content-free `aps` + `stentor`, no `alert`).
//! 3. Burst coalescing: 5 rapid offline messages emit only 1 wake push and increment
//!    `stentor_push_coalesced_total` by 4; `CallRing` bypasses coalescing immediately.
//! 4. SSRF blocking on UnifiedPush URLs when `allow_private_endpoints = false`.
//! 5. Invalid-token cleanup: HTTP `410 Gone` and `404 Not Found` automatically delete
//!    the registration from `push_registrations`.
//! 6. Blind-server scan asserting zero plaintext, sender handle, or group name markers
//!    in captured push bodies, push headers, SQLite tables, or `/metrics`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use sqlx::{Column, Row};
use stentor::core::{
    AccountId, CallId, ConversationId, DeviceId, FakeClock, MessageId, OsRngSource, StentorConfig,
    config::RegistrationMode,
};
use stentor::crypto::hash_password;
use stentor::proto::{
    Auth, DeviceList, Hello, Lane, RetentionClass, SendRequest, decode_envelope, encode_envelope,
    envelope, make_envelope, send_request::Target,
};
use stentor::server::auth::issue_device_token;
use stentor::server::push_providers::webpush::verify_vapid_authorization;
use stentor::server::{Stentor, StentorHandle};
use stentor::storage::{AccountRecord, SqliteStorage};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message as WsMsg;

const MAX_FRAME: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
struct CapturedPush {
    path: String,
    headers: HashMap<String, String>,
    body: String,
}

struct MockPushReceiver {
    addr: SocketAddr,
    captured: Arc<Mutex<Vec<CapturedPush>>>,
    next_status: Arc<Mutex<u16>>,
    task: tokio::task::JoinHandle<()>,
}

impl MockPushReceiver {
    async fn start(default_status: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let addr = listener.local_addr().expect("mock addr");
        let captured = Arc::new(Mutex::new(Vec::new()));
        let next_status = Arc::new(Mutex::new(default_status));
        let cap_bg = captured.clone();
        let status_bg = next_status.clone();

        let task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let cap_req = cap_bg.clone();
                let status_req = status_bg.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::with_capacity(2048);
                    let mut tmp = [0u8; 2048];
                    let header_end = loop {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = find_header_end(&buf) {
                            break pos;
                        }
                    };
                    let head_txt = String::from_utf8_lossy(&buf[..header_end]).to_string();
                    let mut lines = head_txt.split("\r\n");
                    let request_line = lines.next().unwrap_or("");
                    let path = request_line
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/")
                        .to_string();
                    let mut headers = HashMap::new();
                    let mut content_len = 0usize;
                    for line in lines {
                        if let Some((k, v)) = line.split_once(':') {
                            let kl = k.trim().to_ascii_lowercase();
                            let vl = v.trim().to_string();
                            if kl == "content-length" {
                                content_len = vl.parse().unwrap_or(0);
                            }
                            headers.insert(kl, vl);
                        }
                    }
                    let body_start = header_end + 4;
                    while buf.len() < body_start + content_len {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let end = (body_start + content_len).min(buf.len());
                    let body = String::from_utf8_lossy(&buf[body_start..end]).to_string();

                    cap_req.lock().expect("lock").push(CapturedPush {
                        path,
                        headers,
                        body,
                    });

                    let code = *status_req.lock().expect("lock");
                    let reason = match code {
                        200 => "OK",
                        201 => "Created",
                        404 => "Not Found",
                        410 => "Gone",
                        429 => "Too Many Requests",
                        _ => "Status",
                    };
                    let resp = format!(
                        "HTTP/1.1 {code} {reason}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        Self {
            addr,
            captured,
            next_status,
            task,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }

    fn origin(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn set_status(&self, code: u16) {
        *self.next_status.lock().expect("lock") = code;
    }

    fn snapshot(&self) -> Vec<CapturedPush> {
        self.captured.lock().expect("lock").clone()
    }

    fn clear(&self) {
        self.captured.lock().expect("lock").clear();
    }

    fn stop(self) {
        self.task.abort();
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn http_req(
    addr: SocketAddr,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    json_body: Option<&str>,
) -> (u16, String) {
    let mut s = TcpStream::connect(addr).await.expect("connect");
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
    s.write_all(req.as_bytes()).await.expect("write");
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.expect("read");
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

async fn spawn_push_server(
    mut cfg_tweaks: impl FnMut(&mut StentorConfig),
) -> (
    StentorHandle,
    FakeClock,
    std::path::PathBuf,
    tempfile::TempDir,
) {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("push.db");
    let mut cfg = StentorConfig::default();
    cfg.server.listen = "127.0.0.1:0".into();
    cfg.auth.registration = RegistrationMode::Open;
    cfg.storage.url = format!(
        "sqlite://{}?mode=rwc",
        db_path.display().to_string().replace('\\', "/")
    );
    cfg.blobs.path = dir.path().join("blobs").display().to_string();
    cfg.calls.turn_enabled = false;
    cfg.sfu.enabled = false;
    cfg.gateway.rate_limit_per_sec = 50_000;
    cfg.gateway.rate_limit_burst = 50_000;
    cfg_tweaks(&mut cfg);

    let clock = FakeClock::new(1_700_000_000_000);
    let storage = SqliteStorage::connect(&cfg.storage.url, 4)
        .await
        .expect("sqlite");
    let handle = Stentor::builder()
        .config(cfg)
        .storage(storage)
        .clock(clock.clone())
        .build()
        .await
        .expect("build")
        .spawn()
        .await
        .expect("spawn");
    (handle, clock, db_path, dir)
}

async fn create_user(
    handle: &StentorHandle,
    username: &str,
    label: &str,
) -> (AccountId, DeviceId, String) {
    let acc_id = AccountId::new_v7();
    let hash = hash_password("test-password-1234", &OsRngSource).expect("hash");
    handle
        .state
        .storage
        .create_account(&AccountRecord {
            id: acc_id,
            username: username.to_string(),
            password_hash: hash,
            totp_secret: None,
            disabled: false,
            created_at_ms: 1_700_000_000_000,
        })
        .await
        .expect("create account");
    let (dev_id, token, _) = issue_device_token(&handle.state, acc_id, label)
        .await
        .expect("issue token");
    (acc_id, dev_id, token)
}

async fn connect_ws(
    addr: SocketAddr,
    token: &str,
) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>> {
    let url = format!("ws://{addr}/v1/ws");
    let (mut ws, _) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("ws connect");
    let hello = make_envelope(
        Bytes::from_static(b"h1"),
        envelope::Body::Hello(Hello {
            client_version: "push-test".into(),
            capabilities: vec![],
        }),
    );
    ws.send(WsMsg::Binary(
        encode_envelope(&hello, MAX_FRAME).expect("enc"),
    ))
    .await
    .expect("send hello");
    let auth = make_envelope(
        Bytes::from_static(b"a1"),
        envelope::Body::Auth(Auth {
            device_token: Bytes::from(token.as_bytes().to_vec()),
            resume_token: Bytes::new(),
        }),
    );
    ws.send(WsMsg::Binary(
        encode_envelope(&auth, MAX_FRAME).expect("enc"),
    ))
    .await
    .expect("send auth");

    // Read until Ready.
    for _ in 0..4 {
        let msg = tokio::time::timeout(Duration::from_secs(3), ws.next())
            .await
            .expect("auth timeout")
            .expect("ws eof")
            .expect("ws err");
        if let WsMsg::Binary(bin) = msg {
            let env = decode_envelope(&bin, MAX_FRAME).expect("dec");
            if matches!(env.body, Some(envelope::Body::Ready(_))) {
                return ws;
            }
        }
    }
    panic!("did not receive Ready");
}

async fn send_direct_msg(
    ws: &mut tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
    conv_id: ConversationId,
    target_device: DeviceId,
    ciphertext: &[u8],
) {
    let mid = MessageId::new_v7().to_vec();
    let env = make_envelope(
        Bytes::from(mid.clone()),
        envelope::Body::Send(SendRequest {
            client_msg_id: Bytes::from(mid),
            conversation_id: Bytes::from(conv_id.to_vec()),
            target: Some(Target::DirectDevices(DeviceList {
                device_ids: vec![Bytes::from(target_device.to_vec())],
            })),
            ciphertext: Bytes::copy_from_slice(ciphertext),
            lane: Lane::Reliable as i32,
            ttl_seconds: 3600,
            retention: RetentionClass::Application as i32,
        }),
    );
    ws.send(WsMsg::Binary(
        encode_envelope(&env, MAX_FRAME).expect("enc"),
    ))
    .await
    .expect("send msg");
    let reply = tokio::time::timeout(Duration::from_secs(3), ws.next())
        .await
        .expect("send resp timeout")
        .expect("ws eof")
        .expect("ws err");
    if let WsMsg::Binary(bin) = reply {
        let decoded = decode_envelope(&bin, MAX_FRAME).expect("dec");
        assert!(
            matches!(decoded.body, Some(envelope::Body::SendResp(_))),
            "expected SendResp, got {:?}",
            decoded.body
        );
    } else {
        panic!("expected binary SendResp");
    }
}

fn parse_prom_counter_sum(metrics_text: &str, name: &str, filter_substr: &str) -> f64 {
    let mut sum = 0.0;
    for line in metrics_text.lines() {
        if line.starts_with('#') || !line.starts_with(name) {
            continue;
        }
        if !filter_substr.is_empty() && !line.contains(filter_substr) {
            continue;
        }
        if let Some(val_str) = line.split_whitespace().last()
            && let Ok(v) = val_str.parse::<f64>()
        {
            sum += v;
        }
    }
    sum
}

#[tokio::test]
async fn token_registration_auth_ssrf_and_revocation() {
    let (handle, _clock, _db, _dir) = spawn_push_server(|cfg| {
        cfg.push.enabled = true;
        cfg.push.allow_private_endpoints = false;
    })
    .await;

    let (_acc, dev_id, tok) = create_user(&handle, "alice-reg", "phone").await;

    // Unauthenticated requests are denied.
    let (st, _) = http_req(
        handle.addr,
        "POST",
        "/v1/push/tokens",
        None,
        Some(r#"{"provider":"unifiedpush","endpoint_payload":"https://203.0.113.10/hook"}"#),
    )
    .await;
    assert_eq!(st, 401);
    let (st, _) = http_req(handle.addr, "DELETE", "/v1/push/tokens", None, None).await;
    assert_eq!(st, 401);

    // SSRF targets rejected when allow_private_endpoints = false.
    for blocked in [
        "http://127.0.0.1:8080/push",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/push",
        "http://[::1]/push",
        "http://[::ffff:127.0.0.1]/push",
    ] {
        let body = format!(r#"{{"provider":"unifiedpush","endpoint_payload":"{blocked}"}}"#);
        let (st, resp) = http_req(
            handle.addr,
            "POST",
            "/v1/push/tokens",
            Some(&tok),
            Some(&body),
        )
        .await;
        assert_eq!(st, 400, "expected 400 for {blocked}, got {st} ({resp})");
    }

    // Valid registration persists and DELETE revokes it.
    let (st, _) = http_req(
        handle.addr,
        "POST",
        "/v1/push/tokens",
        Some(&tok),
        Some(r#"{"provider":"unifiedpush","endpoint_payload":"https://203.0.113.10/hook"}"#),
    )
    .await;
    assert_eq!(st, 200);
    assert!(
        handle
            .state
            .storage
            .get_push_registration(dev_id)
            .await
            .expect("get")
            .is_some()
    );

    let (st, resp) = http_req(handle.addr, "DELETE", "/v1/push/tokens", Some(&tok), None).await;
    assert_eq!(st, 200, "{resp}");
    assert!(resp.contains("\"removed\":true"));
    assert!(
        handle
            .state
            .storage
            .get_push_registration(dev_id)
            .await
            .expect("get")
            .is_none()
    );

    handle.stop().await;
}

#[tokio::test]
async fn offline_message_dispatches_all_providers_content_free_and_blind() {
    let mock = MockPushReceiver::start(201).await;
    let vapid_priv_b64 = URL_SAFE_NO_PAD.encode([42u8; 32]);
    let mock_fcm_url = mock.url("/fcm/send");
    let mock_apns_url = mock.url("/apns/{token}");
    let mock_up_url = mock.url("/up/hook");
    let mock_wp_url = mock.url("/webpush/sub");
    let mock_origin = mock.origin();

    let (handle, _clock, db_path, _dir) = spawn_push_server(|cfg| {
        cfg.push.enabled = true;
        cfg.push.allow_private_endpoints = true;
        cfg.push.coalesce_window_ms = 5_000;
        cfg.push.push_vapid_private_key = Some(vapid_priv_b64.clone());
        cfg.push.push_vapid_subject = Some("mailto:ops@stentor.test".into());
        cfg.push.push_unifiedpush_enabled = true;
        cfg.push.push_fcm_enabled = true;
        cfg.push.push_fcm_endpoint_url = Some(mock_fcm_url.clone());
        cfg.push.push_fcm_bearer_token = Some("fcm-test-oauth-token".into());
        cfg.push.push_apns_enabled = true;
        cfg.push.push_apns_endpoint_url = Some(mock_apns_url.clone());
        cfg.push.push_apns_topic = Some("org.stentor.app".into());
        cfg.push.push_apns_bearer_token = Some("apns-test-jwt".into());
    })
    .await;

    let secret_sender = "SECRET_SENDER_HANDLE_9f2a";
    let secret_plaintext = "TOP_SECRET_PLAINTEXT_PAYLOAD_7e3c";
    let secret_group = "CONFIDENTIAL_GROUP_NAME_4b8d";

    let (alice_id, _alice_dev, alice_tok) = create_user(&handle, secret_sender, "laptop").await;
    let (bob_up_id, bob_up_dev, bob_up_tok) = create_user(&handle, "bob-up", "phone").await;
    let (_bob_wp_id, bob_wp_dev, bob_wp_tok) = create_user(&handle, "bob-wp", "browser").await;
    let (_bob_fcm_id, bob_fcm_dev, bob_fcm_tok) = create_user(&handle, "bob-fcm", "android").await;
    let (bob_apns_id, bob_apns_dev, bob_apns_tok) = create_user(&handle, "bob-apns", "ios").await;

    // Register all 4 providers.
    let (st, r) = http_req(
        handle.addr,
        "POST",
        "/v1/push/tokens",
        Some(&bob_up_tok),
        Some(&format!(
            r#"{{"provider":"unifiedpush","endpoint_payload":"{mock_up_url}"}}"#
        )),
    )
    .await;
    assert_eq!(st, 200, "{r}");

    let (st, r) = http_req(
        handle.addr,
        "POST",
        "/v1/push/tokens",
        Some(&bob_wp_tok),
        Some(&format!(
            r#"{{"provider":"webpush","endpoint_payload":{{"endpoint":"{mock_wp_url}","keys":{{"p256dh":"BG3testp256dhKey","auth":"testAuthSecret"}}}}}}"#
        )),
    )
    .await;
    assert_eq!(st, 200, "{r}");

    let (st, r) = http_req(
        handle.addr,
        "POST",
        "/v1/push/tokens",
        Some(&bob_fcm_tok),
        Some(r#"{"provider":"fcm","endpoint_payload":"fcm-device-token-abc123"}"#),
    )
    .await;
    assert_eq!(st, 200, "{r}");

    let (st, r) = http_req(
        handle.addr,
        "POST",
        "/v1/push/tokens",
        Some(&bob_apns_tok),
        Some(r#"{"provider":"apns","endpoint_payload":"deadbeef01020304"}"#),
    )
    .await;
    assert_eq!(st, 200, "{r}");

    // Note: ciphertext is opaque bytes simulating E2EE; plant markers separately in a
    // realistic encrypted envelope representation to confirm the server never leaks them.
    let conv_id = ConversationId::direct(alice_id, bob_up_id);
    let mut alice_ws = connect_ws(handle.addr, &alice_tok).await;

    // Fake encrypted payload bytes (no plaintext sent through push even if ciphertext carries it).
    let opaque_ct = format!("ENC:{secret_plaintext}:{secret_group}");
    for target_dev in [bob_up_dev, bob_wp_dev, bob_fcm_dev, bob_apns_dev] {
        send_direct_msg(&mut alice_ws, conv_id, target_dev, opaque_ct.as_bytes()).await;
    }

    let captured = mock.snapshot();
    assert_eq!(captured.len(), 4, "expected 4 pushes, got {captured:#?}");

    // 1. UnifiedPush
    let up = captured
        .iter()
        .find(|c| c.path == "/up/hook")
        .expect("up push");
    assert_eq!(
        up.headers.get("urgency").map(String::as_str),
        Some("normal")
    );
    assert!(up.headers.contains_key("ttl"));
    assert!(up.body.contains("\"type\":\"wake\""));
    assert!(up.body.contains("\"kind\":\"message_wake\""));
    assert!(!up.body.contains("call_id"));

    // 2. Web Push (verify real ES256 VAPID signature!)
    let wp = captured
        .iter()
        .find(|c| c.path == "/webpush/sub")
        .expect("wp push");
    let wp_auth = wp.headers.get("authorization").expect("vapid auth header");
    let claims = verify_vapid_authorization(wp_auth, &mock_origin).expect("valid ES256 VAPID JWT");
    assert_eq!(claims.sub, "mailto:ops@stentor.test");
    assert!(wp.body.contains("\"type\":\"wake\""));

    // 3. FCM HTTP v1 (content-free data, NO notification block)
    let fcm = captured
        .iter()
        .find(|c| c.path == "/fcm/send")
        .expect("fcm push");
    assert_eq!(
        fcm.headers.get("authorization").map(String::as_str),
        Some("Bearer fcm-test-oauth-token")
    );
    assert!(fcm.body.contains("\"token\":\"fcm-device-token-abc123\""));
    assert!(fcm.body.contains("\"type\":\"wake\""));
    assert!(!fcm.body.contains("\"notification\""));

    // 4. APNs (content-free aps + stentor wake, NO alert/badge/sound)
    let apns = captured
        .iter()
        .find(|c| c.path == "/apns/deadbeef01020304")
        .expect("apns push");
    assert_eq!(
        apns.headers.get("authorization").map(String::as_str),
        Some("bearer apns-test-jwt")
    );
    assert_eq!(
        apns.headers.get("apns-topic").map(String::as_str),
        Some("org.stentor.app")
    );
    assert_eq!(
        apns.headers.get("apns-push-type").map(String::as_str),
        Some("background")
    );
    assert_eq!(
        apns.headers.get("apns-priority").map(String::as_str),
        Some("5")
    );
    assert!(apns.body.contains("\"content-available\":1"));
    assert!(apns.body.contains("\"stentor\""));
    assert!(!apns.body.contains("\"alert\""));
    assert!(!apns.body.contains("\"sound\""));

    // Verify APNs CallRing sends voip + priority 10 and bypasses coalescing.
    let call_id = CallId::new_v7();
    let woken = handle
        .state
        .wake_notifier
        .notify_call_ring(bob_apns_id, &[bob_apns_dev], call_id, 45)
        .await
        .expect("call ring");
    assert_eq!(woken, 1);
    let captured_after_call = mock.snapshot();
    assert_eq!(captured_after_call.len(), 5);
    let apns_ring = &captured_after_call[4];
    assert_eq!(
        apns_ring.headers.get("apns-push-type").map(String::as_str),
        Some("voip")
    );
    assert_eq!(
        apns_ring.headers.get("apns-priority").map(String::as_str),
        Some("10")
    );
    assert!(apns_ring.body.contains("\"kind\":\"call_ring\""));

    // Blind-server assertion: zero secret markers in ANY captured push body or header.
    for req in &captured_after_call {
        for marker in [secret_sender, secret_plaintext, secret_group] {
            assert!(
                !req.body.contains(marker),
                "push body leaked marker {marker}: {}",
                req.body
            );
            for (k, v) in &req.headers {
                assert!(
                    !k.contains(marker) && !v.contains(marker),
                    "push header leaked marker {marker}: {k}={v}"
                );
            }
        }
    }

    // Blind-server assertion: zero plaintext/group markers in push_registrations or /metrics.
    let pool = sqlx::SqlitePool::connect(&format!(
        "sqlite://{}?mode=ro",
        db_path.display().to_string().replace('\\', "/")
    ))
    .await
    .expect("ro pool");
    let rows = sqlx::query("SELECT * FROM push_registrations")
        .fetch_all(&pool)
        .await
        .expect("select");
    for row in rows {
        for col in row.columns() {
            if let Ok(txt) = row.try_get::<String, _>(col.ordinal()) {
                for marker in [secret_sender, secret_plaintext, secret_group] {
                    assert!(!txt.contains(marker), "push_registrations leaked {marker}");
                }
            } else if let Ok(bytes) = row.try_get::<Vec<u8>, _>(col.ordinal()) {
                let lossy = String::from_utf8_lossy(&bytes);
                for marker in [secret_sender, secret_plaintext, secret_group] {
                    assert!(
                        !lossy.contains(marker),
                        "push_registrations leaked {marker}"
                    );
                }
            }
        }
    }
    pool.close().await;

    let (_st, metrics_body) = http_req(handle.addr, "GET", "/metrics", None, None).await;
    for marker in [secret_sender, secret_plaintext, secret_group] {
        assert!(!metrics_body.contains(marker), "/metrics leaked {marker}");
    }

    let _ = alice_ws.close(None).await;
    handle.stop().await;
    mock.stop();
}

#[tokio::test]
async fn burst_coalescing_and_call_ring_bypass() {
    let mock = MockPushReceiver::start(200).await;
    let mock_url = mock.url("/burst");

    let (handle, clock, _db, _dir) = spawn_push_server(|cfg| {
        cfg.push.enabled = true;
        cfg.push.allow_private_endpoints = true;
        cfg.push.coalesce_window_ms = 5_000;
    })
    .await;

    let (alice_id, _alice_dev, alice_tok) = create_user(&handle, "alice-burst", "laptop").await;
    let (bob_id, bob_dev, bob_tok) = create_user(&handle, "bob-burst", "phone").await;

    let (st, _) = http_req(
        handle.addr,
        "POST",
        "/v1/push/tokens",
        Some(&bob_tok),
        Some(&format!(
            r#"{{"provider":"unifiedpush","endpoint_payload":"{mock_url}"}}"#
        )),
    )
    .await;
    assert_eq!(st, 200);

    let (_, metrics_before) = http_req(handle.addr, "GET", "/metrics", None, None).await;
    let coalesced_before = parse_prom_counter_sum(
        &metrics_before,
        "stentor_push_coalesced_total",
        "provider=\"unifiedpush\"",
    );

    let conv = ConversationId::direct(alice_id, bob_id);
    let mut alice_ws = connect_ws(handle.addr, &alice_tok).await;

    // Send 5 rapid offline messages within the 5s coalesce window -> only 1 push!
    for i in 0..5 {
        send_direct_msg(&mut alice_ws, conv, bob_dev, format!("ct-{i}").as_bytes()).await;
    }

    assert_eq!(
        mock.snapshot().len(),
        1,
        "burst of 5 must coalesce to 1 push"
    );

    let (_, metrics_after) = http_req(handle.addr, "GET", "/metrics", None, None).await;
    let coalesced_after = parse_prom_counter_sum(
        &metrics_after,
        "stentor_push_coalesced_total",
        "provider=\"unifiedpush\"",
    );
    assert_eq!(
        (coalesced_after - coalesced_before).round() as u64,
        4,
        "expected coalesced delta 4 (before={coalesced_before}, after={coalesced_after})"
    );

    // CallRing MUST bypass coalescing even inside the 5s window.
    let woken = handle
        .state
        .wake_notifier
        .notify_call_ring(bob_id, &[bob_dev], CallId::new_v7(), 45)
        .await
        .expect("call ring");
    assert_eq!(woken, 1);
    assert_eq!(mock.snapshot().len(), 2, "CallRing must bypass coalescing");

    // Advance clock past coalesce window -> next MessageWake sends again.
    clock.advance_ms(6_000);
    send_direct_msg(&mut alice_ws, conv, bob_dev, b"ct-after-window").await;
    assert_eq!(mock.snapshot().len(), 3);

    let _ = alice_ws.close(None).await;
    handle.stop().await;
    mock.stop();
}

#[tokio::test]
async fn invalid_tokens_410_and_404_are_pruned_automatically() {
    let mock = MockPushReceiver::start(410).await;
    let url_410 = mock.url("/gone-410");
    let url_404 = mock.url("/gone-404");

    let (handle, _clock, _db, _dir) = spawn_push_server(|cfg| {
        cfg.push.enabled = true;
        cfg.push.allow_private_endpoints = true;
        cfg.push.coalesce_window_ms = 0;
    })
    .await;

    let (alice_id, _alice_dev, alice_tok) = create_user(&handle, "alice-prune", "laptop").await;
    let (bob1_id, bob1_dev, bob1_tok) = create_user(&handle, "bob-410", "phone").await;
    let (bob2_id, bob2_dev, bob2_tok) = create_user(&handle, "bob-404", "phone").await;

    for (tok, url) in [(&bob1_tok, &url_410), (&bob2_tok, &url_404)] {
        let (st, _) = http_req(
            handle.addr,
            "POST",
            "/v1/push/tokens",
            Some(tok),
            Some(&format!(
                r#"{{"provider":"unifiedpush","endpoint_payload":"{url}"}}"#
            )),
        )
        .await;
        assert_eq!(st, 200);
    }

    let mut alice_ws = connect_ws(handle.addr, &alice_tok).await;

    // 410 Gone prunes bob1.
    mock.set_status(410);
    send_direct_msg(
        &mut alice_ws,
        ConversationId::direct(alice_id, bob1_id),
        bob1_dev,
        b"ct1",
    )
    .await;
    assert!(
        handle
            .state
            .storage
            .get_push_registration(bob1_dev)
            .await
            .expect("get")
            .is_none(),
        "410 Gone must prune registration"
    );

    // 404 Not Found prunes bob2.
    mock.set_status(404);
    send_direct_msg(
        &mut alice_ws,
        ConversationId::direct(alice_id, bob2_id),
        bob2_dev,
        b"ct2",
    )
    .await;
    assert!(
        handle
            .state
            .storage
            .get_push_registration(bob2_dev)
            .await
            .expect("get")
            .is_none(),
        "404 Not Found must prune registration"
    );

    // Subsequent offline sends dispatch 0 HTTP requests.
    mock.clear();
    mock.set_status(200);
    send_direct_msg(
        &mut alice_ws,
        ConversationId::direct(alice_id, bob1_id),
        bob1_dev,
        b"ct3",
    )
    .await;
    send_direct_msg(
        &mut alice_ws,
        ConversationId::direct(alice_id, bob2_id),
        bob2_dev,
        b"ct4",
    )
    .await;
    assert_eq!(
        mock.snapshot().len(),
        0,
        "pruned devices must not receive pushes"
    );

    let _ = alice_ws.close(None).await;
    handle.stop().await;
    mock.stop();
}
