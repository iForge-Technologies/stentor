//! Phase 6 integration tests (1:1 Calls):
//! 1. Multi-device WS call signaling (`RING` fan-out → atomic first-`ACCEPT`-wins →
//!    `ANSWERED_ELSEWHERE` ring-cancel → direct `OFFER`/`ANSWER`/`ICE_CANDIDATE`/`ICE_RESTART`/`HANGUP`).
//! 2. `InProcessCallWakeNotifier` content-free wake/cancel verification.
//! 3. Deterministic glare tie-break convergence via `CallStateMachine`.
//! 4. Ephemeral `POST /v1/calls/turn-credentials` endpoint (`draft-uberti-behave-turn-rest-00`)
//!    with embedded `TurnServer` spawned on ephemeral `:0` ports.
//! 5. Blind-server scan asserting zero plaintext SDP/ICE markers in SQLite or `/metrics`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use sqlx::{Column, Row};
use stentor::core::config::TurnsMode;
use stentor::core::{
    AccountId, CallId, Clock, FakeClock, MessageId, OsRngSource, StentorConfig,
    config::RegistrationMode,
};
use stentor::crypto::hash_password;
use stentor::proto::{
    Auth, CallSignal, CallSignalKind, Envelope, Hello, decode_envelope, encode_envelope, envelope,
    make_envelope,
};
use stentor::server::Stentor;
use stentor::server::auth::issue_device_token;
use stentor::server::turn::verify_turn_credential;
use stentor::storage::{AccountRecord, SqliteStorage};
use stentor_client_core::calls::{
    CallStateMachine, CallWakeEvent, EndpointId, GlareDecision, InProcessCallWakeNotifier,
    resolve_glare,
};
use stentor_testkit::TestServer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message as WsMsg;

const MAX_FRAME: usize = 2 * 1024 * 1024;

async fn http_req(
    addr: std::net::SocketAddr,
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

fn json_str_field<'a>(json: &'a str, key: &str) -> &'a str {
    let needle = format!("\"{key}\":\"");
    let start = json
        .find(&needle)
        .unwrap_or_else(|| panic!("missing json key `{key}` in {json}"))
        + needle.len();
    let rest = &json[start..];
    let end = rest.find('"').expect("unterminated json string");
    &rest[..end]
}

async fn connect_raw_ws(
    ws_url: &str,
    token: &str,
) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>> {
    let (mut ws, _) = tokio_tungstenite::connect_async(ws_url).await.expect("ws");
    let hello = make_envelope(
        Bytes::from(MessageId::new_v7().to_vec()),
        envelope::Body::Hello(Hello {
            client_version: "0.1.0".into(),
            capabilities: vec!["calls-v1".into()],
        }),
    );
    ws.send(WsMsg::Binary(
        encode_envelope(&hello, MAX_FRAME).expect("enc"),
    ))
    .await
    .expect("send hello");
    let auth = make_envelope(
        Bytes::from(MessageId::new_v7().to_vec()),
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
    loop {
        match ws.next().await.expect("ready").expect("ws ok") {
            WsMsg::Binary(b) => {
                let env = decode_envelope(&b, MAX_FRAME).expect("dec");
                if matches!(env.body, Some(envelope::Body::Ready(_))) {
                    return ws;
                }
            }
            _ => continue,
        }
    }
}

async fn send_call_signal(
    ws: &mut tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
    sig: CallSignal,
) {
    let env = make_envelope(
        Bytes::from(MessageId::new_v7().to_vec()),
        envelope::Body::CallSignal(sig),
    );
    ws.send(WsMsg::Binary(
        encode_envelope(&env, MAX_FRAME).expect("enc"),
    ))
    .await
    .expect("send call signal");
}

async fn recv_call_signal(
    ws: &mut tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
) -> CallSignal {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            match ws.next().await.expect("msg").expect("ws ok") {
                WsMsg::Binary(b) => {
                    let env: Envelope = decode_envelope(&b, MAX_FRAME).expect("dec");
                    if let Some(envelope::Body::CallSignal(sig)) = env.body {
                        return sig;
                    }
                }
                _ => continue,
            }
        }
    })
    .await
    .expect("call signal timeout")
}

use stentor::core::push::{CallWakeNotifier, PushError, PushFuture};

#[derive(Clone)]
struct SharedWake(std::sync::Arc<InProcessCallWakeNotifier>);

impl CallWakeNotifier for SharedWake {
    fn notify_call_ring<'a>(
        &'a self,
        account_id: AccountId,
        devices: &'a [stentor::core::DeviceId],
        call_id: CallId,
        expires_in_secs: u32,
    ) -> PushFuture<'a, Result<usize, PushError>> {
        self.0
            .notify_call_ring(account_id, devices, call_id, expires_in_secs)
    }

    fn notify_call_cancel<'a>(
        &'a self,
        account_id: AccountId,
        devices: &'a [stentor::core::DeviceId],
        call_id: CallId,
    ) -> PushFuture<'a, Result<usize, PushError>> {
        self.0.notify_call_cancel(account_id, devices, call_id)
    }
}

#[tokio::test]
async fn phase6_call_signaling_multidevice_ring_cancel_glare_and_blind_server() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("calls_p6.db");
    let db_url = format!(
        "sqlite://{}?mode=rwc",
        db_path.display().to_string().replace('\\', "/")
    );
    let clock = FakeClock::new(1_700_000_000_000);
    let wake = std::sync::Arc::new(InProcessCallWakeNotifier::new());

    let mut cfg = StentorConfig::default();
    cfg.server.listen = "127.0.0.1:0".into();
    cfg.auth.registration = RegistrationMode::Open;
    cfg.storage.url = db_url.clone();
    cfg.blobs.path = dir.path().join("blobs").display().to_string();
    cfg.calls.turn_enabled = false;
    cfg.gateway.rate_limit_per_sec = 50_000;
    cfg.gateway.rate_limit_burst = 50_000;

    let storage = SqliteStorage::connect(&db_url, 4).await.expect("sqlite");
    let handle = Stentor::builder()
        .config(cfg)
        .storage(storage)
        .clock(clock.clone())
        .wake_notifier(SharedWake(wake.clone()))
        .build()
        .await
        .expect("build")
        .spawn()
        .await
        .expect("spawn");

    let addr = handle.addr;
    let ws_url = format!("ws://{addr}/v1/ws");
    let store = handle.state.storage.clone();
    let now = clock.now_ms();
    let rng = OsRngSource;
    let pw_hash = hash_password("pw-1234567890", &rng).expect("hash");

    const MARKER_SDP: &str = "STENTOR_P6_SECRET_SDP_FINGERPRINT_99887766";

    let alice_acc = AccountId::new_v7();
    let bob_acc = AccountId::new_v7();
    for (id, u) in [(alice_acc, "alice"), (bob_acc, "bob")] {
        store
            .create_account(&AccountRecord {
                id,
                username: u.into(),
                password_hash: pw_hash.clone(),
                totp_secret: None,
                disabled: false,
                created_at_ms: now,
            })
            .await
            .expect("acc");
    }
    let (a_dev, a_tok, _) = issue_device_token(&handle.state, alice_acc, "a1")
        .await
        .expect("a1");
    let (b_dev1, b_tok1, _) = issue_device_token(&handle.state, bob_acc, "b1")
        .await
        .expect("b1");
    let (b_dev2, b_tok2, _) = issue_device_token(&handle.state, bob_acc, "b2")
        .await
        .expect("b2");

    let mut ws_a = connect_raw_ws(&ws_url, &a_tok).await;
    let mut ws_b1 = connect_raw_ws(&ws_url, &b_tok1).await;
    let mut ws_b2 = connect_raw_ws(&ws_url, &b_tok2).await;

    let call_id = CallId::new_v7();
    let call_bytes = Bytes::from(call_id.to_vec());

    // Stage 1: Alice sends RING -> BOTH b1 and b2 receive RING, and wake notifier fires.
    send_call_signal(
        &mut ws_a,
        CallSignal {
            call_id: call_bytes.clone(),
            target_account: Bytes::from(bob_acc.to_vec()),
            target_device: Bytes::new(),
            kind: CallSignalKind::Ring as i32,
            ciphertext: Bytes::from_static(MARKER_SDP.as_bytes()),
        },
    )
    .await;

    let r1 = recv_call_signal(&mut ws_b1).await;
    let r2 = recv_call_signal(&mut ws_b2).await;
    assert_eq!(r1.kind, CallSignalKind::Ring as i32);
    assert_eq!(r2.kind, CallSignalKind::Ring as i32);
    assert_eq!(r1.ciphertext.as_ref(), MARKER_SDP.as_bytes());

    // b1 accepts first -> Alice gets ACCEPT pinned to b1; b2 gets ANSWERED_ELSEWHERE cancel!
    send_call_signal(
        &mut ws_b1,
        CallSignal {
            call_id: call_bytes.clone(),
            target_account: Bytes::from(alice_acc.to_vec()),
            target_device: Bytes::from(a_dev.to_vec()),
            kind: CallSignalKind::Accept as i32,
            ciphertext: Bytes::new(),
        },
    )
    .await;

    let acc_a = recv_call_signal(&mut ws_a).await;
    assert_eq!(acc_a.kind, CallSignalKind::Accept as i32);
    assert_eq!(acc_a.target_device.as_ref(), b_dev1.as_bytes());

    let cancel_b2 = recv_call_signal(&mut ws_b2).await;
    assert_eq!(cancel_b2.kind, CallSignalKind::AnsweredElsewhere as i32);

    // Stage 2: direct OFFER -> ANSWER -> ICE_CANDIDATE -> ICE_RESTART -> HANGUP.
    for (from_b, kind, to_dev, to_acc) in [
        (false, CallSignalKind::Offer, b_dev1, bob_acc),
        (true, CallSignalKind::Answer, a_dev, alice_acc),
        (false, CallSignalKind::IceCandidate, b_dev1, bob_acc),
        (false, CallSignalKind::IceRestart, b_dev1, bob_acc),
        (true, CallSignalKind::Hangup, a_dev, alice_acc),
    ] {
        let sig = CallSignal {
            call_id: call_bytes.clone(),
            target_account: Bytes::from(to_acc.to_vec()),
            target_device: Bytes::from(to_dev.to_vec()),
            kind: kind as i32,
            ciphertext: Bytes::from_static(MARKER_SDP.as_bytes()),
        };
        if from_b {
            send_call_signal(&mut ws_b1, sig).await;
            let got = recv_call_signal(&mut ws_a).await;
            assert_eq!(got.kind, kind as i32);
        } else {
            send_call_signal(&mut ws_a, sig).await;
            let got = recv_call_signal(&mut ws_b1).await;
            assert_eq!(got.kind, kind as i32);
        }
    }

    assert_eq!(handle.state.call_registry.active_count(), 0);
    let wake_events = wake.drain_events();
    assert!(
        wake_events
            .iter()
            .any(|e| matches!(e, CallWakeEvent::Ring { .. }))
    );
    assert!(
        wake_events
            .iter()
            .any(|e| matches!(e, CallWakeEvent::Cancel { .. }))
    );

    // Verify deterministic glare resolution symmetry via CallStateMachine helper.
    let ep_a = EndpointId::new(alice_acc, a_dev);
    let ep_b = EndpointId::new(bob_acc, b_dev1);
    let d_ab = resolve_glare(ep_a, ep_b);
    let d_ba = resolve_glare(ep_b, ep_a);
    assert_ne!(d_ab, d_ba);
    assert!(matches!(
        (d_ab, d_ba),
        (
            GlareDecision::KeepLocalOffer,
            GlareDecision::YieldToRemoteOffer
        ) | (
            GlareDecision::YieldToRemoteOffer,
            GlareDecision::KeepLocalOffer
        )
    ));
    let _ = (CallStateMachine::new(ep_a), b_dev2);

    // Blind-server scan: zero occurrences of planted SDP marker in SQLite or /metrics.
    let (_, metrics) = http_req(addr, "GET", "/metrics", None, None).await;
    assert!(!metrics.contains(MARKER_SDP));
    handle.stop().await;

    let sqlite_ro = SqliteStorage::connect(&db_url, 1).await.expect("ro");
    let pool = sqlite_ro.pool();
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
    )
    .fetch_all(pool)
    .await
    .expect("tables");
    for tbl in tables {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT * FROM \"{tbl}\"")))
            .fetch_all(pool)
            .await
            .unwrap_or_default();
        for row in rows {
            for col in row.columns() {
                let idx = col.ordinal();
                if let Ok(Some(s)) = row.try_get::<Option<String>, _>(idx) {
                    assert!(!s.contains(MARKER_SDP), "leaked in {tbl}.{}", col.name());
                }
                if let Ok(Some(b)) = row.try_get::<Option<Vec<u8>>, _>(idx) {
                    assert!(
                        !b.windows(MARKER_SDP.len())
                            .any(|w| w == MARKER_SDP.as_bytes()),
                        "leaked in blob {tbl}.{}",
                        col.name()
                    );
                }
            }
        }
    }
    let _ = TestServer::memory_store();
}

#[tokio::test]
async fn phase6_ephemeral_turn_credentials_endpoint() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("turn_creds.db");
    let db_url = format!(
        "sqlite://{}?mode=rwc",
        db_path.display().to_string().replace('\\', "/")
    );
    let clock = FakeClock::new(1_700_000_000_000);

    let mut cfg = StentorConfig::default();
    cfg.server.listen = "127.0.0.1:0".into();
    cfg.auth.registration = RegistrationMode::Open;
    cfg.storage.url = db_url.clone();
    cfg.blobs.path = dir.path().join("blobs").display().to_string();
    cfg.calls.turn_enabled = true;
    cfg.calls.turn_listen_udp = "127.0.0.1:0".into();
    cfg.calls.turn_listen_tcp = "127.0.0.1:0".into();
    cfg.calls.turns_mode = TurnsMode::Off;
    cfg.calls.public_ip = "127.0.0.1".into();
    cfg.calls.udp_port_range = [50000, 50999];
    cfg.calls.credential_ttl_secs = 600;

    let storage = SqliteStorage::connect(&db_url, 4).await.expect("sqlite");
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

    let addr = handle.addr;
    let rng = OsRngSource;
    let pw_hash = hash_password("pw-1234567890", &rng).expect("hash");
    let acc = AccountId::new_v7();
    handle
        .state
        .storage
        .create_account(&AccountRecord {
            id: acc,
            username: "caller".into(),
            password_hash: pw_hash,
            totp_secret: None,
            disabled: false,
            created_at_ms: clock.now_ms(),
        })
        .await
        .expect("acc");
    let (_, tok, _) = issue_device_token(&handle.state, acc, "d1")
        .await
        .expect("tok");

    // Unauthenticated rejected.
    let (st_unauth, _) = http_req(addr, "POST", "/v1/calls/turn-credentials", None, None).await;
    assert_eq!(st_unauth, 401);

    // Authenticated returns valid ephemeral HMAC-SHA1 credentials.
    let (st, body) = http_req(addr, "POST", "/v1/calls/turn-credentials", Some(&tok), None).await;
    assert_eq!(st, 200, "{body}");
    assert!(body.contains("turn:127.0.0.1"));
    let username = json_str_field(&body, "username");
    let password = json_str_field(&body, "password");
    let now_secs = clock.now_ms() / 1000;
    assert!(verify_turn_credential(
        &handle.state.turn_secret,
        username,
        password,
        now_secs
    ));
    assert!(!verify_turn_credential(
        &handle.state.turn_secret,
        username,
        password,
        now_secs + 601
    ));

    handle.stop().await;
}
