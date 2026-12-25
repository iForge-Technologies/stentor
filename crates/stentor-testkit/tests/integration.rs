//! Integration tests proving Phase 0, Phase 1, and Phase 2 gates end-to-end.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use stentor::core::{Clock, ConversationId, FakeClock, MessageId};
use stentor::crypto::{hash_opaque_token, verify_opaque_token};
use stentor_client_core::{ClientEvent, InMemoryLocalStore, LocalStore, StentorWsClient};
use stentor_testkit::TestServer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn http_get(addr: std::net::SocketAddr, path: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.expect("write");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read");
    let text = String::from_utf8_lossy(&buf).to_string();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

#[tokio::test]
async fn phase0_health_ready_and_metrics_endpoints() {
    let srv = TestServer::start().await;
    let addr = srv.handle.addr;

    let (s1, b1) = http_get(addr, "/healthz").await;
    assert_eq!(s1, 200);
    assert!(b1.contains("ok"));

    let (s2, b2) = http_get(addr, "/readyz").await;
    assert_eq!(s2, 200);
    assert!(b2.contains("ready"));

    let (s3, b3) = http_get(addr, "/metrics").await;
    assert_eq!(s3, 200);
    assert!(b3.contains("#") || b3.is_empty() || b3.contains("stentor"));

    srv.stop().await;
}

#[tokio::test]
async fn phase1_connect_drop_reconnect_and_revoke_blocks_ws() {
    let srv = TestServer::start().await;
    let (acc, dev, token) = srv.create_user_with_device("alice", "phone").await;

    // Confirm raw token is NOT stored at rest.
    let stored = srv
        .handle
        .state
        .storage
        .get_token(&hash_opaque_token(&token))
        .await
        .expect("query")
        .expect("present");
    assert_ne!(stored.token_hash, token);
    assert!(verify_opaque_token(&token, &stored.token_hash));

    // Connect, drop, reconnect.
    let store = Arc::new(InMemoryLocalStore::default());
    let client = StentorWsClient::connect(&srv.ws_url(), &token, store.clone())
        .await
        .expect("connect 1");
    assert_eq!(client.account_id, acc);
    assert_eq!(client.device_id, dev);
    client.close().await;

    let client2 = StentorWsClient::connect(&srv.ws_url(), &token, store.clone())
        .await
        .expect("reconnect");
    client2.close().await;

    // Revoke device -> WS handshake must reject.
    srv.handle
        .state
        .storage
        .revoke_device(acc, dev)
        .await
        .expect("revoke");
    let rejected = StentorWsClient::connect(&srv.ws_url(), &token, store).await;
    assert!(rejected.is_err());

    srv.stop().await;
}

#[tokio::test]
async fn phase2_live_delivery_and_outbox_clears() {
    let srv = TestServer::start().await;
    let (alice_id, _alice_dev, alice_tok) = srv.create_user_with_device("alice", "web").await;
    let (bob_id, _bob_dev, bob_tok) = srv.create_user_with_device("bob", "mobile").await;
    let conv: ConversationId = srv.join_direct(alice_id, bob_id).await;

    let alice_store = TestServer::memory_store();
    let bob_store = TestServer::memory_store();

    let mut alice = StentorWsClient::connect(&srv.ws_url(), &alice_tok, alice_store.clone())
        .await
        .expect("alice ws");
    let mut bob = StentorWsClient::connect(&srv.ws_url(), &bob_tok, bob_store.clone())
        .await
        .expect("bob ws");

    let msg_id = MessageId::new_v7();
    alice
        .send_opaque(
            conv,
            msg_id,
            b"opaque-hello-bob".to_vec(),
            1_700_000_000_001,
        )
        .await
        .expect("send");

    match alice.next_event().await.expect("alice event") {
        ClientEvent::SendAck {
            client_msg_id,
            deduplicated,
        } => {
            assert_eq!(client_msg_id, msg_id);
            assert!(!deduplicated);
        }
        other => panic!("expected SendAck, got {other:?}"),
    }
    assert!(alice_store.outbox_pending().expect("outbox").is_empty());

    match bob.next_event().await.expect("bob event") {
        ClientEvent::Message { message, is_new } => {
            assert!(is_new);
            assert_eq!(message.client_msg_id, msg_id);
            assert_eq!(message.payload, b"opaque-hello-bob");
        }
        other => panic!("expected Message, got {other:?}"),
    }

    alice.close().await;
    bob.close().await;
    srv.stop().await;
}

#[tokio::test]
async fn phase2_offline_sync_dedupe_and_server_restart_survival() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("restart.db");
    let clock = FakeClock::new(1_700_000_000_000);

    let handle1 = TestServer::restart_at(db_path.clone(), clock.clone()).await;
    let ws_url1 = format!("ws://{}/v1/ws", handle1.addr);

    // Seed accounts & conversation.
    let alice_id = stentor::core::AccountId::new_v7();
    let bob_id = stentor::core::AccountId::new_v7();
    let hash =
        stentor::crypto::hash_password("pass-12345678", &stentor::core::OsRngSource).expect("hash");
    for (id, name) in [(alice_id, "alice"), (bob_id, "bob")] {
        handle1
            .state
            .storage
            .create_account(&stentor::storage::AccountRecord {
                id,
                username: name.into(),
                password_hash: hash.clone(),
                totp_secret: None,
                disabled: false,
                created_at_ms: clock.now_ms(),
            })
            .await
            .expect("acc");
    }
    let (_, alice_tok, _) =
        stentor::server::auth::issue_device_token(&handle1.state, alice_id, "a1")
            .await
            .expect("tok a");
    let (_, bob_tok, _) = stentor::server::auth::issue_device_token(&handle1.state, bob_id, "b1")
        .await
        .expect("tok b");
    let conv = ConversationId::direct(alice_id, bob_id);
    handle1
        .state
        .storage
        .add_conversation_member(conv, alice_id, clock.now_ms())
        .await
        .expect("join a");
    handle1
        .state
        .storage
        .add_conversation_member(conv, bob_id, clock.now_ms())
        .await
        .expect("join b");

    let alice_store = TestServer::memory_store();
    let mut alice = StentorWsClient::connect(&ws_url1, &alice_tok, alice_store.clone())
        .await
        .expect("alice ws");

    let total = 200usize;
    let mut sent_ids = Vec::with_capacity(total);
    for i in 0..total {
        let mid = MessageId::new_v7();
        sent_ids.push(mid);
        alice
            .send_opaque(
                conv,
                mid,
                format!("msg-{i:04}").into_bytes(),
                clock.now_ms() + i as u64,
            )
            .await
            .expect("send");
        let _ = alice.next_event().await.expect("ack");
    }
    alice.close().await;

    // Simulate hard stop / restart against the same SQLite database.
    handle1.stop().await;

    let handle2 = TestServer::restart_at(db_path, clock.clone()).await;
    let ws_url2 = format!("ws://{}/v1/ws", handle2.addr);

    // Re-send first message after restart -> must deduplicate.
    let mut alice2 = StentorWsClient::connect(&ws_url2, &alice_tok, alice_store)
        .await
        .expect("alice2");
    alice2
        .send_opaque(conv, sent_ids[0], b"msg-0000".to_vec(), clock.now_ms())
        .await
        .expect("dup send");
    match alice2.next_event().await.expect("dup ack") {
        ClientEvent::SendAck { deduplicated, .. } => assert!(deduplicated),
        other => panic!("expected deduplicated SendAck, got {other:?}"),
    }
    alice2.close().await;

    // Bob syncs in pages of 25 -> zero loss, zero duplicates, exact order.
    let bob_store = TestServer::memory_store();
    let mut bob = StentorWsClient::connect(&ws_url2, &bob_tok, bob_store.clone())
        .await
        .expect("bob");
    loop {
        bob.request_sync(25, 1024 * 1024).await.expect("sync req");
        match bob.next_event().await.expect("sync batch") {
            ClientEvent::SyncBatch { has_more, .. } => {
                if !has_more {
                    break;
                }
            }
            other => panic!("expected SyncBatch, got {other:?}"),
        }
    }

    let msgs = bob_store.list_messages(conv).expect("list");
    assert_eq!(msgs.len(), total);
    for (i, m) in msgs.iter().enumerate() {
        assert_eq!(m.mailbox_seq, (i + 1) as u64);
        assert_eq!(m.payload, format!("msg-{i:04}").into_bytes());
    }

    bob.close().await;
    handle2.stop().await;
}

#[tokio::test]
async fn phase1_rate_limiter_enforces_burst_cap() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = stentor::core::StentorConfig::default();
    cfg.server.listen = "127.0.0.1:0".into();
    cfg.storage.url = format!(
        "sqlite://{}?mode=rwc",
        dir.path()
            .join("rl.db")
            .display()
            .to_string()
            .replace('\\', "/")
    );
    cfg.gateway.rate_limit_per_sec = 1;
    cfg.gateway.rate_limit_burst = 3;
    let handle = stentor::server::Stentor::builder()
        .config(cfg)
        .build()
        .await
        .expect("build")
        .spawn()
        .await
        .expect("spawn");

    let limiter = &handle.state.limiter;
    let ip: std::net::IpAddr = "203.0.113.10".parse().expect("ip");
    assert!(limiter.check(ip));
    assert!(limiter.check(ip));
    assert!(limiter.check(ip));
    assert!(!limiter.check(ip), "4th immediate request must be rejected");

    handle.stop().await;
}

#[tokio::test]
async fn phase1_http_auth_register_login_rotate_devices_and_revoke() {
    let srv = TestServer::start().await;
    let addr = srv.handle.addr;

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

    // 1. Register alice (open mode in TestServer).
    let (st, body) = http_req(
        addr,
        "POST",
        "/v1/auth/register",
        None,
        Some(r#"{"username":"carol","password":"strong-password-123","device_label":"desktop"}"#),
    )
    .await;
    assert_eq!(st, 201, "register body: {body}");
    let tok1 = body
        .split("\"device_token\":\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("token")
        .to_string();
    let dev1 = body
        .split("\"device_id\":\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("device_id")
        .to_string();

    // 2. Wrong password rejected.
    let (bad_st, _) = http_req(
        addr,
        "POST",
        "/v1/auth/login",
        None,
        Some(r#"{"username":"carol","password":"wrong-password-123"}"#),
    )
    .await;
    assert_eq!(bad_st, 401);

    // 3. List devices succeeds with tok1.
    let (list_st, list_body) = http_req(addr, "GET", "/v1/auth/devices", Some(&tok1), None).await;
    assert_eq!(list_st, 200);
    assert!(list_body.contains("desktop"));

    // 4. Rotate token -> old token rejected, new token accepted.
    let (rot_st, rot_body) =
        http_req(addr, "POST", "/v1/auth/devices/rotate", Some(&tok1), None).await;
    assert_eq!(rot_st, 200, "rotate: {rot_body}");
    let tok2 = rot_body
        .split("\"device_token\":\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("tok2")
        .to_string();
    let (old_st, _) = http_req(addr, "GET", "/v1/auth/devices", Some(&tok1), None).await;
    assert_eq!(old_st, 401);
    let (new_st, _) = http_req(addr, "GET", "/v1/auth/devices", Some(&tok2), None).await;
    assert_eq!(new_st, 200);

    // 5. Revoke device -> tok2 rejected.
    let (del_st, _) = http_req(
        addr,
        "DELETE",
        &format!("/v1/auth/devices/{dev1}"),
        Some(&tok2),
        None,
    )
    .await;
    assert_eq!(del_st, 204);
    let (after_st, _) = http_req(addr, "GET", "/v1/auth/devices", Some(&tok2), None).await;
    assert_eq!(after_st, 401);

    srv.stop().await;
}

#[tokio::test]
async fn phase2_10k_messages_zero_loss_zero_duplicates() {
    let srv = TestServer::start().await;
    let (alice_id, _, alice_tok) = srv.create_user_with_device("alice10k", "d1").await;
    let (bob_id, _, bob_tok) = srv.create_user_with_device("bob10k", "d1").await;
    let conv = srv.join_direct(alice_id, bob_id).await;

    let alice_store = TestServer::memory_store();
    let bob_store = TestServer::memory_store();
    let mut alice = StentorWsClient::connect(&srv.ws_url(), &alice_tok, alice_store)
        .await
        .expect("alice");
    let mut bob = StentorWsClient::connect(&srv.ws_url(), &bob_tok, bob_store.clone())
        .await
        .expect("bob");

    let total = 10_000usize;
    let start = std::time::Instant::now();
    // Send in batches of 500 with immediate ack drain to stay bounded and fast.
    let chunk = 500usize;
    for batch_start in (0..total).step_by(chunk) {
        let batch_end = (batch_start + chunk).min(total);
        for i in batch_start..batch_end {
            let mid = MessageId::new_v7();
            alice
                .send_opaque(
                    conv,
                    mid,
                    format!("m{i}").into_bytes(),
                    1_700_000_000_000 + i as u64,
                )
                .await
                .expect("send");
            match alice.next_event().await.expect("send ack") {
                ClientEvent::SendAck { deduplicated, .. } => assert!(!deduplicated),
                other => panic!("expected SendAck, got {other:?}"),
            }
        }
        // Drain Bob's live queue or sync any overflow.
        loop {
            bob.request_sync(100, 4 * 1024 * 1024)
                .await
                .expect("sync req");
            loop {
                match bob.next_event().await.expect("bob ev") {
                    ClientEvent::SyncBatch { has_more, .. } => {
                        if !has_more {
                            break;
                        }
                        bob.request_sync(100, 4 * 1024 * 1024)
                            .await
                            .expect("sync req next");
                    }
                    ClientEvent::Message { .. } => {}
                    ClientEvent::Closed => panic!("closed early"),
                    ClientEvent::SendAck { .. } => {}
                }
            }
            if bob_store.list_messages(conv).expect("list").len() >= batch_end {
                break;
            }
        }
    }
    let elapsed = start.elapsed();
    let msgs = bob_store.list_messages(conv).expect("list");
    assert_eq!(msgs.len(), total);
    for (i, m) in msgs.iter().enumerate() {
        assert_eq!(m.mailbox_seq, (i + 1) as u64);
        assert_eq!(m.payload, format!("m{i}").into_bytes());
    }
    println!(
        "10k messages exchanged in {:.2}s (zero loss, zero duplicates, exact order)",
        elapsed.as_secs_f64()
    );

    alice.close().await;
    bob.close().await;
    srv.stop().await;
}
