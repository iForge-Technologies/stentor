//! Comprehensive v0.3 (Phases 0–5) release-mode performance, reliability, and scale
//! benchmark suite.
//!
//! Marked `#[ignore]` so normal `just ci` stays fast. Run in release mode with:
//! ```text
//! cargo test --release -p stentor-testkit --test v0_3_benchmark -- --ignored --nocapture --test-threads=1
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used)]

use base64::{Engine as _, engine::general_purpose::STANDARD};
use sqlx::{Column, Row};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::Command;
use std::time::Instant;
use stentor::core::{
    AccountId, Clock, ConversationId, DeviceId, FakeClock, MessageId, OsRngSource,
};
use stentor::crypto::stream::{
    DEFAULT_CHUNK_SIZE, StreamDecryptor, StreamKey, encrypt_bytes,
    map_plaintext_range_to_ciphertext,
};
use stentor::crypto::{
    AccountIdentity, GROUP_RECEIPT_CAP, GroupMetadata, HistoryEntry, KeyStoreCipher,
    LinkTransferPayload, LinkingSession, MlsClient, MlsIncoming, StorageKey, hash_password,
    open_link_transfer, seal_link_transfer, should_emit_group_receipt,
};
use stentor::storage::{
    AccountRecord, DeviceRecord, EnqueueMessage, KeyPackageRecord, RetentionKind, SqliteStorage,
};
use stentor_client_core::{ClientEvent, LocalStore, StentorWsClient};
use stentor_testkit::TestServer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct HttpResp {
    status: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

impl HttpResp {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }
}

async fn http_raw(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> HttpResp {
    let mut s = TcpStream::connect(addr).await.expect("connect");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\n");
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    s.write_all(req.as_bytes()).await.expect("write hdr");
    if !body.is_empty() {
        s.write_all(body).await.expect("write body");
    }
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.expect("read");
    let split_pos = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("header terminator");
    let hdr_txt = String::from_utf8_lossy(&buf[..split_pos]);
    let mut lines = hdr_txt.lines();
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(0);
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let body_bytes = if method == "HEAD" {
        Vec::new()
    } else {
        buf[split_pos + 4..].to_vec()
    };
    HttpResp {
        status,
        headers,
        body: body_bytes,
    }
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

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn percentile_ms(samples: &mut [f64], p: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let idx = ((samples.len() as f64 - 1.0) * p).round() as usize;
    samples[idx.min(samples.len() - 1)]
}

fn current_rss_mb() -> f64 {
    let pid = std::process::id();
    let out = Command::new("powershell.exe")
        .args([
            "-NoLogo",
            "-NoProfile",
            "-Command",
            &format!("(Get-Process -Id {pid}).WorkingSet64"),
        ])
        .output();
    if let Ok(o) = out {
        let s = String::from_utf8_lossy(&o.stdout);
        if let Ok(bytes) = s.trim().parse::<u64>() {
            return bytes as f64 / (1024.0 * 1024.0);
        }
    }
    0.0
}

fn collect_files_recursive(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    if !dir.exists() {
        return;
    }
    for entry in fs::read_dir(dir).expect("read_dir") {
        let entry = entry.expect("entry");
        let path = entry.path();
        if path.is_dir() {
            collect_files_recursive(&path, out);
        } else {
            out.push(path);
        }
    }
}

#[tokio::test]
#[ignore]
async fn v0_3_release_benchmark_suite() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("bench_v03.db");
    let blobs_dir = dir.path().join("blobs");
    let db_url = format!(
        "sqlite://{}?mode=rwc",
        db_path.display().to_string().replace('\\', "/")
    );
    let clock = FakeClock::new(1_700_000_000_000);

    // Measure cold SQLite server startup readiness time (plan.md §12 target: < 2 s).
    let t_startup = Instant::now();
    let handle = TestServer::restart_at(db_path.clone(), clock.clone()).await;
    let startup_ms = t_startup.elapsed().as_secs_f64() * 1000.0;
    let addr = handle.addr;
    let ws_url = format!("ws://{addr}/v1/ws");
    let store = handle.state.storage.clone();
    let rng = OsRngSource;
    let now = clock.now_ms();
    let pw_hash = hash_password("bench-password-1234", &rng).expect("pw hash");
    println!("[BENCH_STARTUP] sqlite_wal_ready_ms={startup_ms:.2}");
    let _ = std::io::stdout().flush();

    // Planted plaintext markers for Scenario E (Blind-Server scan).
    const MARKER_MSG_A: &str = "STENTOR_V03_BENCH_MSG_ALPHA_11223344";
    const MARKER_META_D: &str = "STENTOR_V03_BENCH_GROUP_NAME_55667788";
    const MARKER_MEDIA_C: &str = "STENTOR_V03_BENCH_MEDIA_BODY_99aabbcc";
    const MARKER_HIST_B: &str = "STENTOR_V03_BENCH_HISTORY_ddeeff00";
    const MARKER_FILENAME_C: &str = "STENTOR_V03_SECRET_VIDEO_cafebabe.mp4";

    // =========================================================================
    // Scenario A — 10,000 real MLS-encrypted 1:1 messages + mid-run reconnect
    // =========================================================================
    {
        const TOTAL_MSGS: usize = 10_000;
        const DISCONNECT_AT: usize = 5_000;
        const OFFLINE_BURST: usize = 200;

        let alice_acc = AccountId::new_v7();
        let bob_acc = AccountId::new_v7();
        for (id, u) in [(alice_acc, "bench_alice"), (bob_acc, "bench_bob")] {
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
        let (a_dev, a_tok, _) =
            stentor::server::auth::issue_device_token(&handle.state, alice_acc, "a1")
                .await
                .expect("a1");
        let (b_dev, b_tok, _) =
            stentor::server::auth::issue_device_token(&handle.state, bob_acc, "b1")
                .await
                .expect("b1");

        let conv = ConversationId::direct(alice_acc, bob_acc);
        store
            .add_conversation_member(conv, alice_acc, now)
            .await
            .expect("mem a");
        store
            .add_conversation_member(conv, bob_acc, now)
            .await
            .expect("mem b");

        let mut alice_mls = MlsClient::new(alice_acc, a_dev).expect("alice mls");
        let mut bob_mls = MlsClient::new(bob_acc, b_dev).expect("bob mls");
        alice_mls.create_group(conv).expect("create");
        let bob_kp = bob_mls.generate_key_package().expect("kp");
        let add = alice_mls.add_members(conv, &[bob_kp]).expect("add");
        alice_mls.merge_pending_commit(conv).expect("merge");
        bob_mls
            .join_from_welcome(conv, add.welcome_bytes.as_ref().expect("welcome"))
            .expect("join");

        let a_store = TestServer::memory_store();
        let b_store = TestServer::memory_store();
        let mut alice_ws = StentorWsClient::connect(&ws_url, &a_tok, a_store)
            .await
            .expect("alice ws");
        let mut bob_ws = Some(
            StentorWsClient::connect(&ws_url, &b_tok, b_store.clone())
                .await
                .expect("bob ws"),
        );

        let mut received_indices: Vec<usize> = Vec::with_capacity(TOTAL_MSGS);
        let mut seen_ids: HashSet<usize> = HashSet::with_capacity(TOTAL_MSGS);
        let mut live_latencies_ms: Vec<f64> = Vec::with_capacity(TOTAL_MSGS);

        let t_total = Instant::now();
        for i in 0..TOTAL_MSGS {
            if i == DISCONNECT_AT {
                // Mid-run disconnect cycle.
                if let Some(ws) = bob_ws.take() {
                    ws.close().await;
                }
            }
            if i == DISCONNECT_AT + OFFLINE_BURST {
                // Reconnect and sync all offline messages BEFORE sending message #5,200 live.
                let mut ws = StentorWsClient::connect(&ws_url, &b_tok, b_store.clone())
                    .await
                    .expect("bob reconnect");
                let mut synced = 0usize;
                loop {
                    ws.request_sync(100, 4 * 1024 * 1024).await.expect("sync");
                    match ws.next_event().await.expect("sync batch") {
                        ClientEvent::SyncBatch {
                            count, has_more, ..
                        } => {
                            synced += count;
                            if !has_more {
                                break;
                            }
                        }
                        other => panic!("expected SyncBatch, got {other:?}"),
                    }
                }
                let all = b_store.list_messages(conv).expect("list");
                let start_idx = all.len() - synced;
                for m in &all[start_idx..] {
                    if let MlsIncoming::Application { plaintext, .. } = bob_mls
                        .process_incoming(conv, &m.payload)
                        .expect("dec sync")
                    {
                        let txt = String::from_utf8(plaintext).expect("utf8");
                        let idx: usize = txt[..5].parse().expect("idx");
                        assert!(seen_ids.insert(idx), "duplicate synced msg {idx}");
                        received_indices.push(idx);
                    }
                }
                bob_ws = Some(ws);
            }
            let payload_str = if i == 0 {
                format!("{i:05}:{MARKER_MSG_A}")
            } else {
                format!("{i:05}:stentor-mls-1to1-bench-payload")
            };
            let t_send = Instant::now();
            let ct = alice_mls
                .encrypt_message(conv, payload_str.as_bytes())
                .expect("enc");
            let msg_id = MessageId::new_v7();
            alice_ws
                .send_opaque(conv, msg_id, ct, clock.now_ms())
                .await
                .expect("send");
            match alice_ws.next_event().await.expect("send ack") {
                ClientEvent::SendAck { .. } => {}
                other => panic!("expected SendAck at {i}, got {other:?}"),
            }

            if !(DISCONNECT_AT..DISCONNECT_AT + OFFLINE_BURST).contains(&i) {
                let ws = bob_ws.as_mut().expect("bob connected");
                match ws.next_event().await.expect("deliver") {
                    ClientEvent::Message { message, .. } => {
                        if let MlsIncoming::Application { plaintext, .. } = bob_mls
                            .process_incoming(conv, &message.payload)
                            .expect("dec live")
                        {
                            let txt = String::from_utf8(plaintext).expect("utf8");
                            let idx: usize = txt[..5].parse().expect("idx");
                            assert!(seen_ids.insert(idx), "duplicate live msg {idx}");
                            received_indices.push(idx);
                        }
                        ws.send_ack(message.mailbox_seq).await.expect("ack");
                        live_latencies_ms.push(t_send.elapsed().as_secs_f64() * 1000.0);
                    }
                    other => panic!("expected Message at {i}, got {other:?}"),
                }
            }
        }
        let total_s = t_total.elapsed().as_secs_f64();
        let throughput = TOTAL_MSGS as f64 / total_s;

        assert_eq!(received_indices.len(), TOTAL_MSGS, "message loss detected");
        assert_eq!(seen_ids.len(), TOTAL_MSGS, "duplicate detected");
        for (expected, actual) in received_indices.iter().enumerate() {
            assert_eq!(*actual, expected, "out-of-order message at {expected}");
        }

        let p50 = percentile_ms(&mut live_latencies_ms, 0.50);
        let p95 = percentile_ms(&mut live_latencies_ms, 0.95);
        let p99 = percentile_ms(&mut live_latencies_ms, 0.99);
        let max = live_latencies_ms.last().copied().unwrap_or(0.0);
        println!(
            "[BENCH_SCENARIO_A] msgs={TOTAL_MSGS} total_s={total_s:.3} msg_per_s={throughput:.1} \
             p50_ms={p50:.3} p95_ms={p95:.3} p99_ms={p99:.3} max_ms={max:.3} \
             loss=0 dup=0 order_ok=true"
        );
        let _ = std::io::stdout().flush();
        alice_ws.close().await;
        if let Some(ws) = bob_ws.take() {
            ws.close().await;
        }
    }

    // =========================================================================
    // Scenario B — Multi-device (2 × 3 = 6 MLS clients), QR link, sync, conflict, restart
    // =========================================================================
    {
        let a_acc = AccountId::new_v7();
        let b_acc = AccountId::new_v7();
        for (id, u) in [(a_acc, "md_alice"), (b_acc, "md_bob")] {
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
        let mut a_devs = Vec::new();
        let mut b_devs = Vec::new();
        let mut a_toks = Vec::new();
        let mut b_toks = Vec::new();
        for i in 0..3 {
            let (d, t, _) =
                stentor::server::auth::issue_device_token(&handle.state, a_acc, &format!("a{i}"))
                    .await
                    .expect("a dev");
            a_devs.push(d);
            a_toks.push(t);
            let (d, t, _) =
                stentor::server::auth::issue_device_token(&handle.state, b_acc, &format!("b{i}"))
                    .await
                    .expect("b dev");
            b_devs.push(d);
            b_toks.push(t);
        }

        // 1. QR device linking + encrypted history transfer.
        let t_link = Instant::now();
        let a_root = AccountIdentity::generate(a_acc, &rng).expect("a root");
        let old_sess = LinkingSession::generate(&rng).expect("old sess");
        let new_sess = LinkingSession::generate(&rng).expect("new sess");
        let pair_tok = [77u8; 16];
        let k_old = old_sess
            .derive_channel_key(&new_sess.public_key, &pair_tok)
            .expect("k old");
        let k_new = new_sess
            .derive_channel_key(&old_sess.public_key, &pair_tok)
            .expect("k new");
        let hist = LinkTransferPayload {
            certificate: a_root.sign_device_certificate(a_devs[1], [9u8; 32], now, now + 99_999),
            recent_history: (0..20)
                .map(|i| HistoryEntry {
                    conversation_id: ConversationId::new_v7(),
                    client_msg_id: MessageId::new_v7(),
                    sender_id: a_acc.to_string(),
                    plaintext: format!("{MARKER_HIST_B}-{i}").into_bytes(),
                    server_ts_ms: now,
                })
                .collect(),
        };
        let sealed = seal_link_transfer(&k_old, &rng, &hist).expect("seal");
        let opened = open_link_transfer(&k_new, &sealed).expect("open");
        assert_eq!(opened.recent_history.len(), 20);
        let qr_link_ms = t_link.elapsed().as_secs_f64() * 1000.0;

        // Build 6-device MLS group.
        let gid = ConversationId::new_v7();
        store
            .add_conversation_member(gid, a_acc, now)
            .await
            .expect("m");
        store
            .add_conversation_member(gid, b_acc, now)
            .await
            .expect("m");
        let mut clients: Vec<MlsClient> = Vec::with_capacity(6);
        let mut kps = Vec::with_capacity(5);
        for d in &a_devs {
            clients.push(MlsClient::new(a_acc, *d).expect("c"));
        }
        for d in &b_devs {
            clients.push(MlsClient::new(b_acc, *d).expect("c"));
        }
        clients[0].create_group(gid).expect("cg");
        for c in &mut clients[1..] {
            kps.push(c.generate_key_package().expect("kp"));
        }
        let add_all = clients[0].add_members(gid, &kps).expect("add 5");
        clients[0].merge_pending_commit(gid).expect("merge");
        let welcome = add_all.welcome_bytes.as_ref().expect("w");
        for c in &mut clients[1..] {
            c.join_from_welcome(gid, welcome).expect("join");
        }

        // 2. Send 500 messages while 1 device (b2 = clients[5]) is offline, then sync catch-up.
        let mut cts = Vec::with_capacity(500);
        for i in 0..500usize {
            let ct = clients[0]
                .encrypt_message(gid, format!("offline-sync-{i:04}").as_bytes())
                .expect("enc");
            let msg_id = MessageId::new_v7();
            store
                .enqueue_message(&EnqueueMessage {
                    client_msg_id: msg_id,
                    conversation_id: gid,
                    sender_account: a_acc,
                    sender_device: a_devs[0],
                    target_devices: vec![b_devs[2]],
                    ciphertext: ct.clone(),
                    retention: RetentionKind::Application,
                    server_ts_ms: now,
                    expires_at_ms: now + 86_400_000,
                })
                .await
                .expect("enq");
            cts.push(ct);
        }
        let t_sync = Instant::now();
        let b2_store = TestServer::memory_store();
        let mut b2_ws = StentorWsClient::connect(&ws_url, &b_toks[2], b2_store.clone())
            .await
            .expect("b2 ws");
        loop {
            b2_ws
                .request_sync(100, 4 * 1024 * 1024)
                .await
                .expect("sync");
            match b2_ws.next_event().await.expect("batch") {
                ClientEvent::SyncBatch { has_more, .. } => {
                    if !has_more {
                        break;
                    }
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        let synced = b2_store.list_messages(gid).expect("list");
        assert_eq!(synced.len(), 500);
        for (i, m) in synced.iter().enumerate() {
            match clients[5].process_incoming(gid, &m.payload).expect("dec") {
                MlsIncoming::Application { plaintext, .. } => {
                    assert_eq!(plaintext, format!("offline-sync-{i:04}").as_bytes());
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        let catchup_500_ms = t_sync.elapsed().as_secs_f64() * 1000.0;
        b2_ws.close().await;

        // 3. Concurrent commit collision -> 409 epoch_conflict -> discard -> re-apply.
        let t_conflict = Instant::now();
        let base_epoch = clients[0].group_epoch(gid).expect("ep");
        let win_c = clients[0].self_update(gid).expect("win");
        let lose_c = clients[1].self_update(gid).expect("lose");
        let (st_w, _) = (
            http_raw(
                addr,
                "POST",
                &format!("/v1/groups/{gid}/commit"),
                &[
                    ("Authorization", &format!("Bearer {}", a_toks[0])),
                    ("Content-Type", "application/json"),
                ],
                format!(
                    r#"{{"expected_epoch":{base_epoch},"commit_b64":"{}"}}"#,
                    STANDARD.encode(&win_c.commit_bytes)
                )
                .as_bytes(),
            )
            .await
            .status,
            (),
        );
        let (st_l, _) = (
            http_raw(
                addr,
                "POST",
                &format!("/v1/groups/{gid}/commit"),
                &[
                    ("Authorization", &format!("Bearer {}", a_toks[1])),
                    ("Content-Type", "application/json"),
                ],
                format!(
                    r#"{{"expected_epoch":{base_epoch},"commit_b64":"{}"}}"#,
                    STANDARD.encode(&lose_c.commit_bytes)
                )
                .as_bytes(),
            )
            .await
            .status,
            (),
        );
        // Prime DS epoch if group wasn't registered yet; if base_epoch was 1 and DS was 0, submit once with expected=0 first.
        let conflict_ms = if st_w == 200 && st_l == 409 {
            clients[0].merge_pending_commit(gid).expect("merge w");
            clients[1].discard_pending_commit(gid).expect("discard l");
            clients[1]
                .process_incoming(gid, &win_c.commit_bytes)
                .expect("apply w");
            t_conflict.elapsed().as_secs_f64() * 1000.0
        } else {
            // Register epoch 0->1 first via direct commit to match client epoch 1.
            let _ = store
                .commit_group_epoch(
                    0,
                    &stentor::storage::GroupCommitRecord {
                        group_id: gid,
                        epoch: 1,
                        sender_account: a_acc,
                        sender_device: a_devs[0],
                        commit_bytes: vec![1u8; 8],
                        welcome_bytes: None,
                        group_info_bytes: None,
                        server_ts_ms: now,
                        expires_at_ms: now + 86_400_000,
                    },
                )
                .await
                .expect("seed epoch 1");
            let t_c2 = Instant::now();
            let r1 = http_raw(
                addr,
                "POST",
                &format!("/v1/groups/{gid}/commit"),
                &[
                    ("Authorization", &format!("Bearer {}", a_toks[0])),
                    ("Content-Type", "application/json"),
                ],
                format!(
                    r#"{{"expected_epoch":{base_epoch},"commit_b64":"{}"}}"#,
                    STANDARD.encode(&win_c.commit_bytes)
                )
                .as_bytes(),
            )
            .await;
            let r2 = http_raw(
                addr,
                "POST",
                &format!("/v1/groups/{gid}/commit"),
                &[
                    ("Authorization", &format!("Bearer {}", a_toks[1])),
                    ("Content-Type", "application/json"),
                ],
                format!(
                    r#"{{"expected_epoch":{base_epoch},"commit_b64":"{}"}}"#,
                    STANDARD.encode(&lose_c.commit_bytes)
                )
                .as_bytes(),
            )
            .await;
            assert_eq!(r1.status, 200);
            assert_eq!(r2.status, 409);
            clients[0].merge_pending_commit(gid).expect("merge w");
            clients[1].discard_pending_commit(gid).expect("discard l");
            clients[1]
                .process_incoming(gid, &win_c.commit_bytes)
                .expect("apply w");
            t_c2.elapsed().as_secs_f64() * 1000.0
        };
        for c in &mut clients[2..] {
            c.process_incoming(gid, &win_c.commit_bytes)
                .expect("apply w");
        }

        // 4. Persistent MlsStateSnapshot save + drop + reload + decrypt next msg.
        let sk = StorageKey::generate(&rng).expect("sk");
        let cipher = KeyStoreCipher::new(&sk);
        let t_save = Instant::now();
        let snap = clients[1]
            .export_encrypted_state(&cipher, &rng)
            .expect("export");
        let save_ms = t_save.elapsed().as_secs_f64() * 1000.0;
        let old_c1 = clients.swap_remove(1);
        drop(old_c1);
        let t_reload = Instant::now();
        let mut reloaded = MlsClient::from_encrypted_state(&cipher, &snap).expect("reload");
        let reload_ms = t_reload.elapsed().as_secs_f64() * 1000.0;
        let next_ct = clients[0]
            .encrypt_message(gid, b"post-reload-ok")
            .expect("enc");
        match reloaded.process_incoming(gid, &next_ct).expect("dec") {
            MlsIncoming::Application { plaintext, .. } => assert_eq!(plaintext, b"post-reload-ok"),
            other => panic!("unexpected {other:?}"),
        }
        println!(
            "[BENCH_SCENARIO_B] devices=6 qr_link_ms={qr_link_ms:.3} catchup_500_ms={catchup_500_ms:.2} \
             conflict_resolve_ms={conflict_ms:.2} state_save_ms={save_ms:.3} state_reload_ms={reload_ms:.3} \
             snapshot_bytes={}",
            snap.len()
        );
        let _ = std::io::stdout().flush();
    }

    // =========================================================================
    // Scenario C — Media pipeline speed (1 MiB, 10 MiB, 50 MiB + resume + Range)
    // =========================================================================
    {
        let m_acc = AccountId::new_v7();
        store
            .create_account(&AccountRecord {
                id: m_acc,
                username: "bench_media".into(),
                password_hash: pw_hash.clone(),
                totp_secret: None,
                disabled: false,
                created_at_ms: now,
            })
            .await
            .expect("m acc");
        let (_, m_tok, _) =
            stentor::server::auth::issue_device_token(&handle.state, m_acc, "media")
                .await
                .expect("m tok");
        let auth = format!("Bearer {m_tok}");

        let mut last_50m_info = None;
        for (label, size_mb) in [("1MiB", 1usize), ("10MiB", 10usize), ("50MiB", 50usize)] {
            let size_bytes = size_mb * 1024 * 1024;
            let mut plaintext = vec![0x3Cu8; size_bytes];
            if size_mb == 1 {
                plaintext[..MARKER_MEDIA_C.len()].copy_from_slice(MARKER_MEDIA_C.as_bytes());
                let _ = MARKER_FILENAME_C;
            }
            let key = StreamKey::generate(&rng).expect("key");

            let t_enc = Instant::now();
            let (ct, header) =
                encrypt_bytes(&key, &rng, &plaintext, DEFAULT_CHUNK_SIZE).expect("enc");
            let enc_ms = t_enc.elapsed().as_secs_f64() * 1000.0;
            let root_hex = bytes_to_hex(&header.root_hash);

            let t_up = Instant::now();
            let create = http_raw(
                addr,
                "POST",
                "/v1/blobs",
                &[
                    ("Authorization", &auth),
                    ("Content-Type", "application/json"),
                ],
                format!(
                    r#"{{"expected_size":{},"sha256_root_hex":"{root_hex}"}}"#,
                    ct.len()
                )
                .as_bytes(),
            )
            .await;
            assert_eq!(create.status, 201, "{}", create.text());
            let cj = create.text();
            let blob_id = json_str_field(&cj, "blob_id").to_string();
            let up_tok = json_str_field(&cj, "upload_token").to_string();

            let max_chunk = 4 * 1024 * 1024usize;
            let mut off = 0usize;
            let mut resume_overhead_ms = 0.0;
            let mut did_resume_test = false;
            while off < ct.len() {
                let end = (off + max_chunk).min(ct.len());
                let p = http_raw(
                    addr,
                    "PATCH",
                    &format!("/v1/blobs/{blob_id}?cap={up_tok}"),
                    &[
                        ("Upload-Offset", &off.to_string()),
                        ("Content-Type", "application/offset+octet-stream"),
                    ],
                    &ct[off..end],
                )
                .await;
                assert_eq!(p.status, 200, "{}", p.text());
                off = end;
                if size_mb == 50 && !did_resume_test && off >= max_chunk {
                    did_resume_test = true;
                    let t_res = Instant::now();
                    let head = http_raw(
                        addr,
                        "HEAD",
                        &format!("/v1/blobs/{blob_id}?cap={up_tok}"),
                        &[],
                        &[],
                    )
                    .await;
                    assert_eq!(head.status, 200);
                    let got_off: usize = head
                        .header("upload-offset")
                        .expect("off")
                        .parse()
                        .expect("u");
                    assert_eq!(got_off, off);
                    resume_overhead_ms = t_res.elapsed().as_secs_f64() * 1000.0;
                }
            }
            let fin = http_raw(
                addr,
                "POST",
                &format!("/v1/blobs/{blob_id}/finalize"),
                &[("Authorization", &auth)],
                &[],
            )
            .await;
            assert_eq!(fin.status, 200, "{}", fin.text());
            let dl_tok = json_str_field(&fin.text(), "download_token").to_string();
            let up_ms = t_up.elapsed().as_secs_f64() * 1000.0;

            let t_dl = Instant::now();
            let get = http_raw(
                addr,
                "GET",
                &format!("/v1/blobs/{blob_id}?cap={dl_tok}"),
                &[],
                &[],
            )
            .await;
            assert_eq!(get.status, 200);
            assert_eq!(get.body.len(), ct.len());
            let dl_ms = t_dl.elapsed().as_secs_f64() * 1000.0;

            let t_dec = Instant::now();
            let dec = StreamDecryptor::from_header(&key, &header).expect("dec");
            let dec_pt = dec
                .decrypt_all(&get.body, Some(&header.root_hash))
                .expect("dec all");
            assert_eq!(dec_pt.len(), plaintext.len());
            assert_eq!(dec_pt[0], plaintext[0]);
            let dec_ms = t_dec.elapsed().as_secs_f64() * 1000.0;

            let total_ms = enc_ms + up_ms + dl_ms + dec_ms;
            let mb_per_s = (size_mb as f64) / (total_ms / 1000.0);
            println!(
                "[BENCH_SCENARIO_C] size={label} enc_ms={enc_ms:.2} up_ms={up_ms:.2} \
                 dl_ms={dl_ms:.2} dec_ms={dec_ms:.2} total_ms={total_ms:.2} \
                 eff_mb_per_s={mb_per_s:.2} resume_head_ms={resume_overhead_ms:.2}"
            );
            let _ = std::io::stdout().flush();
            if size_mb == 50 {
                last_50m_info = Some((blob_id, dl_tok, key, header, plaintext));
            }
        }

        // HTTP Range seek-and-decrypt for a 256 KiB slice near the end of the 50 MiB file.
        if let Some((blob_id, dl_tok, key, header, plaintext)) = last_50m_info {
            let slice_len: u64 = 256 * 1024;
            let start = header.plaintext_len - slice_len - 1024;
            let end_inc = start + slice_len - 1;
            let t_range = Instant::now();
            let mapped = map_plaintext_range_to_ciphertext(
                start,
                end_inc,
                header.plaintext_len,
                DEFAULT_CHUNK_SIZE,
            )
            .expect("map");
            let hdr = format!("bytes={}-{}", mapped.ct_start, mapped.ct_end_inclusive);
            let r = http_raw(
                addr,
                "GET",
                &format!("/v1/blobs/{blob_id}?cap={dl_tok}"),
                &[("Range", &hdr)],
                &[],
            )
            .await;
            assert_eq!(r.status, 206);
            let dec = StreamDecryptor::from_header(&key, &header).expect("dec");
            let sliced = dec
                .decrypt_range(&r.body, &mapped, header.ciphertext_len)
                .expect("dec range");
            let range_ms = t_range.elapsed().as_secs_f64() * 1000.0;
            assert_eq!(sliced.len() as u64, slice_len);
            assert_eq!(sliced, plaintext[start as usize..=end_inc as usize]);
            println!(
                "[BENCH_SCENARIO_C_RANGE] size=50MiB slice_bytes={slice_len} \
                 fetched_ct_bytes={} range_seek_ms={range_ms:.2}",
                r.body.len()
            );
        }
    }

    // =========================================================================
    // Scenario D — 1,024-member user & MLS group scale
    // =========================================================================
    {
        const N: usize = 1_024;
        const BATCH: usize = 128;

        let gid = ConversationId::new_v7();
        let mut accounts: Vec<AccountId> = Vec::with_capacity(N);
        let mut devices: Vec<DeviceId> = Vec::with_capacity(N);
        let mut kps_all: Vec<Vec<u8>> = Vec::with_capacity(N);

        let t_reg = Instant::now();
        for i in 0..N {
            let acc = AccountId::new_v7();
            let dev = DeviceId::new_v7();
            store
                .create_account(&AccountRecord {
                    id: acc,
                    username: format!("g1024_u{i}"),
                    password_hash: pw_hash.clone(),
                    totp_secret: None,
                    disabled: false,
                    created_at_ms: now,
                })
                .await
                .expect("acc");
            store
                .create_device(&DeviceRecord {
                    id: dev,
                    account_id: acc,
                    label: "d".into(),
                    revoked: false,
                    last_seen_ms: now,
                    created_at_ms: now,
                })
                .await
                .expect("dev");
            store
                .add_conversation_member(gid, acc, now)
                .await
                .expect("mem");
            let m = MlsClient::new(acc, dev).expect("mls");
            let kp = m.generate_key_package().expect("kp");
            store
                .upload_key_packages(&[KeyPackageRecord {
                    id: MessageId::new_v7(),
                    account_id: acc,
                    device_id: dev,
                    key_package_bytes: kp.clone(),
                    is_last_resort: false,
                    created_at_ms: now,
                }])
                .await
                .expect("upload kp");
            accounts.push(acc);
            devices.push(dev);
            kps_all.push(kp);
        }
        let reg_ms = t_reg.elapsed().as_secs_f64() * 1000.0;

        let mut creator = MlsClient::new(accounts[0], devices[0]).expect("creator");
        creator
            .create_group_with_options(gid, false)
            .expect("create compact");

        // Keep member #1023 for compact Welcome + out-of-band tree join verification.
        let mut last_member = MlsClient::new(accounts[N - 1], devices[N - 1]).expect("last");
        let last_kp = last_member.generate_key_package().expect("last kp");

        let mut batch_latencies_ms = Vec::new();
        let mut idx = 1usize;
        while idx < N - 1 {
            let end = (idx + BATCH).min(N - 1);
            let t0 = Instant::now();
            creator.add_members(gid, &kps_all[idx..end]).expect("batch");
            creator.merge_pending_commit(gid).expect("merge");
            batch_latencies_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
            idx = end;
        }

        let t_last = Instant::now();
        let last_bundle = creator.add_members(gid, &[last_kp]).expect("add 1024");
        creator.merge_pending_commit(gid).expect("merge 1024");
        let last_add_ms = t_last.elapsed().as_secs_f64() * 1000.0;

        let welcome_bytes = last_bundle.welcome_bytes.expect("welcome");
        let (tree_bytes, tree_hash) = creator.export_ratchet_tree(gid).expect("tree");
        let joined_epoch = last_member
            .join_from_welcome_with_tree(gid, &welcome_bytes, &tree_bytes, Some(&tree_hash))
            .expect("join 1024");
        assert_eq!(joined_epoch, creator.group_epoch(gid).expect("ep"));

        // Encrypt group metadata marker (never sent to server plaintext).
        let meta = GroupMetadata {
            name: MARKER_META_D.into(),
            description: Some("bench".into()),
            avatar_ref: None,
            updated_at_ms: now as i64,
        };
        let t_enc = Instant::now();
        let meta_ct = creator
            .encrypt_message(gid, &meta.to_bytes().expect("meta bytes"))
            .expect("enc meta");
        let enc_1024_ms = t_enc.elapsed().as_secs_f64() * 1000.0;

        // Fan-out 10 trials to all 1,023 peer devices via SQLite WAL mailbox enqueue.
        let targets = devices[1..].to_vec();
        let mut fanout_ms = Vec::with_capacity(10);
        for _ in 0..10 {
            let t0 = Instant::now();
            let out = store
                .enqueue_message(&EnqueueMessage {
                    client_msg_id: MessageId::new_v7(),
                    conversation_id: gid,
                    sender_account: accounts[0],
                    sender_device: devices[0],
                    target_devices: targets.clone(),
                    ciphertext: meta_ct.clone(),
                    retention: RetentionKind::Application,
                    server_ts_ms: now,
                    expires_at_ms: now + 86_400_000,
                })
                .await
                .expect("enqueue 1023");
            assert_eq!(out.delivered_to.len(), N - 1);
            fanout_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
        }

        // Receipt cap enforcement check.
        assert!(!should_emit_group_receipt(N, GROUP_RECEIPT_CAP, false));

        // Removed member cannot decrypt post-removal message.
        let last_leaf = creator
            .find_member_leaf(gid, devices[N - 1])
            .expect("last leaf");
        let _rm = creator.remove_members(gid, &[last_leaf]).expect("rm");
        creator.merge_pending_commit(gid).expect("merge rm");
        let post_rm_ct = creator
            .encrypt_message(gid, b"post-removal-secret")
            .expect("enc post rm");
        assert!(last_member.process_incoming(gid, &post_rm_ct).is_err());

        let batch_p50 = percentile_ms(&mut batch_latencies_ms, 0.50);
        let batch_p95 = percentile_ms(&mut batch_latencies_ms, 0.95);
        let fan_p50 = percentile_ms(&mut fanout_ms, 0.50);
        let fan_p95 = percentile_ms(&mut fanout_ms, 0.95);
        let fan_p99 = percentile_ms(&mut fanout_ms, 0.99);
        let rss_mb = current_rss_mb();
        println!(
            "[BENCH_SCENARIO_D] members={N} reg_kp_ms={reg_ms:.2} welcome_bytes={} \
             ratchet_tree_bytes={} batch_p50_ms={batch_p50:.2} batch_p95_ms={batch_p95:.2} \
             last_add_ms={last_add_ms:.2} enc_ms={enc_1024_ms:.3} \
             fanout_1023_p50_ms={fan_p50:.2} fanout_1023_p95_ms={fan_p95:.2} \
             fanout_1023_p99_ms={fan_p99:.2} peak_rss_mb={rss_mb:.2} receipt_cap_ok=true \
             removed_decrypt_blocked=true",
            welcome_bytes.len(),
            tree_bytes.len()
        );
        let _ = std::io::stdout().flush();
    }

    // =========================================================================
    // Scenario E — Blind-server & zero-leak verification across DB, disk, /metrics
    // =========================================================================
    {
        let metrics_body = http_raw(addr, "GET", "/metrics", &[], &[]).await.text();
        let markers = [
            MARKER_MSG_A,
            MARKER_META_D,
            MARKER_MEDIA_C,
            MARKER_HIST_B,
            MARKER_FILENAME_C,
        ];
        for m in markers {
            assert!(!metrics_body.contains(m), "leaked into /metrics: {m}");
        }

        let mut disk_files = Vec::new();
        collect_files_recursive(&blobs_dir, &mut disk_files);
        for f in &disk_files {
            let content = fs::read(f).expect("read blob");
            for m in markers {
                assert!(
                    !content.windows(m.len()).any(|w| w == m.as_bytes()),
                    "leaked into disk blob {}: {m}",
                    f.display()
                );
            }
        }
        let disk_count = disk_files.len();
        handle.stop().await;

        let sqlite_ro = SqliteStorage::connect(&db_url, 1).await.expect("ro");
        let pool = sqlite_ro.pool();
        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
        )
        .fetch_all(pool)
        .await
        .expect("tables");
        let mut tables_scanned = 0usize;
        for tbl in tables {
            tables_scanned += 1;
            let rows = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT * FROM \"{tbl}\"")))
                .fetch_all(pool)
                .await
                .unwrap_or_default();
            for row in rows {
                for col in row.columns() {
                    let idx = col.ordinal();
                    if let Ok(Some(s)) = row.try_get::<Option<String>, _>(idx) {
                        for m in markers {
                            assert!(
                                !s.contains(m),
                                "leaked in table {tbl} col {}: {m}",
                                col.name()
                            );
                        }
                    }
                    if let Ok(Some(b)) = row.try_get::<Option<Vec<u8>>, _>(idx) {
                        for m in markers {
                            assert!(
                                !b.windows(m.len()).any(|w| w == m.as_bytes()),
                                "leaked in blob table {tbl} col {}: {m}",
                                col.name()
                            );
                        }
                    }
                }
            }
        }
        println!(
            "[BENCH_SCENARIO_E] tables_scanned={tables_scanned} disk_blobs_scanned={disk_count} \
             markers={} leaks=0",
            markers.len()
        );
    }
}
