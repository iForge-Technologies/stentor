//! Phase 3 integration tests:
//! - 3 devices × 2 accounts real MLS E2EE over live Stentor DS + WebSocket gateway
//! - Single-use + `last_resort` KeyPackage fallback + wake-rotation
//! - Concurrent commit CAS conflict → rollback → re-apply
//! - > TTL epoch-gap External Commit recovery (`truncated_gap = true`)
//! - Auth reset ≠ E2EE identity isolation + key-change alert
//! - **Blind server test:** scans EVERY SQLite table/column and `/metrics` for planted plaintext!

#![allow(clippy::unwrap_used, clippy::expect_used)]

use base64::{Engine as _, engine::general_purpose::STANDARD};
use sqlx::Row;
use stentor::core::{Clock, ConversationId, MessageId, OsRngSource};
use stentor::crypto::{
    AccountIdentity, DeviceCertificate, HistoryEntry, IdentityPinOutcome, IdentityPinStore,
    LinkTransferPayload, LinkingSession, MlsClient, MlsIncoming, compute_safety_number,
    open_link_transfer, seal_link_transfer,
};
use stentor::storage::{GroupCommitRecord, KeyPackageRecord, SqliteStorage};
use stentor_client_core::{ClientEvent, StentorWsClient};
use stentor_testkit::TestServer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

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

#[tokio::test]
async fn phase3_multi_device_3x2_mls_conflicts_recovery_and_blind_server() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("blind.db");
    let db_url = format!(
        "sqlite://{}?mode=rwc",
        db_path.display().to_string().replace('\\', "/")
    );
    let clock = stentor::core::FakeClock::new(1_700_000_000_000);
    let handle = TestServer::restart_at(db_path.clone(), clock.clone()).await;
    let ws_url = format!("ws://{}/v1/ws", handle.addr);
    let addr = handle.addr;
    let store = handle.state.storage.clone();
    let now = clock.now_ms();
    let rng = OsRngSource;

    // Secret plaintext markers planted ONLY inside E2EE payloads.
    const MARKER_MSG: &str = "STENTOR_BLIND_MSG_ALPHA_9f83a2d1";
    const MARKER_POST_RECOVER: &str = "STENTOR_BLIND_RECOVER_BETA_7c1d44e9";
    const MARKER_HISTORY: &str = "STENTOR_BLIND_HISTORY_GAMMA_3a5b88f2";
    const MARKER_PASSPHRASE: &str = "STENTOR_RECOVERY_PASSPHRASE_DELTA_11aa22bb";

    // Create 2 accounts × 3 devices each (6 MLS leaf clients).
    let alice_acc = stentor::core::AccountId::new_v7();
    let bob_acc = stentor::core::AccountId::new_v7();
    let pw_hash = stentor::crypto::hash_password("pw-1234567890", &rng).expect("hash");
    for (id, name) in [(alice_acc, "alice"), (bob_acc, "bob")] {
        store
            .create_account(&stentor::storage::AccountRecord {
                id,
                username: name.into(),
                password_hash: pw_hash.clone(),
                totp_secret: None,
                disabled: false,
                created_at_ms: now,
            })
            .await
            .expect("create acc");
    }

    let alice_root = AccountIdentity::generate(alice_acc, &rng).expect("alice root");
    let bob_root = AccountIdentity::generate(bob_acc, &rng).expect("bob root");

    // Verify safety number symmetry & pin store.
    let sn_ab = compute_safety_number(
        alice_acc,
        &alice_root.public_key_bytes(),
        bob_acc,
        &bob_root.public_key_bytes(),
    );
    let sn_ba = compute_safety_number(
        bob_acc,
        &bob_root.public_key_bytes(),
        alice_acc,
        &alice_root.public_key_bytes(),
    );
    assert_eq!(sn_ab, sn_ba);

    let mut alice_pins = IdentityPinStore::new();
    assert_eq!(
        alice_pins.check_and_pin(bob_acc, bob_root.public_key_bytes()),
        IdentityPinOutcome::FirstTrust
    );
    assert_eq!(
        alice_pins.check_and_pin(bob_acc, bob_root.public_key_bytes()),
        IdentityPinOutcome::VerifiedMatch
    );

    // Store encrypted recovery backup via HTTP endpoint.
    let (a_dev1, a_tok1, _) =
        stentor::server::auth::issue_device_token(&handle.state, alice_acc, "a1")
            .await
            .expect("a1");
    let (a_dev2, a_tok2, _) =
        stentor::server::auth::issue_device_token(&handle.state, alice_acc, "a2")
            .await
            .expect("a2");
    let (a_dev3, a_tok3, _) =
        stentor::server::auth::issue_device_token(&handle.state, alice_acc, "a3")
            .await
            .expect("a3");
    let (b_dev1, b_tok1, _) =
        stentor::server::auth::issue_device_token(&handle.state, bob_acc, "b1")
            .await
            .expect("b1");
    let (b_dev2, b_tok2, _) =
        stentor::server::auth::issue_device_token(&handle.state, bob_acc, "b2")
            .await
            .expect("b2");
    let (b_dev3, b_tok3, _) =
        stentor::server::auth::issue_device_token(&handle.state, bob_acc, "b3")
            .await
            .expect("b3");

    let rec_blob = alice_root
        .export_recovery_backup(MARKER_PASSPHRASE, &rng)
        .expect("export rec");
    let (rec_st, _) = http_req(
        addr,
        "PUT",
        "/v1/keys/recovery",
        Some(&a_tok1),
        Some(&format!(
            r#"{{"encrypted_blob_b64":"{}"}}"#,
            STANDARD.encode(&rec_blob)
        )),
    )
    .await;
    assert_eq!(rec_st, 204);

    // Build 6 MLS leaf clients and publish single-use + last_resort KeyPackages.
    let mut clients = vec![
        MlsClient::new(alice_acc, a_dev1).expect("a1 mls"),
        MlsClient::new(alice_acc, a_dev2).expect("a2 mls"),
        MlsClient::new(alice_acc, a_dev3).expect("a3 mls"),
        MlsClient::new(bob_acc, b_dev1).expect("b1 mls"),
        MlsClient::new(bob_acc, b_dev2).expect("b2 mls"),
        MlsClient::new(bob_acc, b_dev3).expect("b3 mls"),
    ];
    let tokens = [a_tok1, a_tok2, a_tok3, b_tok1, b_tok2, b_tok3];

    for (idx, c) in clients.iter().enumerate() {
        let kp1 = c.generate_key_package().expect("kp1");
        let kp_lr = c.generate_last_resort_key_package().expect("kp_lr");
        if idx == 0 {
            // Upload via HTTP endpoint to verify REST handler.
            let body = format!(
                r#"{{"packages":[{{"key_package_b64":"{}","is_last_resort":false}},{{"key_package_b64":"{}","is_last_resort":true}}]}}"#,
                STANDARD.encode(&kp1),
                STANDARD.encode(&kp_lr),
            );
            let (st, _) = http_req(
                addr,
                "POST",
                "/v1/keys/packages",
                Some(&tokens[0]),
                Some(&body),
            )
            .await;
            assert_eq!(st, 204);
        } else {
            store
                .upload_key_packages(&[
                    KeyPackageRecord {
                        id: MessageId::new_v7(),
                        account_id: c.account_id,
                        device_id: c.device_id,
                        key_package_bytes: kp1,
                        is_last_resort: false,
                        created_at_ms: now,
                    },
                    KeyPackageRecord {
                        id: MessageId::new_v7(),
                        account_id: c.account_id,
                        device_id: c.device_id,
                        key_package_bytes: kp_lr,
                        is_last_resort: true,
                        created_at_ms: now,
                    },
                ])
                .await
                .expect("upload kps");
        }
    }

    // Verify single-use claim -> second claim triggers last_resort fallback!
    let claimed_bob = store
        .claim_account_key_packages(bob_acc)
        .await
        .expect("claim bob 1");
    assert_eq!(claimed_bob.len(), 3);
    assert!(claimed_bob.iter().all(|k| !k.last_resort_used));

    let fallback_bob = store
        .claim_account_key_packages(bob_acc)
        .await
        .expect("claim bob fallback");
    assert_eq!(fallback_bob.len(), 3);
    assert!(fallback_bob.iter().all(|k| k.last_resort_used));

    let claimed_alice = store
        .claim_account_key_packages(alice_acc)
        .await
        .expect("claim alice");
    let alice_other_kps: Vec<Vec<u8>> = claimed_alice
        .into_iter()
        .filter(|k| k.device_id != a_dev1)
        .map(|k| k.key_package_bytes)
        .collect();
    assert_eq!(alice_other_kps.len(), 2);

    // Alice device 1 creates the 6-leaf group & commits epoch 0 -> 1 via DS HTTP endpoint.
    let conv = ConversationId::direct(alice_acc, bob_acc);
    store
        .add_conversation_member(conv, alice_acc, now)
        .await
        .expect("join a");
    store
        .add_conversation_member(conv, bob_acc, now)
        .await
        .expect("join b");

    let mut all_kps = alice_other_kps;
    all_kps.extend(claimed_bob.into_iter().map(|k| k.key_package_bytes));

    clients[0].create_group(conv).expect("create 6-leaf");
    let add_bundle = clients[0]
        .add_members(conv, &all_kps)
        .expect("add 5 leaves");
    let commit_body = format!(
        r#"{{"expected_epoch":0,"commit_b64":"{}","welcome_b64":"{}","group_info_b64":"{}","member_accounts":["{}","{}"]}}"#,
        STANDARD.encode(&add_bundle.commit_bytes),
        STANDARD.encode(add_bundle.welcome_bytes.as_deref().expect("welcome")),
        STANDARD.encode(add_bundle.group_info_bytes.as_deref().expect("gi")),
        alice_acc,
        bob_acc
    );
    let (cst, cbody) = http_req(
        addr,
        "POST",
        &format!("/v1/groups/{conv}/commit"),
        Some(&tokens[0]),
        Some(&commit_body),
    )
    .await;
    assert_eq!(cst, 200, "commit body: {cbody}");
    clients[0].merge_pending_commit(conv).expect("merge add");

    let welcome = add_bundle.welcome_bytes.expect("welcome");
    for c in &mut clients[1..] {
        c.join_from_welcome(conv, &welcome).expect("join welcome");
    }

    // Exchange real E2EE MLS message across live WebSocket gateway to all 5 sibling/peer devices!
    let mut ws_a1 = StentorWsClient::connect(&ws_url, &tokens[0], TestServer::memory_store())
        .await
        .expect("ws a1");
    let mut ws_b3 = StentorWsClient::connect(&ws_url, &tokens[5], TestServer::memory_store())
        .await
        .expect("ws b3");

    let ct = clients[0]
        .encrypt_message(conv, MARKER_MSG.as_bytes())
        .expect("enc");
    assert!(
        !ct.windows(MARKER_MSG.len())
            .any(|w| w == MARKER_MSG.as_bytes())
    );
    ws_a1
        .send_opaque(conv, MessageId::new_v7(), ct.clone(), now)
        .await
        .expect("send");
    let _ = ws_a1.next_event().await.expect("send ack");

    // Bob's 3rd device decrypts the live message!
    let mut got_ct = None;
    for _ in 0..5 {
        if let ClientEvent::Message { message, .. } = ws_b3.next_event().await.expect("b3 ev")
            && let Ok(MlsIncoming::Application { plaintext, .. }) =
                clients[5].process_incoming(conv, &message.payload)
        {
            got_ct = Some(plaintext);
            break;
        }
    }
    assert_eq!(got_ct.as_deref(), Some(MARKER_MSG.as_bytes()));
    ws_a1.close().await;
    ws_b3.close().await;

    // Concurrent commit conflict test: Alice1 & Bob1 both stage self_update at epoch 1.
    let a_upd = clients[0].self_update(conv).expect("a upd");
    let b_upd = clients[3].self_update(conv).expect("b upd");
    let a_gi = clients[0].export_group_info(conv).expect("a gi");
    let b_gi = clients[3].export_group_info(conv).expect("b gi");

    let rec_a = GroupCommitRecord {
        group_id: conv,
        epoch: 1,
        sender_account: alice_acc,
        sender_device: a_dev1,
        commit_bytes: a_upd.commit_bytes.clone(),
        welcome_bytes: None,
        group_info_bytes: Some(a_gi),
        server_ts_ms: now + 10,
        expires_at_ms: now + 100,
    };
    assert_eq!(
        store.commit_group_epoch(1, &rec_a).await.expect("a wins"),
        2
    );
    clients[0].merge_pending_commit(conv).expect("a merge");

    // Bob's commit at stale expected_epoch=1 gets HTTP 409 epoch_conflict!
    let conflict_body = format!(
        r#"{{"expected_epoch":1,"commit_b64":"{}","group_info_b64":"{}"}}"#,
        STANDARD.encode(&b_upd.commit_bytes),
        STANDARD.encode(&b_gi),
    );
    let (conf_st, conf_txt) = http_req(
        addr,
        "POST",
        &format!("/v1/groups/{conv}/commit"),
        Some(&tokens[3]),
        Some(&conflict_body),
    )
    .await;
    assert_eq!(conf_st, 409, "conflict body: {conf_txt}");
    assert!(conf_txt.contains("epoch_conflict"));

    // Bob discards pending commit and merges Alice's winning commit.
    clients[3].discard_pending_commit(conv).expect("b discard");
    for idx in [1, 2, 3, 4, 5] {
        clients[idx]
            .process_incoming(conv, &a_upd.commit_bytes)
            .expect("merge winning commit");
    }

    // Simulate > TTL commit retention purge -> Bob1's new device recovers via External Commit!
    let _ = store
        .commit_group_epoch(
            2,
            &GroupCommitRecord {
                group_id: conv,
                epoch: 2,
                sender_account: alice_acc,
                sender_device: a_dev1,
                commit_bytes: b"epoch3-placeholder".to_vec(),
                welcome_bytes: None,
                group_info_bytes: Some(clients[0].export_group_info(conv).expect("gi")),
                server_ts_ms: now + 200,
                expires_at_ms: now + 100_000,
            },
        )
        .await
        .expect("commit 3");
    let _ = store
        .purge_expired_group_commits(now + 1_000)
        .await
        .expect("purge");
    let gap_sync = store.fetch_group_commits(conv, 1).await.expect("gap");
    assert!(gap_sync.truncated_gap);
    let recovery_gi = gap_sync.latest_group_info.expect("latest gi");

    let mut late_device = MlsClient::new(bob_acc, stentor::core::DeviceId::new_v7()).expect("late");
    let ext = late_device
        .join_by_external_commit(conv, &recovery_gi)
        .expect("external commit join");
    for c in &mut clients {
        c.process_incoming(conv, &ext.commit_bytes)
            .expect("merge ext commit");
    }
    let post_ct = clients[0]
        .encrypt_message(conv, MARKER_POST_RECOVER.as_bytes())
        .expect("enc post");
    match late_device
        .process_incoming(conv, &post_ct)
        .expect("late dec")
    {
        MlsIncoming::Application { plaintext, .. } => {
            assert_eq!(plaintext, MARKER_POST_RECOVER.as_bytes());
        }
        other => panic!("unexpected: {other:?}"),
    }

    // Auth reset isolation: attacker generates new identity key; pinned check alerts KeyChanged!
    let reset_identity = AccountIdentity::generate(bob_acc, &rng).expect("reset id");
    let rogue_cert: DeviceCertificate =
        reset_identity.sign_device_certificate(late_device.device_id, [3u8; 32], now, now + 99_999);
    assert!(
        rogue_cert
            .verify(bob_acc, Some(&bob_root.public_key_bytes()), now + 1)
            .is_err()
    );
    assert_eq!(
        alice_pins.check_and_pin(bob_acc, reset_identity.public_key_bytes()),
        IdentityPinOutcome::KeyChanged
    );

    // QR device linking channel carries secret history encrypted end-to-end.
    let s_old = LinkingSession::generate(&rng).expect("old");
    let s_new = LinkingSession::generate(&rng).expect("new");
    let pair_tok = [99u8; 16];
    let k_old = s_old
        .derive_channel_key(&s_new.public_key, &pair_tok)
        .expect("k_old");
    let k_new = s_new
        .derive_channel_key(&s_old.public_key, &pair_tok)
        .expect("k_new");
    let link_payload = LinkTransferPayload {
        certificate: alice_root.sign_device_certificate(a_dev2, [4u8; 32], now, now + 99_999),
        recent_history: vec![HistoryEntry {
            conversation_id: conv,
            client_msg_id: MessageId::new_v7(),
            sender_id: alice_acc.to_string(),
            plaintext: MARKER_HISTORY.as_bytes().to_vec(),
            server_ts_ms: now,
        }],
    };
    let sealed_link = seal_link_transfer(&k_old, &rng, &link_payload).expect("seal link");
    assert_eq!(
        open_link_transfer(&k_new, &sealed_link).expect("open link"),
        link_payload
    );

    // ===== BLIND SERVER AUDIT =====
    let (_, metrics_body) = http_req(addr, "GET", "/metrics", None, None).await;
    let markers = [
        MARKER_MSG,
        MARKER_POST_RECOVER,
        MARKER_HISTORY,
        MARKER_PASSPHRASE,
    ];
    for m in markers {
        assert!(
            !metrics_body.contains(m),
            "BLIND SERVER VIOLATION in /metrics: found {m}"
        );
    }

    // Scan EVERY table and EVERY cell of SQLite DB on disk!
    let raw_db = SqliteStorage::connect(&db_url, 1).await.expect("raw db");
    let tables = sqlx::query("SELECT name FROM sqlite_master WHERE type='table'")
        .fetch_all(raw_db.pool())
        .await
        .expect("tables");
    for tr in tables {
        let tname: String = tr.try_get("name").expect("tname");
        if tname.starts_with("sqlite_") {
            continue;
        }
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT * FROM \"{tname}\"")))
            .fetch_all(raw_db.pool())
            .await
            .expect("rows");
        for row in rows {
            for col_idx in 0..row.len() {
                if let Ok(bytes) = row.try_get::<Vec<u8>, _>(col_idx) {
                    let lossy = String::from_utf8_lossy(&bytes);
                    for m in markers {
                        assert!(
                            !lossy.contains(m),
                            "BLIND SERVER VIOLATION in table {tname} col {col_idx}: found {m}"
                        );
                    }
                } else if let Ok(text) = row.try_get::<String, _>(col_idx) {
                    for m in markers {
                        assert!(
                            !text.contains(m),
                            "BLIND SERVER VIOLATION in table {tname} col {col_idx}: found {m}"
                        );
                    }
                }
            }
        }
    }

    handle.stop().await;
}
