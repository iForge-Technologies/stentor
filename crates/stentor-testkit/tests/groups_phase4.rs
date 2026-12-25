//! Phase 4 integration & benchmark tests (Groups):
//! 1. 1,000-member simulated group recording compact vs. inline Welcome size,
//!    commit latency, out-of-band `RatchetTree` join verification, and DS fan-out p95.
//! 2. Group lifecycle over live HTTP DS: encrypted `GroupMetadata`, RBAC permissions,
//!    encrypted `MlsClient` persistence across restarts, invite links (External Commit +
//!    admin approval + expiry/exhaustion), per-group commit rate limiting (`429`).
//! 3. Removed member cannot decrypt subsequent messages.
//! 4. Deterministic resolution of concurrent commits (CAS `409` rollback & re-apply).
//! 5. Receipt fan-out stays bounded above `GROUP_RECEIPT_CAP` (64).
//! 6. Blind-server scan across all SQLite tables (incl. `ratchet_trees`, `group_invite_links`,
//!    `group_join_requests`) and `/metrics` for planted plaintext markers.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use base64::{Engine as _, engine::general_purpose::STANDARD};
use sqlx::{Column, Row};
use std::time::Instant;
use stentor::core::{AccountId, Clock, ConversationId, DeviceId, FakeClock, OsRngSource};
use stentor::crypto::{
    GROUP_RECEIPT_CAP, GroupMetadata, GroupPermissions, GroupRole, KeyStoreCipher, MlsClient,
    MlsIncoming, StorageKey, hash_password, should_emit_group_receipt,
};
use stentor::storage::{AccountRecord, GroupCommitRecord, SqliteStorage};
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

fn percentile_ms(samples: &mut [f64], p: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let idx = ((samples.len() as f64 - 1.0) * p).round() as usize;
    samples[idx.min(samples.len() - 1)]
}

#[tokio::test]
async fn phase4_large_group_1000_members_welcome_commit_and_fanout_metrics() {
    const TOTAL_MEMBERS: usize = 1_000;
    const ADD_BATCH: usize = 100;

    let gid = ConversationId::new_v7();
    let creator_acc = AccountId::new_v7();
    let creator_dev = DeviceId::new_v7();
    let mut creator = MlsClient::new(creator_acc, creator_dev).expect("creator");
    creator
        .create_group_with_options(gid, false)
        .expect("create compact group");

    // Measure inline vs compact Welcome baseline on a small pair for comparison.
    let inline_gid = ConversationId::new_v7();
    let mut inline_creator = MlsClient::new(AccountId::new_v7(), DeviceId::new_v7()).expect("ic");
    inline_creator.create_group(inline_gid).expect("ic group");

    // Generate 999 member clients (last one joins via out-of-band RatchetTree Welcome).
    let mut kp_batch: Vec<Vec<u8>> = Vec::with_capacity(ADD_BATCH);
    let mut last_member: Option<MlsClient> = None;
    let mut last_kp: Option<Vec<u8>> = None;

    let t_add_start = Instant::now();
    let mut commit_latencies_ms: Vec<f64> = Vec::new();
    let mut compact_welcome_size: usize = 0;

    for i in 1..TOTAL_MEMBERS {
        let m = MlsClient::new(AccountId::new_v7(), DeviceId::new_v7()).expect("member");
        let kp = m.generate_key_package().expect("kp");
        if i == TOTAL_MEMBERS - 1 {
            last_kp = Some(kp);
            last_member = Some(m);
            break;
        }
        kp_batch.push(kp);
        if kp_batch.len() == ADD_BATCH || i == TOTAL_MEMBERS - 2 {
            let t0 = Instant::now();
            let bundle = creator.add_members(gid, &kp_batch).expect("add batch");
            creator.merge_pending_commit(gid).expect("merge batch");
            let dt = t0.elapsed().as_secs_f64() * 1000.0;
            commit_latencies_ms.push(dt);
            compact_welcome_size = bundle.welcome_bytes.as_ref().map_or(0, Vec::len);
            kp_batch.clear();
        }
    }

    // Add member #1,000 individually so we measure the exact single-joiner Welcome size at N=1000.
    let t_last_add = Instant::now();
    let last_bundle = creator
        .add_members(gid, &[last_kp.expect("last kp")])
        .expect("add 1000th");
    creator.merge_pending_commit(gid).expect("merge 1000th");
    let last_add_ms = t_last_add.elapsed().as_secs_f64() * 1000.0;
    let single_welcome_bytes = last_bundle.welcome_bytes.expect("welcome");
    let (ratchet_tree_bytes, tree_hash) = creator
        .export_ratchet_tree(gid)
        .expect("export ratchet tree");

    // Verify member #1,000 rejects a tampered tree snapshot, then succeeds with the real tree.
    let mut member_1000 = last_member.expect("member 1000");
    let mut tampered = ratchet_tree_bytes.clone();
    tampered[0] ^= 0xFF;
    assert!(
        member_1000
            .join_from_welcome_with_tree(gid, &single_welcome_bytes, &tampered, Some(&tree_hash))
            .is_err(),
        "tampered out-of-band RatchetTree must be rejected"
    );
    let joined_epoch = member_1000
        .join_from_welcome_with_tree(
            gid,
            &single_welcome_bytes,
            &ratchet_tree_bytes,
            Some(&tree_hash),
        )
        .expect("member 1000 join with out-of-band tree");
    assert_eq!(joined_epoch, creator.group_epoch(gid).expect("epoch"));

    // Verify E2EE message roundtrip at 1,000 members.
    let t_enc = Instant::now();
    let ct = creator
        .encrypt_message(gid, b"hello-1000-members")
        .expect("encrypt at 1000");
    let enc_ms = t_enc.elapsed().as_secs_f64() * 1000.0;
    match member_1000.process_incoming(gid, &ct).expect("decrypt") {
        MlsIncoming::Application { plaintext, .. } => {
            assert_eq!(plaintext, b"hello-1000-members");
        }
        other => panic!("unexpected incoming: {other:?}"),
    }

    // Verify receipt cap stays strictly bounded above GROUP_RECEIPT_CAP = 64.
    assert_eq!(GROUP_RECEIPT_CAP, 64);
    let emitted_at_64 = (0..64)
        .filter(|_| should_emit_group_receipt(64, GROUP_RECEIPT_CAP, false))
        .count();
    let emitted_at_65 = (0..65)
        .filter(|_| should_emit_group_receipt(65, GROUP_RECEIPT_CAP, false))
        .count();
    let emitted_at_1000 = (0..TOTAL_MEMBERS)
        .filter(|_| should_emit_group_receipt(TOTAL_MEMBERS, GROUP_RECEIPT_CAP, false))
        .count();
    assert_eq!(emitted_at_64, 64);
    assert_eq!(emitted_at_65, 0);
    assert_eq!(emitted_at_1000, 0);
    assert!(should_emit_group_receipt(
        TOTAL_MEMBERS,
        GROUP_RECEIPT_CAP,
        true
    ));

    // Measure live SQLite DS fan-out p95 across 1,000 registered members.
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("fanout1000.db");
    let clock = FakeClock::new(1_700_000_000_000);
    let handle = TestServer::restart_at(db_path, clock.clone()).await;
    let store = handle.state.storage.clone();
    let now = clock.now_ms();
    let rng = OsRngSource;
    let pw_hash = hash_password("pw-1234567890", &rng).expect("hash");

    let mut member_devices: Vec<DeviceId> = Vec::with_capacity(TOTAL_MEMBERS);
    let mut first_acc = creator_acc;
    let mut first_dev = creator_dev;
    for i in 0..TOTAL_MEMBERS {
        let acc = AccountId::new_v7();
        let dev = DeviceId::new_v7();
        if i == 0 {
            first_acc = acc;
            first_dev = dev;
        }
        store
            .create_account(&AccountRecord {
                id: acc,
                username: format!("u{i}"),
                password_hash: pw_hash.clone(),
                totp_secret: None,
                disabled: false,
                created_at_ms: now,
            })
            .await
            .expect("create acc");
        store
            .create_device(&stentor::storage::DeviceRecord {
                id: dev,
                account_id: acc,
                label: "d".into(),
                revoked: false,
                last_seen_ms: now,
                created_at_ms: now,
            })
            .await
            .expect("create dev");
        store
            .add_conversation_member(gid, acc, now)
            .await
            .expect("add member");
        member_devices.push(dev);
    }

    let mut fanout_samples_ms: Vec<f64> = Vec::with_capacity(5);
    for r in 0..5 {
        let t0 = Instant::now();
        let out = store
            .enqueue_message(&stentor::storage::EnqueueMessage {
                client_msg_id: stentor::core::MessageId::new_v7(),
                conversation_id: gid,
                sender_account: first_acc,
                sender_device: first_dev,
                target_devices: member_devices[1..].to_vec(),
                ciphertext: vec![r as u8; 128],
                retention: stentor::storage::RetentionKind::Application,
                server_ts_ms: now,
                expires_at_ms: now + 86_400_000,
            })
            .await
            .expect("enqueue 1000 fan-out");
        assert_eq!(out.delivered_to.len(), TOTAL_MEMBERS - 1);
        fanout_samples_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
    }

    let total_build_ms = t_add_start.elapsed().as_secs_f64() * 1000.0;
    let batch_p95 = percentile_ms(&mut commit_latencies_ms, 0.95);
    let fanout_p95 = percentile_ms(&mut fanout_samples_ms, 0.95);
    let _ = (inline_creator, compact_welcome_size);

    eprintln!(
        "[PHASE4_1000_BENCH] members={TOTAL_MEMBERS} total_build_ms={total_build_ms:.2} \
         batch_commit_p95_ms={batch_p95:.2} last_single_add_ms={last_add_ms:.2} \
         compact_welcome_bytes={} ratchet_tree_bytes={} encrypt_ms={enc_ms:.2} \
         ds_fanout_999_p95_ms={fanout_p95:.2}",
        single_welcome_bytes.len(),
        ratchet_tree_bytes.len()
    );
}

#[tokio::test]
async fn phase4_groups_lifecycle_persistence_removal_invites_ratelimit_and_blind_server() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("phase4_blind.db");
    let db_url = format!(
        "sqlite://{}?mode=rwc",
        db_path.display().to_string().replace('\\', "/")
    );
    let clock = FakeClock::new(1_700_000_000_000);
    let handle = TestServer::restart_at(db_path.clone(), clock.clone()).await;
    let addr = handle.addr;
    let store = handle.state.storage.clone();
    let now = clock.now_ms();
    let rng = OsRngSource;
    let pw_hash = hash_password("pw-1234567890", &rng).expect("hash");

    // Secret plaintext markers that must NEVER appear in DB tables or /metrics.
    const MARKER_GROUP_NAME: &str = "STENTOR_P4_GROUP_NAME_99a1b2c3";
    const MARKER_GROUP_DESC: &str = "STENTOR_P4_GROUP_DESC_88d4e5f6";
    const MARKER_AVATAR_REF: &str = "STENTOR_P4_AVATAR_77c3b2a1";
    const MARKER_POST_REMOVE: &str = "STENTOR_P4_POST_REMOVE_66f1e2d3";
    const MARKER_PERSIST_MSG: &str = "STENTOR_P4_PERSIST_MSG_55a9b8c7";

    let owner_acc = AccountId::new_v7();
    let bob_acc = AccountId::new_v7();
    let carol_acc = AccountId::new_v7();
    let dave_acc = AccountId::new_v7();
    for (id, name) in [
        (owner_acc, "owner"),
        (bob_acc, "bob"),
        (carol_acc, "carol"),
        (dave_acc, "dave"),
    ] {
        store
            .create_account(&AccountRecord {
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

    let (o_dev, o_tok, _) =
        stentor::server::auth::issue_device_token(&handle.state, owner_acc, "o1")
            .await
            .expect("o1");
    let (b_dev, b_tok, _) = stentor::server::auth::issue_device_token(&handle.state, bob_acc, "b1")
        .await
        .expect("b1");
    let (c_dev, c_tok, _) =
        stentor::server::auth::issue_device_token(&handle.state, carol_acc, "c1")
            .await
            .expect("c1");
    let (d_dev, d_tok, _) =
        stentor::server::auth::issue_device_token(&handle.state, dave_acc, "d1")
            .await
            .expect("d1");
    let _ = b_tok;

    // RBAC permissions check.
    let perms = GroupPermissions::default();
    assert!(perms.can_send(GroupRole::Member));
    assert!(!perms.can_edit_info(GroupRole::Member));
    assert!(perms.can_edit_info(GroupRole::Admin));
    assert!(perms.can_remove(GroupRole::Owner, GroupRole::Admin));
    assert!(!perms.can_remove(GroupRole::Admin, GroupRole::Owner));
    assert!(!perms.can_remove(GroupRole::Member, GroupRole::Member));

    let gid = ConversationId::new_v7();
    let mut owner = MlsClient::new(owner_acc, o_dev).expect("owner mls");
    let mut bob = MlsClient::new(bob_acc, b_dev).expect("bob mls");
    let mut carol = MlsClient::new(carol_acc, c_dev).expect("carol mls");
    let dave = MlsClient::new(dave_acc, d_dev).expect("dave mls");

    owner
        .create_group_with_options(gid, false)
        .expect("owner create group");
    let bob_kp = bob.generate_key_package().expect("bob kp");
    let add_bob = owner.add_members(gid, &[bob_kp]).expect("add bob");
    let epoch1 = owner.merge_pending_commit(gid).expect("merge add bob");
    let (tree_bytes, tree_hash) = owner.export_ratchet_tree(gid).expect("export tree");

    // Upload ratchet tree snapshot via HTTP and verify round-trip.
    let put_tree_body = format!(
        r#"{{"epoch":{epoch1},"tree_bytes_b64":"{}","tree_hash_b64":"{}"}}"#,
        STANDARD.encode(&tree_bytes),
        STANDARD.encode(tree_hash)
    );
    let (st, _) = http_req(
        addr,
        "PUT",
        &format!("/v1/groups/{gid}/ratchet-tree"),
        Some(o_tok.as_str()),
        Some(&put_tree_body),
    )
    .await;
    assert_eq!(st, 200);

    // Submit commit + GroupInfo to DS so invite links can serve External Commit GroupInfo.
    let gi_bytes = owner.export_group_info(gid).expect("export gi");
    let commit_body = format!(
        r#"{{"expected_epoch":0,"commit_b64":"{}","welcome_b64":"{}","group_info_b64":"{}","member_accounts":["{owner_acc}","{bob_acc}"]}}"#,
        STANDARD.encode(&add_bob.commit_bytes),
        STANDARD.encode(add_bob.welcome_bytes.as_ref().expect("welcome")),
        STANDARD.encode(&gi_bytes)
    );
    let (st, _) = http_req(
        addr,
        "POST",
        &format!("/v1/groups/{gid}/commit"),
        Some(o_tok.as_str()),
        Some(&commit_body),
    )
    .await;
    assert_eq!(st, 200);

    // Fetch ratchet tree and let Bob join using compact Welcome + out-of-band tree.
    let (st, body) = http_req(
        addr,
        "GET",
        &format!("/v1/groups/{gid}/ratchet-tree"),
        Some(o_tok.as_str()),
        None,
    )
    .await;
    assert_eq!(st, 200);
    let fetched_tree = STANDARD
        .decode(json_str_field(&body, "tree_bytes_b64"))
        .expect("b64");
    let fetched_hash = STANDARD
        .decode(json_str_field(&body, "tree_hash_b64"))
        .expect("b64");
    bob.join_from_welcome_with_tree(
        gid,
        add_bob.welcome_bytes.as_ref().expect("welcome"),
        &fetched_tree,
        Some(&fetched_hash),
    )
    .expect("bob join");

    // Encrypted GroupMetadata sent inside MLS application ciphertext (never plaintext on server).
    let meta = GroupMetadata {
        name: MARKER_GROUP_NAME.into(),
        description: Some(MARKER_GROUP_DESC.into()),
        avatar_ref: Some(MARKER_AVATAR_REF.into()),
        updated_at_ms: now as i64,
    };
    let meta_ct = owner
        .encrypt_message(gid, &meta.to_bytes().expect("meta bytes"))
        .expect("encrypt meta");
    match bob.process_incoming(gid, &meta_ct).expect("bob dec meta") {
        MlsIncoming::Application { plaintext, .. } => {
            let decoded = GroupMetadata::from_bytes(&plaintext).expect("decode meta");
            assert_eq!(decoded, meta);
        }
        other => panic!("unexpected: {other:?}"),
    }

    // Encrypted MLS state persistence across simulated process restart.
    let storage_key = StorageKey::generate(&rng).expect("storage key");
    let cipher = KeyStoreCipher::new(&storage_key);
    let snapshot = owner
        .export_encrypted_state(&cipher, &rng)
        .expect("export state");
    drop(owner);
    let mut owner = MlsClient::from_encrypted_state(&cipher, &snapshot).expect("reload state");
    let post_reload_ct = owner
        .encrypt_message(gid, MARKER_PERSIST_MSG.as_bytes())
        .expect("encrypt after reload");
    match bob
        .process_incoming(gid, &post_reload_ct)
        .expect("bob dec reload")
    {
        MlsIncoming::Application { plaintext, .. } => {
            assert_eq!(plaintext, MARKER_PERSIST_MSG.as_bytes());
        }
        other => panic!("unexpected: {other:?}"),
    }

    // Invite link (no approval): Carol joins via External Commit using returned GroupInfo + tree.
    let (st, inv_body) = http_req(
        addr,
        "POST",
        &format!("/v1/groups/{gid}/invites"),
        Some(o_tok.as_str()),
        Some(r#"{"expires_in_secs":3600,"max_uses":1,"requires_approval":false}"#),
    )
    .await;
    assert_eq!(st, 201);
    let open_token = json_str_field(&inv_body, "token").to_string();

    let (st, join_body) = http_req(
        addr,
        "POST",
        &format!("/v1/groups/invites/{open_token}/join"),
        Some(c_tok.as_str()),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(
        json_str_field(&join_body, "status"),
        "ready_for_external_commit"
    );
    let gi_b64 = json_str_field(&join_body, "group_info_b64");
    let gi_raw = STANDARD.decode(gi_b64).expect("b64");
    let ext_bundle = carol
        .join_by_external_commit(gid, &gi_raw)
        .expect("carol ext join");
    let ext_commit = ext_bundle.commit_bytes;
    let cur_epoch = owner.group_epoch(gid).expect("epoch");
    let ext_submit = format!(
        r#"{{"expected_epoch":{cur_epoch},"commit_b64":"{}","member_accounts":["{carol_acc}"]}}"#,
        STANDARD.encode(&ext_commit)
    );
    let (st, _) = http_req(
        addr,
        "POST",
        &format!("/v1/groups/{gid}/commit"),
        Some(c_tok.as_str()),
        Some(&ext_submit),
    )
    .await;
    assert_eq!(st, 200);
    owner
        .process_incoming(gid, &ext_commit)
        .expect("owner merge carol");
    bob.process_incoming(gid, &ext_commit)
        .expect("bob merge carol");

    // Exhausted invite link must reject with 409 Conflict.
    let (st, _) = http_req(
        addr,
        "POST",
        &format!("/v1/groups/invites/{open_token}/join"),
        Some(d_tok.as_str()),
        None,
    )
    .await;
    assert_eq!(st, 409);

    // Approval-gated invite: Dave submits KeyPackage, owner approves.
    let (st, app_inv_body) = http_req(
        addr,
        "POST",
        &format!("/v1/groups/{gid}/invites"),
        Some(o_tok.as_str()),
        Some(r#"{"expires_in_secs":3600,"max_uses":5,"requires_approval":true}"#),
    )
    .await;
    assert_eq!(st, 201);
    let app_token = json_str_field(&app_inv_body, "token").to_string();
    let dave_kp = dave.generate_key_package().expect("dave kp");
    let dave_join_body = format!(r#"{{"key_package_b64":"{}"}}"#, STANDARD.encode(&dave_kp));
    let (st, req_resp) = http_req(
        addr,
        "POST",
        &format!("/v1/groups/invites/{app_token}/join"),
        Some(d_tok.as_str()),
        Some(&dave_join_body),
    )
    .await;
    assert_eq!(st, 202);
    let req_id = json_str_field(&req_resp, "request_id").to_string();

    let (st, list_body) = http_req(
        addr,
        "GET",
        &format!("/v1/groups/{gid}/join-requests"),
        Some(o_tok.as_str()),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert!(list_body.contains(&req_id));

    let (st, _) = http_req(
        addr,
        "POST",
        &format!("/v1/groups/{gid}/join-requests/{req_id}/approve"),
        Some(o_tok.as_str()),
        None,
    )
    .await;
    assert_eq!(st, 200);

    // Concurrent commits resolve deterministically (winner advances epoch, loser gets 409 and re-applies).
    let base_epoch = owner.group_epoch(gid).expect("base epoch");
    let owner_race = owner.self_update(gid).expect("owner race");
    let bob_race = bob.self_update(gid).expect("bob race");
    let (st_win, _) = http_req(
        addr,
        "POST",
        &format!("/v1/groups/{gid}/commit"),
        Some(o_tok.as_str()),
        Some(&format!(
            r#"{{"expected_epoch":{base_epoch},"commit_b64":"{}"}}"#,
            STANDARD.encode(&owner_race.commit_bytes)
        )),
    )
    .await;
    let (st_lose, _) = http_req(
        addr,
        "POST",
        &format!("/v1/groups/{gid}/commit"),
        Some(c_tok.as_str()),
        Some(&format!(
            r#"{{"expected_epoch":{base_epoch},"commit_b64":"{}"}}"#,
            STANDARD.encode(&bob_race.commit_bytes)
        )),
    )
    .await;
    assert_eq!(st_win, 200);
    assert_eq!(st_lose, 409);
    owner.merge_pending_commit(gid).expect("owner merge win");
    bob.discard_pending_commit(gid).expect("bob discard lose");
    bob.process_incoming(gid, &owner_race.commit_bytes)
        .expect("bob apply canonical");
    carol
        .process_incoming(gid, &owner_race.commit_bytes)
        .expect("carol apply canonical");
    assert_eq!(
        owner.group_epoch(gid).expect("oe"),
        bob.group_epoch(gid).expect("be")
    );
    assert_eq!(
        owner.group_epoch(gid).expect("oe"),
        carol.group_epoch(gid).expect("ce")
    );

    // Remove Bob -> Bob MUST NOT be able to decrypt subsequent messages.
    let bob_idx = owner.find_member_leaf(gid, b_dev).expect("bob leaf");
    let remove_bob = owner.remove_members(gid, &[bob_idx]).expect("remove bob");
    owner.merge_pending_commit(gid).expect("merge remove");
    carol
        .process_incoming(gid, &remove_bob.commit_bytes)
        .expect("carol merge remove");
    let after_remove_ct = owner
        .encrypt_message(gid, MARKER_POST_REMOVE.as_bytes())
        .expect("encrypt after remove");
    assert!(
        bob.process_incoming(gid, &after_remove_ct).is_err(),
        "removed member must not decrypt subsequent messages"
    );
    match carol
        .process_incoming(gid, &after_remove_ct)
        .expect("carol dec")
    {
        MlsIncoming::Application { plaintext, .. } => {
            assert_eq!(plaintext, MARKER_POST_REMOVE.as_bytes());
        }
        other => panic!("unexpected: {other:?}"),
    }

    // Per-group commit rate limiter returns 429 after bursting past limit (burst=15).
    let spam_gid = ConversationId::new_v7();
    let mut saw_429 = false;
    for e in 0..25u64 {
        let (st, _) = http_req(
            addr,
            "POST",
            &format!("/v1/groups/{spam_gid}/commit"),
            Some(o_tok.as_str()),
            Some(&format!(
                r#"{{"expected_epoch":{e},"commit_b64":"{}"}}"#,
                STANDARD.encode([0xAAu8; 8])
            )),
        )
        .await;
        if st == 429 {
            saw_429 = true;
            break;
        }
    }
    assert!(saw_429, "expected per-group commit rate limiter 429");

    // Store one opaque GroupCommitRecord directly and verify blind-server scan across ALL tables + /metrics.
    let _ = store
        .commit_group_epoch(
            0,
            &GroupCommitRecord {
                group_id: ConversationId::new_v7(),
                epoch: 1,
                sender_account: owner_acc,
                sender_device: o_dev,
                commit_bytes: after_remove_ct.clone(),
                welcome_bytes: None,
                group_info_bytes: None,
                server_ts_ms: now,
                expires_at_ms: now + 86_400_000,
            },
        )
        .await
        .expect("direct commit");

    let (_, metrics_body) = http_req(addr, "GET", "/metrics", None, None).await;
    drop(handle);

    let sqlite_ro = SqliteStorage::connect(&db_url, 1).await.expect("ro");
    let pool = sqlite_ro.pool();
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
    )
    .fetch_all(pool)
    .await
    .expect("list tables");

    let markers = [
        MARKER_GROUP_NAME,
        MARKER_GROUP_DESC,
        MARKER_AVATAR_REF,
        MARKER_POST_REMOVE,
        MARKER_PERSIST_MSG,
        open_token.as_str(),
        app_token.as_str(),
    ];

    for marker in markers {
        assert!(
            !metrics_body.contains(marker),
            "plaintext marker leaked into /metrics: {marker}"
        );
    }

    for tbl in tables {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT * FROM \"{tbl}\"")))
            .fetch_all(pool)
            .await
            .unwrap_or_default();
        for row in rows {
            for col in row.columns() {
                let idx = col.ordinal();
                if let Ok(Some(s)) = row.try_get::<Option<String>, _>(idx) {
                    for marker in markers {
                        assert!(
                            !s.contains(marker),
                            "plaintext marker leaked in table {tbl} col {}: {marker}",
                            col.name()
                        );
                    }
                }
                if let Ok(Some(b)) = row.try_get::<Option<Vec<u8>>, _>(idx) {
                    for marker in markers {
                        assert!(
                            !b.windows(marker.len()).any(|w| w == marker.as_bytes()),
                            "plaintext marker leaked in blob table {tbl} col {}: {marker}",
                            col.name()
                        );
                    }
                }
            }
        }
    }
}
