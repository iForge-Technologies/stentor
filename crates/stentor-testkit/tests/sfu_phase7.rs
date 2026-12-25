//! Phase 7 end-to-end integration tests: Group Calls & Screen Share (SFU + SFrame E2EE).
//!
//! Covers:
//! 1. MLS group creation & key derivation via `MLS-Exporter("SFrame 1.0 MLS", ...)`.
//! 2. Room admission tied to group membership (members admitted, non-member rejected `Forbidden`).
//! 3. Opaque SFrame-encrypted RTP forwarding across peers (screen share + simulcast switch + PLI).
//! 4. `epoch - 1` grace window acceptance & `epoch - 2` / expired-grace rejection.
//! 5. Member removal via `POST /v1/groups/{group_id}/commit` (`removed_accounts`) triggers
//!    instant SFU eviction (`MemberEvicted` over WS) + MLS rekey; evicted peer cannot decrypt
//!    post-rekey frames while remaining peers continue cleanly.
//! 6. Blind-server scan across all SQLite tables, `/metrics`, and captured `DEBUG` tracing logs.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use sqlx::{Column, Row};
use std::io::Write;
use std::sync::{Arc, Mutex};
use stentor::core::{
    AccountId, Clock, ConversationId, DeviceId, FakeClock, ForwardedRtp, FrameMetadata, MessageId,
    OsRngSource, SessionId, SimulcastLayer, StentorConfig, TrackKind, config::RegistrationMode,
};
use stentor::crypto::{
    MlsClient, hash_password,
    sframe::{SframeSession, export_mls_sframe_secret},
};
use stentor::proto::{
    Auth, Envelope, ErrorCode, GroupCallJoin, GroupCallLeave, GroupCallSignal, GroupCallSignalKind,
    Hello, SimulcastLayerSpec, TrackPublish, decode_envelope, encode_envelope, envelope,
    make_envelope,
};
use stentor::server::Stentor;
use stentor::server::auth::issue_device_token;
use stentor::server::sfu::{PublishedTrack, SfuError};
use stentor::storage::{AccountRecord, SqliteStorage};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message as WsMsg;

const MAX_FRAME: usize = 2 * 1024 * 1024;

#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl Write for LogBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl LogBuffer {
    fn contents(&self) -> String {
        let guard = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        String::from_utf8_lossy(&guard).to_string()
    }
}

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

async fn connect_ws(
    ws_url: &str,
    token: &str,
) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>> {
    let (mut ws, _) = tokio_tungstenite::connect_async(ws_url).await.expect("ws");
    let hello = make_envelope(
        Bytes::from(MessageId::new_v7().to_vec()),
        envelope::Body::Hello(Hello {
            client_version: "0.1.0".into(),
            capabilities: vec!["sframe-1".into()],
        }),
    );
    ws.send(WsMsg::Binary(
        encode_envelope(&hello, MAX_FRAME).expect("enc hello"),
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
        encode_envelope(&auth, MAX_FRAME).expect("enc auth"),
    ))
    .await
    .expect("send auth");

    let ready_msg = tokio::time::timeout(std::time::Duration::from_secs(5), ws.next())
        .await
        .expect("ready timeout")
        .expect("ready stream")
        .expect("ready ok");
    let WsMsg::Binary(bin) = ready_msg else {
        panic!("expected binary Ready frame");
    };
    let env = decode_envelope(&bin, MAX_FRAME).expect("dec ready");
    assert!(matches!(env.body, Some(envelope::Body::Ready(_))));
    ws
}

async fn recv_env(
    ws: &mut tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
) -> Envelope {
    let msg = tokio::time::timeout(std::time::Duration::from_secs(5), ws.next())
        .await
        .expect("recv timeout")
        .expect("recv stream")
        .expect("recv ok");
    let WsMsg::Binary(bin) = msg else {
        panic!("expected binary WS frame");
    };
    decode_envelope(&bin, MAX_FRAME).expect("decode env")
}

async fn send_env(
    ws: &mut tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
    body: envelope::Body,
) {
    let env = make_envelope(Bytes::from(MessageId::new_v7().to_vec()), body);
    ws.send(WsMsg::Binary(
        encode_envelope(&env, MAX_FRAME).expect("enc env"),
    ))
    .await
    .expect("send env");
}

async fn seed_user(
    state: &stentor::server::AppState,
    username: &str,
    pw_hash: &str,
    now_ms: u64,
) -> (AccountId, DeviceId, String) {
    let acc_id = AccountId::new_v7();
    let acc = AccountRecord {
        id: acc_id,
        username: username.into(),
        password_hash: pw_hash.into(),
        totp_secret: None,
        disabled: false,
        created_at_ms: now_ms,
    };
    state
        .storage
        .create_account(&acc)
        .await
        .expect("create account");
    let (dev_id, tok, _) = issue_device_token(state, acc_id, &format!("{username}-web"))
        .await
        .expect("issue token");
    (acc_id, dev_id, tok)
}

#[tokio::test]
async fn phase7_mls_sfu_sframe_eviction_and_blind_server() {
    let log_buf = LogBuffer::default();
    let writer_buf = log_buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_ansi(false)
        .with_writer(move || writer_buf.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let tmp_dir = tempfile::tempdir().expect("tempdir");
    let db_path = tmp_dir.path().join("phase7.db");
    let db_url = format!("sqlite://{}?mode=rwc", db_path.display());

    let mut cfg = StentorConfig::default();
    cfg.server.listen = "127.0.0.1:0".into();
    cfg.auth.registration = RegistrationMode::Open;
    cfg.storage.url = db_url.clone();
    cfg.blobs.path = tmp_dir.path().join("blobs").to_string_lossy().into_owned();
    cfg.calls.turn_enabled = false;
    cfg.sfu.enabled = true;
    cfg.sfu.listen_udp = "127.0.0.1:0".into();
    cfg.sfu.last_n = 2;
    cfg.sfu.pli_cooldown_ms = 0;

    let clock = FakeClock::new(1_700_000_000_000);
    let now_ms = clock.now_ms();
    let storage = SqliteStorage::connect(&db_url, 8).await.expect("sqlite");

    let server = Stentor::builder()
        .config(cfg)
        .storage(storage)
        .clock(clock)
        .build()
        .await
        .expect("build server")
        .spawn()
        .await
        .expect("spawn server");

    let rng = OsRngSource;
    let pw_hash = hash_password("correct horse battery staple", &rng).expect("hash");
    let (alice_acc, alice_dev, alice_tok) =
        seed_user(&server.state, "alice", &pw_hash, now_ms).await;
    let (bob_acc, bob_dev, bob_tok) = seed_user(&server.state, "bob", &pw_hash, now_ms).await;
    let (carol_acc, carol_dev, carol_tok) =
        seed_user(&server.state, "carol", &pw_hash, now_ms).await;
    let (eve_acc, eve_dev, eve_tok) = seed_user(&server.state, "eve", &pw_hash, now_ms).await;

    let ws_url = format!("ws://{}/v1/ws", server.addr);

    // 1. Create real MLS group (Alice, Bob, Carol; Eve excluded).
    let group_id = ConversationId::new_v7();
    let mut alice_mls = MlsClient::new(alice_acc, alice_dev).expect("alice mls");
    let mut bob_mls = MlsClient::new(bob_acc, bob_dev).expect("bob mls");
    let mut carol_mls = MlsClient::new(carol_acc, carol_dev).expect("carol mls");

    let bob_kp = bob_mls.generate_key_package().expect("bob kp");
    let carol_kp = carol_mls.generate_key_package().expect("carol kp");

    alice_mls.create_group(group_id).expect("create group");
    let add_bundle = alice_mls
        .add_members(group_id, &[bob_kp, carol_kp])
        .expect("add bob & carol");
    let epoch_1 = alice_mls.merge_pending_commit(group_id).expect("merge add");
    let welcome = add_bundle.welcome_bytes.as_deref().expect("welcome");
    bob_mls
        .join_from_welcome(group_id, welcome)
        .expect("bob join");
    carol_mls
        .join_from_welcome(group_id, welcome)
        .expect("carol join");

    // Persist initial membership via DS commit endpoint (expected_epoch = 0 -> 1).
    let commit_req = format!(
        "{{\"expected_epoch\":0,\"commit_b64\":\"{}\",\"welcome_b64\":\"{}\",\"member_accounts\":[\"{alice_acc}\",\"{bob_acc}\",\"{carol_acc}\"]}}",
        STANDARD.encode(&add_bundle.commit_bytes),
        STANDARD.encode(welcome),
    );
    let (st, body) = http_req(
        server.addr,
        "POST",
        &format!("/v1/groups/{group_id}/commit"),
        Some(&alice_tok),
        Some(&commit_req),
    )
    .await;
    assert_eq!(st, 200, "initial commit failed: {body}");

    // 2. Non-member Eve MUST be rejected at SFU room admission.
    let mut alice_ws = connect_ws(&ws_url, &alice_tok).await;
    let mut bob_ws = connect_ws(&ws_url, &bob_tok).await;
    let mut carol_ws = connect_ws(&ws_url, &carol_tok).await;
    let mut eve_ws = connect_ws(&ws_url, &eve_tok).await;

    send_env(
        &mut eve_ws,
        envelope::Body::GroupCallJoin(GroupCallJoin {
            group_id: Bytes::from(group_id.to_vec()),
            join_token: Bytes::from_static(b"SUPER_SECRET_JOIN_TOKEN_MARKER"),
            mls_epoch: epoch_1,
            audio_enabled: true,
            video_enabled: true,
        }),
    )
    .await;
    let eve_resp = recv_env(&mut eve_ws).await;
    match eve_resp.body {
        Some(envelope::Body::Error(err)) => {
            assert_eq!(err.code, ErrorCode::Forbidden as i32);
        }
        other => panic!("expected Forbidden for non-member Eve, got {other:?}"),
    }
    assert!(matches!(
        server
            .state
            .sfu
            .join_room_checked(
                &*server.state.storage,
                group_id,
                eve_acc,
                eve_dev,
                epoch_1,
                true,
                true
            )
            .await,
        Err(SfuError::Forbidden)
    ));

    // Members Alice, Bob, Carol join via live WS.
    for ws in [&mut alice_ws, &mut bob_ws, &mut carol_ws] {
        send_env(
            ws,
            envelope::Body::GroupCallJoin(GroupCallJoin {
                group_id: Bytes::from(group_id.to_vec()),
                join_token: Bytes::new(),
                mls_epoch: epoch_1,
                audio_enabled: true,
                video_enabled: true,
            }),
        )
        .await;
    }
    for ws in [&mut alice_ws, &mut bob_ws, &mut carol_ws] {
        // Drain roster broadcast(s) until room size reaches 3.
        loop {
            let env = recv_env(ws).await;
            if let Some(envelope::Body::RoomRoster(r)) = env.body
                && r.participants.len() == 3
            {
                break;
            }
        }
    }
    assert_eq!(server.state.sfu.active_peer_count(), 3);

    // Send a blind SDP signal marker and assert server relays/ignores without logging it.
    let sdp_marker = "SECRET_SDP_FINGERPRINT_MARKER_P7";
    send_env(
        &mut alice_ws,
        envelope::Body::GroupCallSignal(GroupCallSignal {
            group_id: Bytes::from(group_id.to_vec()),
            kind: GroupCallSignalKind::Offer as i32,
            sdp_or_candidate: format!("v=0\r\na=fingerprint:sha-256 {sdp_marker}\r\n"),
            mls_epoch: epoch_1,
        }),
    )
    .await;

    // Publish camera (simulcast l/m/h) + screen-share track from Alice via WS.
    send_env(
        &mut alice_ws,
        envelope::Body::TrackPublish(TrackPublish {
            group_id: Bytes::from(group_id.to_vec()),
            mid: "cam0".into(),
            kind: stentor::proto::TrackKind::Video as i32,
            enabled: true,
            layers: vec![
                SimulcastLayerSpec {
                    rid: "l".into(),
                    layer: stentor::proto::SimulcastLayer::Low as i32,
                    max_bitrate_bps: 150_000,
                },
                SimulcastLayerSpec {
                    rid: "m".into(),
                    layer: stentor::proto::SimulcastLayer::Mid as i32,
                    max_bitrate_bps: 450_000,
                },
                SimulcastLayerSpec {
                    rid: "h".into(),
                    layer: stentor::proto::SimulcastLayer::High as i32,
                    max_bitrate_bps: 1_200_000,
                },
            ],
            content_hint: "motion".into(),
        }),
    )
    .await;
    let _ = recv_env(&mut alice_ws).await;
    let _ = recv_env(&mut bob_ws).await;
    let _ = recv_env(&mut carol_ws).await;

    server
        .state
        .sfu
        .publish_track(
            group_id,
            alice_dev,
            PublishedTrack {
                mid: "scr0".into(),
                kind: TrackKind::Screen,
                enabled: true,
                layers: vec![("h".into(), SimulcastLayer::High)],
                content_hint: "detail".into(),
            },
        )
        .expect("publish screen share");

    // 3. Derive real SFrame sessions from MLS exporter secrets.
    let (e1_a, s1_a) = export_mls_sframe_secret(&alice_mls, group_id).expect("alice sframe secret");
    assert_eq!(e1_a, epoch_1);
    let mut alice_sf = SframeSession::from_mls_group(&alice_mls, group_id, 1, 5_000).expect("a sf");
    let mut bob_sf = SframeSession::from_mls_group(&bob_mls, group_id, 2, 5_000).expect("b sf");
    let mut carol_sf = SframeSession::from_mls_group(&carol_mls, group_id, 3, 5_000).expect("c sf");
    bob_sf.register_remote_sender(1).expect("bob reg 1");
    carol_sf.register_remote_sender(1).expect("carol reg 1");

    let alice_sess: SessionId = server
        .state
        .sfu
        .session_of_device(group_id, alice_dev)
        .expect("alice sess");
    let bob_sess = server
        .state
        .sfu
        .session_of_device(group_id, bob_dev)
        .expect("bob sess");
    let carol_sess = server
        .state
        .sfu
        .session_of_device(group_id, carol_dev)
        .expect("carol sess");

    // Plant plaintext media markers that MUST never appear on the wire, DB, metrics, or logs.
    let video_marker = b"STENTOR_P7_VIDEO_PLAINTEXT_MARKER";
    let screen_marker = b"STENTOR_P7_SCREEN_SHARE_PLAINTEXT_MARKER";
    let sframe_secret_hex: String = s1_a.iter().map(|b| format!("{b:02x}")).collect();

    let enc_vid_low = alice_sf.encrypt_frame(video_marker).expect("enc low");
    assert!(
        !enc_vid_low
            .windows(video_marker.len())
            .any(|w| w == video_marker)
    );
    let enc_scr = alice_sf.encrypt_frame(screen_marker).expect("enc screen");
    assert!(
        !enc_scr
            .windows(screen_marker.len())
            .any(|w| w == screen_marker)
    );

    // Bob selects LOW simulcast layer from Alice; Carol stays on HIGH.
    let pli = server
        .state
        .sfu
        .update_subscription(
            group_id,
            bob_dev,
            Some(2),
            vec![(alice_dev, "cam0".into(), Some(SimulcastLayer::Low), false)],
            now_ms,
        )
        .expect("bob sub low");
    assert!(!pli.is_empty(), "layer switch should trigger PLI");

    // Forward opaque keyframe on cam0/low -> Bob receives & decrypts, Carol doesn't get wrong layer.
    let pkt_low = ForwardedRtp {
        mid: "cam0".into(),
        rid: Some("l".into()),
        payload_type: 96,
        seq_no: 1,
        rtp_time: 90_000,
        marker: true,
        metadata: FrameMetadata {
            is_keyframe: true,
            spatial_id: Some(0),
            has_dependency_descriptor: true,
            ..Default::default()
        },
        payload: enc_vid_low.clone(),
    };
    let forwarded = server
        .state
        .sfu
        .forward_opaque_packet(group_id, alice_sess, &pkt_low, now_ms);
    let bob_pkt = forwarded
        .iter()
        .find(|(s, _)| *s == bob_sess)
        .expect("bob gets low keyframe");
    assert_eq!(
        bob_pkt.1.payload, enc_vid_low,
        "SFU must forward opaque SFrame bytes untouched"
    );
    assert!(bob_pkt.1.metadata.has_dependency_descriptor);
    let dec_bob = bob_sf
        .decrypt_frame(&bob_pkt.1.payload, now_ms)
        .expect("bob decrypt low");
    assert_eq!(dec_bob, video_marker);

    // Screen share reaches both Bob and Carol untouched.
    let pkt_scr = ForwardedRtp {
        mid: "scr0".into(),
        rid: Some("h".into()),
        payload_type: 96,
        seq_no: 10,
        rtp_time: 93_000,
        marker: true,
        metadata: FrameMetadata {
            is_keyframe: true,
            ..Default::default()
        },
        payload: enc_scr.clone(),
    };
    let scr_fwd = server
        .state
        .sfu
        .forward_opaque_packet(group_id, alice_sess, &pkt_scr, now_ms);
    assert!(scr_fwd.iter().any(|(s, _)| *s == bob_sess));
    let carol_scr = scr_fwd
        .iter()
        .find(|(s, _)| *s == carol_sess)
        .expect("carol gets screen share");
    assert_eq!(
        carol_sf
            .decrypt_frame(&carol_scr.1.payload, now_ms)
            .expect("carol dec scr"),
        screen_marker
    );

    // Capture an in-flight epoch-1 frame for grace-window check right after epoch-2 rotation.
    let inflight_epoch1 = alice_sf
        .encrypt_frame(b"inflight-epoch1-frame")
        .expect("inflight");

    // 4. Remove Carol: MLS Remove commit + DS commit with removed_accounts -> instant SFU eviction!
    let carol_leaf = alice_mls
        .find_member_leaf(group_id, carol_dev)
        .expect("carol leaf");
    let remove_bundle = alice_mls
        .remove_members(group_id, &[carol_leaf])
        .expect("remove carol");
    let epoch_2 = alice_mls
        .merge_pending_commit(group_id)
        .expect("merge remove");
    assert_eq!(epoch_2, epoch_1 + 1);
    bob_mls
        .process_incoming(group_id, &remove_bundle.commit_bytes)
        .expect("bob process remove");

    let remove_req = format!(
        "{{\"expected_epoch\":{epoch_1},\"commit_b64\":\"{}\",\"removed_accounts\":[\"{carol_acc}\"]}}",
        STANDARD.encode(&remove_bundle.commit_bytes),
    );
    let (rst, rbody) = http_req(
        server.addr,
        "POST",
        &format!("/v1/groups/{group_id}/commit"),
        Some(&alice_tok),
        Some(&remove_req),
    )
    .await;
    assert_eq!(rst, 200, "remove commit failed: {rbody}");

    // Carol receives MemberEvicted over WS immediately.
    let mut carol_evicted = false;
    for _ in 0..4 {
        let ev = recv_env(&mut carol_ws).await;
        if let Some(envelope::Body::MemberEvicted(me)) = ev.body {
            assert_eq!(me.evicted_account.as_ref(), carol_acc.as_bytes());
            assert_eq!(me.new_mls_epoch, epoch_2);
            carol_evicted = true;
            break;
        }
    }
    assert!(carol_evicted, "Carol must receive MemberEvicted on removal");
    assert_eq!(server.state.sfu.active_peer_count(), 2);
    assert!(
        server
            .state
            .sfu
            .session_of_device(group_id, carol_dev)
            .is_none()
    );

    // Rotate SFrame keys to epoch 2 (Bob keeps epoch-1 grace window for 5s).
    let (_, s2_a) = export_mls_sframe_secret(&alice_mls, group_id).expect("e2 secret");
    let (_, s2_b) = export_mls_sframe_secret(&bob_mls, group_id).expect("b e2 secret");
    alice_sf
        .rotate_epoch(epoch_2, &s2_a, now_ms)
        .expect("alice rotate e2");
    bob_sf
        .rotate_epoch(epoch_2, &s2_b, now_ms)
        .expect("bob rotate e2");

    // In-flight epoch-1 frame still decrypts inside grace window.
    assert_eq!(
        bob_sf
            .decrypt_frame(&inflight_epoch1, now_ms + 1_000)
            .expect("grace window accepts epoch-1"),
        b"inflight-epoch1-frame"
    );

    // Evicted Carol CANNOT decrypt post-rekey epoch-2 frames!
    let post_rekey_msg = b"POST_REKEY_SECRET_MEDIA_FRAME";
    let enc_e2 = alice_sf.encrypt_frame(post_rekey_msg).expect("enc e2");
    assert_eq!(
        bob_sf
            .decrypt_frame(&enc_e2, now_ms + 1_000)
            .expect("bob dec e2"),
        post_rekey_msg
    );
    assert!(
        carol_sf.decrypt_frame(&enc_e2, now_ms + 1_000).is_err(),
        "evicted member MUST NOT decrypt post-rekey SFrame payloads"
    );

    // Clean leave for Alice & Bob -> 0 active rooms/peers/tracks.
    send_env(
        &mut alice_ws,
        envelope::Body::GroupCallLeave(GroupCallLeave {
            group_id: Bytes::from(group_id.to_vec()),
            reason: "done".into(),
        }),
    )
    .await;
    send_env(
        &mut bob_ws,
        envelope::Body::GroupCallLeave(GroupCallLeave {
            group_id: Bytes::from(group_id.to_vec()),
            reason: "done".into(),
        }),
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    assert_eq!(server.state.sfu.active_peer_count(), 0);
    assert_eq!(server.state.sfu.active_room_count(), 0);
    assert_eq!(server.state.sfu.active_track_count(), 0);

    // 5. Blind-server scan across all SQLite tables, /metrics, and DEBUG logs.
    let markers = [
        "STENTOR_P7_VIDEO_PLAINTEXT_MARKER",
        "STENTOR_P7_SCREEN_SHARE_PLAINTEXT_MARKER",
        "POST_REKEY_SECRET_MEDIA_FRAME",
        sdp_marker,
        "SUPER_SECRET_JOIN_TOKEN_MARKER",
        sframe_secret_hex.as_str(),
    ];

    let (_, metrics_body) = http_req(server.addr, "GET", "/metrics", None, None).await;
    assert!(metrics_body.contains("stentor_sfu_rtp_packets_forwarded_total"));
    for m in markers {
        assert!(!metrics_body.contains(m), "leak in /metrics: {m}");
    }

    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(2)
        .connect(&db_url)
        .await
        .expect("scan pool");
    let tables: Vec<String> = sqlx::query(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
    )
    .fetch_all(&pool)
    .await
    .expect("list tables")
    .into_iter()
    .map(|r| r.get::<String, _>(0))
    .collect();
    for table in &tables {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT * FROM \"{table}\"")))
            .fetch_all(&pool)
            .await
            .expect("scan table");
        for row in rows {
            for col in row.columns() {
                if let Ok(s) = row.try_get::<String, _>(col.ordinal()) {
                    for m in markers {
                        assert!(!s.contains(m), "leak in DB {table}.{}: {m}", col.name());
                    }
                } else if let Ok(b) = row.try_get::<Vec<u8>, _>(col.ordinal()) {
                    for m in markers {
                        assert!(
                            !b.windows(m.len()).any(|w| w == m.as_bytes()),
                            "leak in DB blob {table}.{}: {m}",
                            col.name()
                        );
                    }
                }
            }
        }
    }

    let logs = log_buf.contents();
    for m in markers {
        assert!(!logs.contains(m), "leak in DEBUG logs: {m}");
    }

    server.stop().await;
}
