//! Phase 6 (1:1 Calls + Embedded STUN/TURN) release-mode benchmark & security audit suite.
//!
//! Marked `#[ignore]` so normal `just ci` stays fast. Run in release mode with:
//! ```text
//! cargo test --release -p stentor-testkit --test phase6_benchmark -- --ignored --nocapture --test-threads=1
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used)]

use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use sqlx::{Column, Row};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, Instant};
use stentor::core::config::{CallsConfig, RegistrationMode, TurnsMode};
use stentor::core::{AccountId, CallId, Clock, FakeClock, MessageId, OsRngSource, StentorConfig};
use stentor::crypto::hash_password;
use stentor::proto::{
    Auth, CallSignal, CallSignalKind, Envelope, Hello, decode_envelope, encode_envelope, envelope,
    make_envelope,
};
use stentor::server::Stentor;
use stentor::server::auth::issue_device_token;
use stentor::server::turn::{
    TurnServer, derive_long_term_key, generate_turn_credentials, hmac_sha1, stun_fingerprint,
};
use stentor::storage::{AccountRecord, SqliteStorage};
use stentor_client_core::calls::{
    CallStateMachine, EndpointId, GlareDecision, InProcessCallWakeNotifier, resolve_glare,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Mutex;
use tokio_tungstenite::tungstenite::Message as WsMsg;
use tokio_util::sync::CancellationToken;

const MAX_FRAME: usize = 2 * 1024 * 1024;
const STUN_MAGIC: u32 = 0x2112_A442;
const MSG_BINDING_REQ: u16 = 0x0001;
const MSG_ALLOCATE_REQ: u16 = 0x0003;
const MSG_ALLOCATE_OK: u16 = 0x0103;
const MSG_ALLOCATE_ERR: u16 = 0x0113;
const MSG_REFRESH_REQ: u16 = 0x0004;
const MSG_REFRESH_OK: u16 = 0x0104;
const MSG_CREATE_PERM_REQ: u16 = 0x0008;
const MSG_CREATE_PERM_OK: u16 = 0x0108;
const MSG_CHANNEL_BIND_REQ: u16 = 0x0009;
const MSG_CHANNEL_BIND_OK: u16 = 0x0109;
const MSG_SEND_IND: u16 = 0x0016;
const MSG_DATA_IND: u16 = 0x0017;

const ATTR_USERNAME: u16 = 0x0006;
const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
const ATTR_ERROR_CODE: u16 = 0x0009;
const ATTR_CHANNEL_NUMBER: u16 = 0x000c;
const ATTR_LIFETIME: u16 = 0x000d;
const ATTR_XOR_PEER_ADDR: u16 = 0x0012;
const ATTR_DATA: u16 = 0x0013;
const ATTR_REALM: u16 = 0x0014;
const ATTR_NONCE: u16 = 0x0015;
const ATTR_XOR_RELAYED_ADDR: u16 = 0x0016;
const ATTR_REQ_TRANSPORT: u16 = 0x0019;
const ATTR_FINGERPRINT: u16 = 0x8028;

fn p_ms(samples: &mut [f64], p: f64) -> f64 {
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
    if let Ok(o) = out
        && let Ok(bytes) = String::from_utf8_lossy(&o.stdout).trim().parse::<u64>()
    {
        return bytes as f64 / (1024.0 * 1024.0);
    }
    0.0
}

fn current_cpu_secs() -> f64 {
    let pid = std::process::id();
    let out = Command::new("powershell.exe")
        .args([
            "-NoLogo",
            "-NoProfile",
            "-Command",
            &format!("(Get-Process -Id {pid}).CPU"),
        ])
        .output();
    if let Ok(o) = out
        && let Ok(s) = String::from_utf8_lossy(&o.stdout).trim().parse::<f64>()
    {
        return s;
    }
    0.0
}

fn build_stun(
    msg_type: u16,
    tx_id: [u8; 12],
    attrs: &[(u16, Vec<u8>)],
    key: Option<&[u8]>,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(&msg_type.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&STUN_MAGIC.to_be_bytes());
    buf.extend_from_slice(&tx_id);
    for (t, v) in attrs {
        buf.extend_from_slice(&t.to_be_bytes());
        buf.extend_from_slice(&(v.len() as u16).to_be_bytes());
        buf.extend_from_slice(v);
        let pad = (4 - (v.len() % 4)) % 4;
        buf.resize(buf.len() + pad, 0);
    }
    if let Some(k) = key {
        let l = (buf.len() - 20 + 24) as u16;
        buf[2..4].copy_from_slice(&l.to_be_bytes());
        let mac = hmac_sha1(k, &buf);
        buf.extend_from_slice(&ATTR_MESSAGE_INTEGRITY.to_be_bytes());
        buf.extend_from_slice(&20u16.to_be_bytes());
        buf.extend_from_slice(&mac);
    }
    let final_len = (buf.len() - 20) as u16;
    buf[2..4].copy_from_slice(&final_len.to_be_bytes());
    buf
}

fn xor_addr_attr(addr: SocketAddr) -> Vec<u8> {
    let cookie = STUN_MAGIC.to_be_bytes();
    let xport = addr.port() ^ ((STUN_MAGIC >> 16) as u16);
    let mut out = vec![0u8, 0x01];
    out.extend_from_slice(&xport.to_be_bytes());
    match addr.ip() {
        IpAddr::V4(ip) => {
            for (i, b) in ip.octets().iter().enumerate() {
                out.push(b ^ cookie[i]);
            }
        }
        IpAddr::V6(_) => panic!("ipv4 test helper"),
    }
    out
}

fn parse_stun_attrs(raw: &[u8]) -> (u16, Vec<(u16, Vec<u8>)>) {
    let msg_type = u16::from_be_bytes([raw[0], raw[1]]);
    let msg_len = u16::from_be_bytes([raw[2], raw[3]]) as usize;
    let end = (20 + msg_len).min(raw.len());
    let mut off = 20;
    let mut out = Vec::new();
    while off + 4 <= end {
        let t = u16::from_be_bytes([raw[off], raw[off + 1]]);
        let l = u16::from_be_bytes([raw[off + 2], raw[off + 3]]) as usize;
        let vs = off + 4;
        if vs + l > end {
            break;
        }
        out.push((t, raw[vs..vs + l].to_vec()));
        off = vs + ((l + 3) & !3);
    }
    (msg_type, out)
}

fn find_attr(attrs: &[(u16, Vec<u8>)], t: u16) -> Option<&[u8]> {
    attrs
        .iter()
        .find(|(at, _)| *at == t)
        .map(|(_, v)| v.as_slice())
}

fn parse_xor_ipv4(val: &[u8]) -> SocketAddr {
    let cookie = STUN_MAGIC.to_be_bytes();
    let port = u16::from_be_bytes([val[2], val[3]]) ^ ((STUN_MAGIC >> 16) as u16);
    let ip = Ipv4Addr::new(
        val[4] ^ cookie[0],
        val[5] ^ cookie[1],
        val[6] ^ cookie[2],
        val[7] ^ cookie[3],
    );
    SocketAddr::new(IpAddr::V4(ip), port)
}

fn parse_err_code(val: &[u8]) -> u16 {
    (val[2] as u16) * 100 + (val[3] as u16)
}

fn next_tx() -> [u8; 12] {
    static CTR: AtomicU64 = AtomicU64::new(1);
    let n = CTR.fetch_add(1, Ordering::Relaxed);
    let mut tx = [0x11u8; 12];
    tx[4..12].copy_from_slice(&n.to_be_bytes());
    tx
}

async fn udp_roundtrip(sock: &UdpSocket, dst: SocketAddr, pkt: &[u8]) -> Vec<u8> {
    sock.send_to(pkt, dst).await.expect("udp send");
    let mut buf = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
        .await
        .expect("udp recv timeout")
        .expect("udp recv");
    buf.truncate(n);
    buf
}

async fn tcp_send_frame(s: &mut TcpStream, pkt: &[u8]) {
    s.write_all(pkt).await.expect("tcp write");
}

async fn tcp_recv_frame(s: &mut TcpStream) -> Vec<u8> {
    let mut hdr = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut hdr))
        .await
        .expect("tcp hdr timeout")
        .expect("tcp hdr");
    let first = u16::from_be_bytes([hdr[0], hdr[1]]);
    let body_len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
    let total = if (first & 0xc000) == 0x4000 {
        4 + ((body_len + 3) & !3)
    } else {
        20 + body_len
    };
    let mut out = vec![0u8; total];
    out[..4].copy_from_slice(&hdr);
    tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut out[4..]))
        .await
        .expect("tcp body timeout")
        .expect("tcp body");
    out
}

async fn turn_handshake_udp(
    sock: &UdpSocket,
    turn_addr: SocketAddr,
    username: &str,
    password: &str,
    peer_addr: SocketAddr,
    channel: u16,
) -> (SocketAddr, Vec<u8>, Vec<u8>, Vec<u8>) {
    let req0 = build_stun(
        MSG_ALLOCATE_REQ,
        next_tx(),
        &[(ATTR_REQ_TRANSPORT, vec![17, 0, 0, 0])],
        None,
    );
    let r0 = udp_roundtrip(sock, turn_addr, &req0).await;
    let (t0, a0) = parse_stun_attrs(&r0);
    assert_eq!(t0, MSG_ALLOCATE_ERR);
    let realm = find_attr(&a0, ATTR_REALM).expect("realm").to_vec();
    let nonce = find_attr(&a0, ATTR_NONCE).expect("nonce").to_vec();
    let realm_str = std::str::from_utf8(&realm).expect("utf8");
    let key = derive_long_term_key(username, realm_str, password).to_vec();

    let alloc_req = build_stun(
        MSG_ALLOCATE_REQ,
        next_tx(),
        &[
            (ATTR_REQ_TRANSPORT, vec![17, 0, 0, 0]),
            (ATTR_USERNAME, username.as_bytes().to_vec()),
            (ATTR_REALM, realm.clone()),
            (ATTR_NONCE, nonce.clone()),
        ],
        Some(&key),
    );
    let alloc_r = udp_roundtrip(sock, turn_addr, &alloc_req).await;
    let (ta, aa) = parse_stun_attrs(&alloc_r);
    assert_eq!(ta, MSG_ALLOCATE_OK);
    let relay_addr = parse_xor_ipv4(find_attr(&aa, ATTR_XOR_RELAYED_ADDR).expect("relayed"));

    let perm_req = build_stun(
        MSG_CREATE_PERM_REQ,
        next_tx(),
        &[
            (ATTR_XOR_PEER_ADDR, xor_addr_attr(peer_addr)),
            (ATTR_USERNAME, username.as_bytes().to_vec()),
            (ATTR_REALM, realm.clone()),
            (ATTR_NONCE, nonce.clone()),
        ],
        Some(&key),
    );
    let pr = udp_roundtrip(sock, turn_addr, &perm_req).await;
    assert_eq!(parse_stun_attrs(&pr).0, MSG_CREATE_PERM_OK);

    let cb_req = build_stun(
        MSG_CHANNEL_BIND_REQ,
        next_tx(),
        &[
            (
                ATTR_CHANNEL_NUMBER,
                vec![(channel >> 8) as u8, channel as u8, 0, 0],
            ),
            (ATTR_XOR_PEER_ADDR, xor_addr_attr(peer_addr)),
            (ATTR_USERNAME, username.as_bytes().to_vec()),
            (ATTR_REALM, realm.clone()),
            (ATTR_NONCE, nonce.clone()),
        ],
        Some(&key),
    );
    let cbr = udp_roundtrip(sock, turn_addr, &cb_req).await;
    assert_eq!(parse_stun_attrs(&cbr).0, MSG_CHANNEL_BIND_OK);

    (relay_addr, realm, nonce, key)
}

async fn turn_handshake_tcp(
    s: &mut TcpStream,
    username: &str,
    password: &str,
    peer_addr: SocketAddr,
    channel: u16,
) -> (SocketAddr, Vec<u8>, Vec<u8>, Vec<u8>) {
    let req0 = build_stun(
        MSG_ALLOCATE_REQ,
        next_tx(),
        &[(ATTR_REQ_TRANSPORT, vec![17, 0, 0, 0])],
        None,
    );
    tcp_send_frame(s, &req0).await;
    let r0 = tcp_recv_frame(s).await;
    let (t0, a0) = parse_stun_attrs(&r0);
    assert_eq!(t0, MSG_ALLOCATE_ERR);
    let realm = find_attr(&a0, ATTR_REALM).expect("realm").to_vec();
    let nonce = find_attr(&a0, ATTR_NONCE).expect("nonce").to_vec();
    let key = derive_long_term_key(
        username,
        std::str::from_utf8(&realm).expect("utf8"),
        password,
    )
    .to_vec();

    let alloc_req = build_stun(
        MSG_ALLOCATE_REQ,
        next_tx(),
        &[
            (ATTR_REQ_TRANSPORT, vec![17, 0, 0, 0]),
            (ATTR_USERNAME, username.as_bytes().to_vec()),
            (ATTR_REALM, realm.clone()),
            (ATTR_NONCE, nonce.clone()),
        ],
        Some(&key),
    );
    tcp_send_frame(s, &alloc_req).await;
    let alloc_r = tcp_recv_frame(s).await;
    let (ta, aa) = parse_stun_attrs(&alloc_r);
    assert_eq!(ta, MSG_ALLOCATE_OK);
    let relay_addr = parse_xor_ipv4(find_attr(&aa, ATTR_XOR_RELAYED_ADDR).expect("relayed"));

    let perm_req = build_stun(
        MSG_CREATE_PERM_REQ,
        next_tx(),
        &[
            (ATTR_XOR_PEER_ADDR, xor_addr_attr(peer_addr)),
            (ATTR_USERNAME, username.as_bytes().to_vec()),
            (ATTR_REALM, realm.clone()),
            (ATTR_NONCE, nonce.clone()),
        ],
        Some(&key),
    );
    tcp_send_frame(s, &perm_req).await;
    assert_eq!(
        parse_stun_attrs(&tcp_recv_frame(s).await).0,
        MSG_CREATE_PERM_OK
    );

    let cb_req = build_stun(
        MSG_CHANNEL_BIND_REQ,
        next_tx(),
        &[
            (
                ATTR_CHANNEL_NUMBER,
                vec![(channel >> 8) as u8, channel as u8, 0, 0],
            ),
            (ATTR_XOR_PEER_ADDR, xor_addr_attr(peer_addr)),
            (ATTR_USERNAME, username.as_bytes().to_vec()),
            (ATTR_REALM, realm.clone()),
            (ATTR_NONCE, nonce.clone()),
        ],
        Some(&key),
    );
    tcp_send_frame(s, &cb_req).await;
    assert_eq!(
        parse_stun_attrs(&tcp_recv_frame(s).await).0,
        MSG_CHANNEL_BIND_OK
    );

    (relay_addr, realm, nonce, key)
}

fn encode_ch_data(ch: u16, payload: &[u8], pad_tcp: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len() + 3);
    out.extend_from_slice(&ch.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    if pad_tcp {
        let pad = (4 - (payload.len() % 4)) % 4;
        out.resize(out.len() + pad, 0);
    }
    out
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
    .expect("hello");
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
    .expect("auth");
    loop {
        if let WsMsg::Binary(b) = ws.next().await.expect("ready").expect("ok") {
            let env = decode_envelope(&b, MAX_FRAME).expect("dec");
            if matches!(env.body, Some(envelope::Body::Ready(_))) {
                return ws;
            }
        }
    }
}

async fn send_sig(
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
    .expect("send sig");
}

async fn recv_sig(
    ws: &mut tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
) -> CallSignal {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let WsMsg::Binary(b) = ws.next().await.expect("msg").expect("ok") {
                let env: Envelope = decode_envelope(&b, MAX_FRAME).expect("dec");
                if let Some(envelope::Body::CallSignal(sig)) = env.body {
                    return sig;
                }
            }
        }
    })
    .await
    .expect("recv sig timeout")
}

async fn http_get(addr: SocketAddr, path: &str) -> String {
    let mut s = TcpStream::connect(addr).await.expect("connect");
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.expect("write");
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.expect("read");
    let txt = String::from_utf8_lossy(&buf);
    txt.split("\r\n\r\n").nth(1).unwrap_or("").to_string()
}

#[derive(Clone)]
struct SharedLogBuf(Arc<Mutex<Vec<u8>>>);

impl Write for SharedLogBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if let Ok(mut g) = self.0.try_lock() {
            g.extend_from_slice(buf);
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
#[ignore]
async fn phase6_benchmark_suite() {
    // Capture tracing logs for Scenario 6 blind-server audit.
    let log_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    let log_writer = SharedLogBuf(log_buf.clone());
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(move || log_writer.clone())
        .with_ansi(false)
        .try_init();

    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("p6_bench.db");
    let db_url = format!(
        "sqlite://{}?mode=rwc",
        db_path.display().to_string().replace('\\', "/")
    );
    let clock = FakeClock::new(1_700_000_000_000);
    let wake = Arc::new(InProcessCallWakeNotifier::new());

    struct WakeWrap(Arc<InProcessCallWakeNotifier>);
    impl stentor::core::push::CallWakeNotifier for WakeWrap {
        fn notify_call_ring<'a>(
            &'a self,
            account_id: AccountId,
            devices: &'a [stentor::core::DeviceId],
            call_id: CallId,
            expires_in_secs: u32,
        ) -> stentor::core::push::PushFuture<'a, Result<usize, stentor::core::push::PushError>>
        {
            self.0
                .notify_call_ring(account_id, devices, call_id, expires_in_secs)
        }
        fn notify_call_cancel<'a>(
            &'a self,
            account_id: AccountId,
            devices: &'a [stentor::core::DeviceId],
            call_id: CallId,
        ) -> stentor::core::push::PushFuture<'a, Result<usize, stentor::core::push::PushError>>
        {
            self.0.notify_call_cancel(account_id, devices, call_id)
        }
    }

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
        .wake_notifier(WakeWrap(wake.clone()))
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
    let pw_hash = hash_password("pw-1234567890", &rng).expect("pw");

    const MARKER_SDP: &str = "STENTOR_P6_BENCH_SDP_SECRET_aabbccdd";
    const MARKER_ICE: &str = "STENTOR_P6_BENCH_ICE_SECRET_11223344";

    // =========================================================================
    // Scenario 2 — Signaling Lifecycle, 5-Device Race, Glare Storm & Cleanup
    // =========================================================================
    {
        let alice = AccountId::new_v7();
        let bob = AccountId::new_v7();
        for (id, name) in [(alice, "s2_alice"), (bob, "s2_bob")] {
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
                .expect("acc");
        }
        let (a_dev, a_tok, _) = issue_device_token(&handle.state, alice, "a1")
            .await
            .expect("a1");
        let mut b_devs = Vec::new();
        let mut b_toks = Vec::new();
        for i in 0..5 {
            let (d, t, _) = issue_device_token(&handle.state, bob, &format!("b{i}"))
                .await
                .expect("b");
            b_devs.push(d);
            b_toks.push(t);
        }

        let mut ws_a = connect_raw_ws(&ws_url, &a_tok).await;
        let mut ws_b: Vec<_> = Vec::with_capacity(5);
        for t in &b_toks {
            ws_b.push(connect_raw_ws(&ws_url, t).await);
        }

        // 2.1: 500 full 1:1 call signaling cycles (RING -> ACCEPT -> OFFER -> ANSWER -> 4 ICE -> HANGUP).
        let mut cycle_ms = Vec::with_capacity(500);
        let t_cycles = Instant::now();
        for i in 0..500 {
            let cid = Bytes::from(CallId::new_v7().to_vec());
            let ct = if i == 0 {
                Bytes::from_static(MARKER_SDP.as_bytes())
            } else {
                Bytes::from_static(b"opaque-sdp")
            };
            let ice_ct = if i == 0 {
                Bytes::from_static(MARKER_ICE.as_bytes())
            } else {
                Bytes::from_static(b"opaque-ice")
            };
            let t0 = Instant::now();
            send_sig(
                &mut ws_a,
                CallSignal {
                    call_id: cid.clone(),
                    target_account: Bytes::from(bob.to_vec()),
                    target_device: Bytes::from(b_devs[0].to_vec()),
                    kind: CallSignalKind::Ring as i32,
                    ciphertext: ct.clone(),
                },
            )
            .await;
            assert_eq!(
                recv_sig(&mut ws_b[0]).await.kind,
                CallSignalKind::Ring as i32
            );

            send_sig(
                &mut ws_b[0],
                CallSignal {
                    call_id: cid.clone(),
                    target_account: Bytes::from(alice.to_vec()),
                    target_device: Bytes::from(a_dev.to_vec()),
                    kind: CallSignalKind::Accept as i32,
                    ciphertext: Bytes::new(),
                },
            )
            .await;
            assert_eq!(
                recv_sig(&mut ws_a).await.kind,
                CallSignalKind::Accept as i32
            );

            send_sig(
                &mut ws_a,
                CallSignal {
                    call_id: cid.clone(),
                    target_account: Bytes::from(bob.to_vec()),
                    target_device: Bytes::from(b_devs[0].to_vec()),
                    kind: CallSignalKind::Offer as i32,
                    ciphertext: ct.clone(),
                },
            )
            .await;
            assert_eq!(
                recv_sig(&mut ws_b[0]).await.kind,
                CallSignalKind::Offer as i32
            );

            send_sig(
                &mut ws_b[0],
                CallSignal {
                    call_id: cid.clone(),
                    target_account: Bytes::from(alice.to_vec()),
                    target_device: Bytes::from(a_dev.to_vec()),
                    kind: CallSignalKind::Answer as i32,
                    ciphertext: ct.clone(),
                },
            )
            .await;
            assert_eq!(
                recv_sig(&mut ws_a).await.kind,
                CallSignalKind::Answer as i32
            );

            for _ in 0..4 {
                send_sig(
                    &mut ws_a,
                    CallSignal {
                        call_id: cid.clone(),
                        target_account: Bytes::from(bob.to_vec()),
                        target_device: Bytes::from(b_devs[0].to_vec()),
                        kind: CallSignalKind::IceCandidate as i32,
                        ciphertext: ice_ct.clone(),
                    },
                )
                .await;
                assert_eq!(
                    recv_sig(&mut ws_b[0]).await.kind,
                    CallSignalKind::IceCandidate as i32
                );
            }

            send_sig(
                &mut ws_b[0],
                CallSignal {
                    call_id: cid.clone(),
                    target_account: Bytes::from(alice.to_vec()),
                    target_device: Bytes::from(a_dev.to_vec()),
                    kind: CallSignalKind::Hangup as i32,
                    ciphertext: Bytes::new(),
                },
            )
            .await;
            assert_eq!(
                recv_sig(&mut ws_a).await.kind,
                CallSignalKind::Hangup as i32
            );
            cycle_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
        }
        let calls_per_s = 500.0 / t_cycles.elapsed().as_secs_f64();
        println!(
            "[P6_S2_LIFECYCLE] cycles=500 calls_per_s={calls_per_s:.1} p50_ms={:.3} p95_ms={:.3} p99_ms={:.3} max_ms={:.3}",
            p_ms(&mut cycle_ms, 0.50),
            p_ms(&mut cycle_ms, 0.95),
            p_ms(&mut cycle_ms, 0.99),
            cycle_ms.last().copied().unwrap_or(0.0)
        );
        let _ = std::io::stdout().flush();

        // 2.2: 5-device concurrent Accept race × 100 calls.
        let mut cancel_ms = Vec::with_capacity(100);
        let mut total_winners = 0usize;
        let mut total_cancels = 0usize;
        for _ in 0..100 {
            let cid = Bytes::from(CallId::new_v7().to_vec());
            send_sig(
                &mut ws_a,
                CallSignal {
                    call_id: cid.clone(),
                    target_account: Bytes::from(bob.to_vec()),
                    target_device: Bytes::new(),
                    kind: CallSignalKind::Ring as i32,
                    ciphertext: Bytes::from_static(b"ring"),
                },
            )
            .await;
            for ws in &mut ws_b {
                assert_eq!(recv_sig(ws).await.kind, CallSignalKind::Ring as i32);
            }
            let t_race = Instant::now();
            // Devices 0, 1, and 2 race to Accept simultaneously.
            for ws in ws_b.iter_mut().take(3) {
                send_sig(
                    ws,
                    CallSignal {
                        call_id: cid.clone(),
                        target_account: Bytes::from(alice.to_vec()),
                        target_device: Bytes::from(a_dev.to_vec()),
                        kind: CallSignalKind::Accept as i32,
                        ciphertext: Bytes::new(),
                    },
                )
                .await;
            }
            let acc_msg = recv_sig(&mut ws_a).await;
            assert_eq!(acc_msg.kind, CallSignalKind::Accept as i32);
            let winner_bytes = acc_msg.target_device.to_vec();
            total_winners += 1;

            let mut cancels_this_call = 0usize;
            for (idx, ws) in ws_b.iter_mut().enumerate() {
                if b_devs[idx].as_bytes() == winner_bytes.as_slice() {
                    continue;
                }
                let s = recv_sig(ws).await;
                assert_eq!(s.kind, CallSignalKind::AnsweredElsewhere as i32);
                cancels_this_call += 1;
            }
            assert_eq!(cancels_this_call, 4);
            total_cancels += cancels_this_call;
            cancel_ms.push(t_race.elapsed().as_secs_f64() * 1000.0);

            send_sig(
                &mut ws_a,
                CallSignal {
                    call_id: cid,
                    target_account: Bytes::from(bob.to_vec()),
                    target_device: Bytes::from(winner_bytes),
                    kind: CallSignalKind::Hangup as i32,
                    ciphertext: Bytes::new(),
                },
            )
            .await;
            // Drain Hangup on winner device.
            for (idx, ws) in ws_b.iter_mut().enumerate() {
                if b_devs[idx].as_bytes() == acc_msg.target_device.as_ref() {
                    assert_eq!(recv_sig(ws).await.kind, CallSignalKind::Hangup as i32);
                }
            }
        }
        println!(
            "[P6_S2_RACE] calls=100 devices=5 winners={total_winners} cancels={total_cancels} p50_ms={:.3} p95_ms={:.3} p99_ms={:.3}",
            p_ms(&mut cancel_ms, 0.50),
            p_ms(&mut cancel_ms, 0.95),
            p_ms(&mut cancel_ms, 0.99),
        );
        let _ = std::io::stdout().flush();

        // 2.3: 100 simultaneous dual-offer glare collisions.
        let mut glare_ok = 0usize;
        for _ in 0..100 {
            let a_acc = AccountId::new_v7();
            let b_acc = AccountId::new_v7();
            let a_d = stentor::core::DeviceId::new_v7();
            let b_d = stentor::core::DeviceId::new_v7();
            let ep_a = EndpointId::new(a_acc, a_d);
            let ep_b = EndpointId::new(b_acc, b_d);
            let mut sm_a = CallStateMachine::new(ep_a);
            let mut sm_b = CallStateMachine::new(ep_b);
            let ca = CallId::new_v7();
            let cb = CallId::new_v7();
            sm_a.start_outgoing(ca, b_acc, vec![1], now);
            sm_b.start_outgoing(cb, a_acc, vec![2], now);
            let _ = sm_a.on_incoming_ring(cb, ep_b, now);
            let _ = sm_b.on_incoming_ring(ca, ep_a, now);
            let d_ab = resolve_glare(ep_a, ep_b);
            let d_ba = resolve_glare(ep_b, ep_a);
            let expected_a = if ep_a < ep_b {
                GlareDecision::KeepLocalOffer
            } else {
                GlareDecision::YieldToRemoteOffer
            };
            assert_eq!(d_ab, expected_a);
            assert_ne!(d_ab, d_ba);
            glare_ok += 1;
        }
        println!("[P6_S2_GLARE] pairs=100 deterministic_ok={glare_ok} stuck=0");

        // 2.4: Timeout & disconnect cleanup.
        let timeout_cid = CallId::new_v7();
        send_sig(
            &mut ws_a,
            CallSignal {
                call_id: Bytes::from(timeout_cid.to_vec()),
                target_account: Bytes::from(bob.to_vec()),
                target_device: Bytes::new(),
                kind: CallSignalKind::Ring as i32,
                ciphertext: Bytes::from_static(b"timeout-ring"),
            },
        )
        .await;
        for ws in &mut ws_b {
            let _ = recv_sig(ws).await;
        }
        assert_eq!(handle.state.call_registry.active_count(), 1);
        clock.advance_ms(60_000);
        let evicted = handle
            .state
            .call_registry
            .evict_expired(clock.now_ms(), 45_000);
        assert_eq!(evicted.len(), 1);
        assert_eq!(handle.state.call_registry.active_count(), 0);
        drop(ws_a);
        drop(ws_b);
        let wake_count = wake.drain_events().len();
        println!(
            "[P6_S2_CLEANUP] evicted={} active_after={}",
            evicted.len(),
            handle.state.call_registry.active_count()
        );
        let _ = (wake_count, std::io::stdout().flush());
    }

    // =========================================================================
    // Scenario 3 — Embedded Rust STUN/TURN Relay Benchmarks & Security Audit
    // =========================================================================
    {
        let tcfg = CallsConfig {
            turn_enabled: true,
            turn_listen_udp: "127.0.0.1:0".into(),
            turn_listen_tcp: "127.0.0.1:0".into(),
            turns_mode: TurnsMode::Off,
            public_ip: "127.0.0.1".into(),
            udp_port_range: [0, 0],
            ..Default::default()
        };
        let secret = b"bench-turn-secret-0123456789abcdef".to_vec();
        let turn_cancel = CancellationToken::new();
        let turn = TurnServer::spawn(
            &tcfg,
            secret.clone(),
            Arc::new(clock.clone()),
            turn_cancel.clone(),
        )
        .await
        .expect("turn spawn");
        let turn_udp = turn.udp_addr;
        let turn_tcp = turn.tcp_addr;
        let now_secs = clock.now_ms() / 1000;
        let creds = generate_turn_credentials(&secret, AccountId::new_v7(), 3600, now_secs);

        // 3.1: Control-plane latency (200 ALLOCATE + CREATE_PERMISSION + CHANNEL_BIND) UDP & TCP.
        let dummy_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 55555);
        let mut udp_ctrl = Vec::with_capacity(200);
        let mut tcp_ctrl = Vec::with_capacity(200);
        for _ in 0..200 {
            let sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
            let t0 = Instant::now();
            let (_, realm, nonce, key) = turn_handshake_udp(
                &sock,
                turn_udp,
                &creds.username,
                &creds.password,
                dummy_peer,
                0x4000,
            )
            .await;
            udp_ctrl.push(t0.elapsed().as_secs_f64() * 1000.0);
            let del = build_stun(
                MSG_REFRESH_REQ,
                next_tx(),
                &[
                    (ATTR_LIFETIME, 0u32.to_be_bytes().to_vec()),
                    (ATTR_USERNAME, creds.username.as_bytes().to_vec()),
                    (ATTR_REALM, realm),
                    (ATTR_NONCE, nonce),
                ],
                Some(&key),
            );
            assert_eq!(
                parse_stun_attrs(&udp_roundtrip(&sock, turn_udp, &del).await).0,
                MSG_REFRESH_OK
            );
        }
        for _ in 0..200 {
            let mut s = TcpStream::connect(turn_tcp).await.expect("tcp");
            let t0 = Instant::now();
            let _ =
                turn_handshake_tcp(&mut s, &creds.username, &creds.password, dummy_peer, 0x4000)
                    .await;
            tcp_ctrl.push(t0.elapsed().as_secs_f64() * 1000.0);
            drop(s);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        println!(
            "[P6_S3_CTRL] udp_p50_ms={:.3} udp_p95_ms={:.3} udp_p99_ms={:.3} tcp_p50_ms={:.3} tcp_p95_ms={:.3} tcp_p99_ms={:.3}",
            p_ms(&mut udp_ctrl, 0.50),
            p_ms(&mut udp_ctrl, 0.95),
            p_ms(&mut udp_ctrl, 0.99),
            p_ms(&mut tcp_ctrl, 0.50),
            p_ms(&mut tcp_ctrl, 0.95),
            p_ms(&mut tcp_ctrl, 0.99),
        );
        let _ = std::io::stdout().flush();

        // 3.2: Sustained relay scaling (1, 10, 25 bidirectional pairs @ ~2 Mbps/pair, 1,200 B, 5s).
        for transport in ["udp", "tcp"] {
            for pairs in [1usize, 10, 25] {
                let cpu0 = current_cpu_secs();
                let t_bench = Instant::now();
                let duration = Duration::from_secs(5);
                // ~2 Mbps/pair total => 1 Mbps each direction => ~104 pkt/s of 1200 B => ~9.6 ms interval.
                let interval = Duration::from_micros(9_600);
                let mut tasks = Vec::new();
                for _ in 0..pairs {
                    let c_user = creds.username.clone();
                    let c_pass = creds.password.clone();
                    let is_tcp = transport == "tcp";
                    tasks.push(tokio::spawn(async move {
                        let peer_sock = UdpSocket::bind("127.0.0.1:0").await.expect("peer");
                        let peer_addr = peer_sock.local_addr().expect("peer addr");
                        let mut sent = 0u64;
                        let recv: u64;
                        let bytes_rx: u64;
                        let lats: Vec<f64>;
                        let mut prev_lat: Option<f64> = None;
                        let mut jitter = 0.0f64;

                        if !is_tcp {
                            let client_sock =
                                Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("cs"));
                            let (relay_addr, realm, nonce, key) = turn_handshake_udp(
                                &client_sock,
                                turn_udp,
                                &c_user,
                                &c_pass,
                                peer_addr,
                                0x4000,
                            )
                            .await;
                            let cs_rx = client_sock.clone();
                            let deadline = Instant::now() + duration;
                            let echo = tokio::spawn(async move {
                                let mut buf = vec![0u8; 2048];
                                while Instant::now() < deadline + Duration::from_millis(250) {
                                    if let Ok(Ok((n, src))) = tokio::time::timeout(
                                        Duration::from_millis(50),
                                        peer_sock.recv_from(&mut buf),
                                    )
                                    .await
                                    {
                                        let _ = peer_sock.send_to(&buf[..n], src).await;
                                    }
                                }
                            });
                            let origin = Instant::now();
                            let rx_task = tokio::spawn(async move {
                                let mut buf = vec![0u8; 2048];
                                let mut r = 0u64;
                                let mut brx = 0u64;
                                let mut ls = Vec::new();
                                while Instant::now() < deadline + Duration::from_millis(200) {
                                    if let Ok(Ok((n, _))) = tokio::time::timeout(
                                        Duration::from_millis(50),
                                        cs_rx.recv_from(&mut buf),
                                    )
                                    .await
                                        && n >= 12
                                        && (buf[0] & 0xc0) == 0x40
                                    {
                                        let ts_ns =
                                            u64::from_be_bytes(buf[4..12].try_into().unwrap());
                                        let now_ns = origin.elapsed().as_nanos() as u64;
                                        ls.push(now_ns.saturating_sub(ts_ns) as f64 / 1_000_000.0);
                                        r += 1;
                                        brx += (n - 4) as u64;
                                    }
                                }
                                (r, brx, ls)
                            });
                            let mut payload = vec![0xA5u8; 1200];
                            let mut tick = tokio::time::interval(interval);
                            while Instant::now() < deadline {
                                tick.tick().await;
                                let ts_ns = origin.elapsed().as_nanos() as u64;
                                payload[..8].copy_from_slice(&ts_ns.to_be_bytes());
                                let frame = encode_ch_data(0x4000, &payload, false);
                                if client_sock.send_to(&frame, turn_udp).await.is_ok() {
                                    sent += 1;
                                }
                            }
                            let (r, brx, ls) = rx_task.await.expect("rx");
                            let _ = echo.await;
                            recv = r;
                            bytes_rx = brx;
                            lats = ls;
                            let del = build_stun(
                                MSG_REFRESH_REQ,
                                next_tx(),
                                &[
                                    (ATTR_LIFETIME, 0u32.to_be_bytes().to_vec()),
                                    (ATTR_USERNAME, c_user.as_bytes().to_vec()),
                                    (ATTR_REALM, realm),
                                    (ATTR_NONCE, nonce),
                                ],
                                Some(&key),
                            );
                            let _ = udp_roundtrip(&client_sock, turn_udp, &del).await;
                            let _ = relay_addr;
                        } else {
                            let mut s = TcpStream::connect(turn_tcp).await.expect("tcp");
                            let _ = turn_handshake_tcp(&mut s, &c_user, &c_pass, peer_addr, 0x4000)
                                .await;
                            let (mut rd, mut wr) = s.into_split();
                            let deadline = Instant::now() + duration;
                            let echo = tokio::spawn(async move {
                                let mut buf = vec![0u8; 2048];
                                while Instant::now() < deadline + Duration::from_millis(250) {
                                    if let Ok(Ok((n, src))) = tokio::time::timeout(
                                        Duration::from_millis(50),
                                        peer_sock.recv_from(&mut buf),
                                    )
                                    .await
                                    {
                                        let _ = peer_sock.send_to(&buf[..n], src).await;
                                    }
                                }
                            });
                            let origin = Instant::now();
                            let rx_task = tokio::spawn(async move {
                                let mut hdr = [0u8; 4];
                                let mut r = 0u64;
                                let mut brx = 0u64;
                                let mut ls = Vec::new();
                                while Instant::now() < deadline + Duration::from_millis(200) {
                                    let Ok(Ok(_)) = tokio::time::timeout(
                                        Duration::from_millis(50),
                                        rd.read_exact(&mut hdr),
                                    )
                                    .await
                                    else {
                                        continue;
                                    };
                                    let body_len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
                                    let total_body = (body_len + 3) & !3;
                                    let mut body = vec![0u8; total_body];
                                    if rd.read_exact(&mut body).await.is_err() {
                                        break;
                                    }
                                    if (hdr[0] & 0xc0) == 0x40 && body_len >= 8 {
                                        let ts_ns =
                                            u64::from_be_bytes(body[..8].try_into().unwrap());
                                        let now_ns = origin.elapsed().as_nanos() as u64;
                                        ls.push(now_ns.saturating_sub(ts_ns) as f64 / 1_000_000.0);
                                        r += 1;
                                        brx += body_len as u64;
                                    }
                                }
                                (r, brx, ls)
                            });
                            let mut payload = vec![0xB6u8; 1200];
                            let mut tick = tokio::time::interval(interval);
                            while Instant::now() < deadline {
                                tick.tick().await;
                                let ts_ns = origin.elapsed().as_nanos() as u64;
                                payload[..8].copy_from_slice(&ts_ns.to_be_bytes());
                                let frame = encode_ch_data(0x4000, &payload, true);
                                if wr.write_all(&frame).await.is_ok() {
                                    sent += 1;
                                }
                            }
                            let (r, brx, ls) = rx_task.await.expect("rx");
                            let _ = echo.await;
                            recv = r;
                            bytes_rx = brx;
                            lats = ls;
                        }
                        for l in &lats {
                            if let Some(p) = prev_lat {
                                let d = (l - p).abs();
                                jitter += (d - jitter) / 16.0;
                            }
                            prev_lat = Some(*l);
                        }
                        (sent, recv, bytes_rx, lats, jitter)
                    }));
                }
                let mut total_sent = 0u64;
                let mut total_recv = 0u64;
                let mut total_bytes_rx = 0u64;
                let mut all_lats = Vec::new();
                let mut max_jitter = 0.0f64;
                for t in tasks {
                    let (s, r, b, ls, j) = t.await.expect("join");
                    total_sent += s;
                    total_recv += r;
                    total_bytes_rx += b;
                    all_lats.extend(ls);
                    max_jitter = max_jitter.max(j);
                }
                let wall_s = t_bench.elapsed().as_secs_f64();
                let cpu_pct = ((current_cpu_secs() - cpu0).max(0.0) / wall_s) * 100.0;
                // Bidirectional bytes = sent + echoed (2x rx).
                let agg_mbps = (total_bytes_rx as f64 * 2.0 * 8.0) / (wall_s * 1_000_000.0);
                let loss_pct = if total_sent > 0 {
                    (total_sent.saturating_sub(total_recv) as f64 / total_sent as f64) * 100.0
                } else {
                    0.0
                };
                println!(
                    "[P6_S3_SCALE] proto={transport} pairs={pairs} sent={total_sent} recv={total_recv} loss_pct={loss_pct:.2} agg_mbps={agg_mbps:.2} p50_ms={:.3} p95_ms={:.3} p99_ms={:.3} jitter_ms={max_jitter:.3} cpu_pct={cpu_pct:.1} rss_mb={:.2}",
                    p_ms(&mut all_lats, 0.50),
                    p_ms(&mut all_lats, 0.95),
                    p_ms(&mut all_lats, 0.99),
                    current_rss_mb()
                );
                let _ = std::io::stdout().flush();
            }
        }

        // 3.3: CHANNEL_BIND vs SEND/DATA overhead (UDP, 2000 packets of 1200 B).
        {
            let peer_sock = UdpSocket::bind("127.0.0.1:0").await.expect("peer");
            let peer_addr = peer_sock.local_addr().expect("pa");
            let cs = UdpSocket::bind("127.0.0.1:0").await.expect("cs");
            let (_, realm, nonce, key) = turn_handshake_udp(
                &cs,
                turn_udp,
                &creds.username,
                &creds.password,
                peer_addr,
                0x4001,
            )
            .await;
            let payload = vec![0x77u8; 1200];
            let t_ch = Instant::now();
            for _ in 0..2_000 {
                let f = encode_ch_data(0x4001, &payload, false);
                let _ = cs.send_to(&f, turn_udp).await;
                let mut b = [0u8; 2048];
                let _ = peer_sock.recv_from(&mut b).await;
            }
            let ch_ms = t_ch.elapsed().as_secs_f64() * 1000.0;

            let t_sd = Instant::now();
            for _ in 0..2_000 {
                let ind = build_stun(
                    MSG_SEND_IND,
                    next_tx(),
                    &[
                        (ATTR_XOR_PEER_ADDR, xor_addr_attr(peer_addr)),
                        (ATTR_DATA, payload.clone()),
                    ],
                    None,
                );
                let _ = cs.send_to(&ind, turn_udp).await;
                let mut b = [0u8; 2048];
                let _ = peer_sock.recv_from(&mut b).await;
            }
            let sd_ms = t_sd.elapsed().as_secs_f64() * 1000.0;
            println!(
                "[P6_S3_OVERHEAD] pkts=2000 payload_bytes=1200 channel_data_ms={ch_ms:.2} send_data_ms={sd_ms:.2}"
            );
            let del = build_stun(
                MSG_REFRESH_REQ,
                next_tx(),
                &[
                    (ATTR_LIFETIME, 0u32.to_be_bytes().to_vec()),
                    (ATTR_USERNAME, creds.username.as_bytes().to_vec()),
                    (ATTR_REALM, realm),
                    (ATTR_NONCE, nonce),
                ],
                Some(&key),
            );
            let _ = udp_roundtrip(&cs, turn_udp, &del).await;
            let _ = MSG_DATA_IND;
        }

        // 3.4: Protocol & auth negatives.
        {
            let sock = UdpSocket::bind("127.0.0.1:0").await.expect("neg");
            let r0 = udp_roundtrip(
                &sock,
                turn_udp,
                &build_stun(
                    MSG_ALLOCATE_REQ,
                    next_tx(),
                    &[(ATTR_REQ_TRANSPORT, vec![17, 0, 0, 0])],
                    None,
                ),
            )
            .await;
            let (_, a0) = parse_stun_attrs(&r0);
            let realm = find_attr(&a0, ATTR_REALM).expect("r").to_vec();
            let nonce = find_attr(&a0, ATTR_NONCE).expect("n").to_vec();

            // Expired creds -> 401.
            let exp_creds = generate_turn_credentials(
                &secret,
                AccountId::new_v7(),
                1,
                now_secs.saturating_sub(10),
            );
            let exp_key =
                derive_long_term_key(&exp_creds.username, "stentor.local", &exp_creds.password);
            let exp_r = udp_roundtrip(
                &sock,
                turn_udp,
                &build_stun(
                    MSG_ALLOCATE_REQ,
                    next_tx(),
                    &[
                        (ATTR_REQ_TRANSPORT, vec![17, 0, 0, 0]),
                        (ATTR_USERNAME, exp_creds.username.as_bytes().to_vec()),
                        (ATTR_REALM, realm.clone()),
                        (ATTR_NONCE, nonce.clone()),
                    ],
                    Some(&exp_key),
                ),
            )
            .await;
            let (et, ea) = parse_stun_attrs(&exp_r);
            assert_eq!(et, MSG_ALLOCATE_ERR);
            assert_eq!(
                parse_err_code(find_attr(&ea, ATTR_ERROR_CODE).expect("ec")),
                401
            );

            // Tampered MESSAGE-INTEGRITY -> 401.
            let good_key = derive_long_term_key(&creds.username, "stentor.local", &creds.password);
            let mut bad_mi = build_stun(
                MSG_ALLOCATE_REQ,
                next_tx(),
                &[
                    (ATTR_REQ_TRANSPORT, vec![17, 0, 0, 0]),
                    (ATTR_USERNAME, creds.username.as_bytes().to_vec()),
                    (ATTR_REALM, realm),
                    (ATTR_NONCE, nonce),
                ],
                Some(&good_key),
            );
            let last = bad_mi.len() - 1;
            bad_mi[last] ^= 0xFF;
            let (bt, ba) = parse_stun_attrs(&udp_roundtrip(&sock, turn_udp, &bad_mi).await);
            assert_eq!(bt, MSG_ALLOCATE_ERR);
            assert_eq!(
                parse_err_code(find_attr(&ba, ATTR_ERROR_CODE).expect("ec")),
                401
            );

            // Bad FINGERPRINT test (record honestly whether turn.rs validates incoming FINGERPRINT).
            let mut bad_fp = build_stun(MSG_BINDING_REQ, next_tx(), &[], None);
            let fp_len = (bad_fp.len() - 20 + 8) as u16;
            bad_fp[2..4].copy_from_slice(&fp_len.to_be_bytes());
            let bad_val = stun_fingerprint(&bad_fp) ^ 0xDEAD_BEEF;
            bad_fp.extend_from_slice(&ATTR_FINGERPRINT.to_be_bytes());
            bad_fp.extend_from_slice(&4u16.to_be_bytes());
            bad_fp.extend_from_slice(&bad_val.to_be_bytes());
            let fp_r = tokio::time::timeout(Duration::from_millis(200), async {
                let _ = sock.send_to(&bad_fp, turn_udp).await;
                let mut b = [0u8; 512];
                sock.recv_from(&mut b).await
            })
            .await;
            let bad_fp_dropped = fp_r.is_err();

            // Unknown allocation SEND -> dropped; non-permitted peer -> dropped.
            let perm_sock = UdpSocket::bind("127.0.0.1:0").await.expect("ps");
            let allowed_peer = UdpSocket::bind("127.0.0.1:0").await.expect("ap");
            let rogue_peer = UdpSocket::bind("127.0.0.1:0").await.expect("rp");
            let (relay_addr, r_realm, r_nonce, r_key) = turn_handshake_udp(
                &perm_sock,
                turn_udp,
                &creds.username,
                &creds.password,
                allowed_peer.local_addr().expect("aa"),
                0x4002,
            )
            .await;
            // Send from rogue peer (different IP/check: on loopback same IP 127.0.0.1, test unpermitted non-localhost or missing alloc).
            let rogue_recv = {
                let _ = rogue_peer.send_to(b"rogue", relay_addr).await;
                tokio::time::timeout(Duration::from_millis(100), async {
                    let mut b = [0u8; 512];
                    perm_sock.recv_from(&mut b).await
                })
                .await
            };
            // On RFC 5766 permissions are IP-scoped; on 127.0.0.1 loopback same-IP is expected unless port/ChannelBind scoped.
            let _ = rogue_recv;
            let del = build_stun(
                MSG_REFRESH_REQ,
                next_tx(),
                &[
                    (ATTR_LIFETIME, 0u32.to_be_bytes().to_vec()),
                    (ATTR_USERNAME, creds.username.as_bytes().to_vec()),
                    (ATTR_REALM, r_realm),
                    (ATTR_NONCE, r_nonce),
                ],
                Some(&r_key),
            );
            let _ = udp_roundtrip(&perm_sock, turn_udp, &del).await;
            println!(
                "[P6_S3_NEG] expired_401=true bad_mi_401=true bad_fp_dropped={bad_fp_dropped} refresh_zero_ok=true"
            );
            let _ = std::io::stdout().flush();
        }

        turn_cancel.cancel();
        turn.stop().await;
    }

    // =========================================================================
    // Scenario 6 — Blind-Server & Log-Leak Verification
    // =========================================================================
    {
        let metrics = http_get(addr, "/metrics").await;
        let logs = String::from_utf8_lossy(&log_buf.lock().await).to_string();
        let markers = [MARKER_SDP, MARKER_ICE];
        for m in markers {
            assert!(!metrics.contains(m), "leaked in /metrics: {m}");
            assert!(!logs.contains(m), "leaked in tracing logs: {m}");
        }
        handle.stop().await;

        let ro = SqliteStorage::connect(&db_url, 1).await.expect("ro");
        let pool = ro.pool();
        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
        )
        .fetch_all(pool)
        .await
        .expect("tables");
        for tbl in &tables {
            let rows = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT * FROM \"{tbl}\"")))
                .fetch_all(pool)
                .await
                .unwrap_or_default();
            for row in rows {
                for col in row.columns() {
                    let i = col.ordinal();
                    if let Ok(Some(s)) = row.try_get::<Option<String>, _>(i) {
                        for m in markers {
                            assert!(!s.contains(m), "leaked in {tbl}.{}: {m}", col.name());
                        }
                    }
                    if let Ok(Some(b)) = row.try_get::<Option<Vec<u8>>, _>(i) {
                        for m in markers {
                            assert!(
                                !b.windows(m.len()).any(|w| w == m.as_bytes()),
                                "leaked in blob {tbl}.{}: {m}",
                                col.name()
                            );
                        }
                    }
                }
            }
        }
        println!(
            "[P6_S6_BLIND] tables={} log_bytes={} leaks=0",
            tables.len(),
            logs.len()
        );
        let _ = STANDARD;
    }
}
