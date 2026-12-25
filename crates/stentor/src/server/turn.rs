//! Embedded STUN/TURN server (RFC 5389/8489 & RFC 5766/8656) and ephemeral REST credentials.
//!
//! Uses only audited crates already in `Cargo.lock` per ADR-0005:
//! - `hmac` + `sha1` for `draft-uberti-behave-turn-rest-00` credentials & `MESSAGE-INTEGRITY`
//! - `md-5` for RFC 5389/5766 long-term credential key `MD5(username:realm:password)`
//! - `crc32fast` for STUN `FINGERPRINT` (`CRC-32 ^ 0x5354554e`)
//! - `subtle::ConstantTimeEq` for all MAC/credential/nonce comparisons
//! - `zeroize` for password/key material

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use dashmap::DashMap;
use hmac::{Hmac, KeyInit, Mac};
use md5::{Digest as _, Md5};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use stentor_core::{AccountId, Clock, config::CallsConfig};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

use crate::server::ServerError;

type HmacSha1 = Hmac<Sha1>;

const STUN_HEADER_LEN: usize = 20;
const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const FINGERPRINT_XOR: u32 = 0x5354_554e;
const MAX_STUN_FRAME_BYTES: usize = 65_535;
const DEFAULT_ALLOC_LIFETIME_SECS: u32 = 600;
const MAX_ALLOC_LIFETIME_SECS: u32 = 3_600;
const PERMISSION_TTL_MS: u64 = 300_000;
const CHANNEL_TTL_MS: u64 = 600_000;
const NONCE_TTL_SECS: u64 = 3_600;
const TCP_OUTBOUND_QUEUE: usize = 256;

// STUN / TURN message types.
const MSG_BINDING_REQUEST: u16 = 0x0001;
const MSG_BINDING_RESPONSE: u16 = 0x0101;
const MSG_ALLOCATE_REQUEST: u16 = 0x0003;
const MSG_ALLOCATE_RESPONSE: u16 = 0x0103;
const MSG_ALLOCATE_ERROR: u16 = 0x0113;
const MSG_REFRESH_REQUEST: u16 = 0x0004;
const MSG_REFRESH_RESPONSE: u16 = 0x0104;
const MSG_REFRESH_ERROR: u16 = 0x0114;
const MSG_SEND_INDICATION: u16 = 0x0016;
const MSG_DATA_INDICATION: u16 = 0x0017;
const MSG_CREATE_PERMISSION_REQUEST: u16 = 0x0008;
const MSG_CREATE_PERMISSION_RESPONSE: u16 = 0x0108;
const MSG_CREATE_PERMISSION_ERROR: u16 = 0x0118;
const MSG_CHANNEL_BIND_REQUEST: u16 = 0x0009;
const MSG_CHANNEL_BIND_RESPONSE: u16 = 0x0109;
const MSG_CHANNEL_BIND_ERROR: u16 = 0x0119;

// STUN / TURN attribute types.
const ATTR_USERNAME: u16 = 0x0006;
const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
const ATTR_ERROR_CODE: u16 = 0x0009;
const ATTR_CHANNEL_NUMBER: u16 = 0x000c;
const ATTR_LIFETIME: u16 = 0x000d;
const ATTR_XOR_PEER_ADDRESS: u16 = 0x0012;
const ATTR_DATA: u16 = 0x0013;
const ATTR_REALM: u16 = 0x0014;
const ATTR_NONCE: u16 = 0x0015;
const ATTR_XOR_RELAYED_ADDRESS: u16 = 0x0016;
const ATTR_REQUESTED_TRANSPORT: u16 = 0x0019;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const ATTR_SOFTWARE: u16 = 0x8022;
const ATTR_FINGERPRINT: u16 = 0x8028;

const TRANSPORT_UDP: u8 = 17;
const SOFTWARE_NAME: &[u8] = b"stentor-turn/0.1";

/// Ephemeral TURN credential bundle (`draft-uberti-behave-turn-rest-00`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnCredentials {
    /// Time-limited username formatted as `{expires_at_secs}:{account_id}`.
    pub username: String,
    /// Base64-encoded `HMAC-SHA1(secret, username)`.
    pub password: String,
    /// Credential lifetime in seconds.
    pub ttl_secs: u64,
    /// Unix timestamp (seconds) when this credential expires.
    pub expires_at_secs: u64,
}

impl std::fmt::Debug for TurnCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TurnCredentials")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("ttl_secs", &self.ttl_secs)
            .field("expires_at_secs", &self.expires_at_secs)
            .finish()
    }
}

/// Compute `HMAC-SHA1(key, data)` using audited `hmac` + `sha1` crates.
#[must_use]
pub fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    // HMAC accepts keys of any length; this cannot fail for HmacSha1.
    let mut mac = match HmacSha1::new_from_slice(key) {
        Ok(m) => m,
        Err(_) => return [0u8; 20],
    };
    mac.update(data);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 20];
    out.copy_from_slice(&result);
    out
}

/// Compute RFC 5389 STUN `FINGERPRINT` (`CRC-32 ^ 0x5354554e`).
#[must_use]
pub fn stun_fingerprint(msg_without_fingerprint: &[u8]) -> u32 {
    crc32fast::hash(msg_without_fingerprint) ^ FINGERPRINT_XOR
}

/// Derive RFC 5389/5766 long-term credential key `MD5(username ":" realm ":" password)`.
#[must_use]
pub fn derive_long_term_key(username: &str, realm: &str, password: &str) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(username.as_bytes());
    hasher.update(b":");
    hasher.update(realm.as_bytes());
    hasher.update(b":");
    hasher.update(password.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest);
    out
}

/// Mint an ephemeral `draft-uberti-behave-turn-rest-00` credential pair.
#[must_use]
pub fn generate_turn_credentials(
    secret: &[u8],
    account_id: AccountId,
    ttl_secs: u64,
    now_secs: u64,
) -> TurnCredentials {
    let expires_at_secs = now_secs.saturating_add(ttl_secs);
    let username = format!("{expires_at_secs}:{account_id}");
    let mac = hmac_sha1(secret, username.as_bytes());
    let password = BASE64.encode(mac);
    TurnCredentials {
        username,
        password,
        ttl_secs,
        expires_at_secs,
    }
}

/// Verify an ephemeral TURN credential's expiry and HMAC-SHA1 password in constant time.
#[must_use]
pub fn verify_turn_credential(
    secret: &[u8],
    username: &str,
    password: &str,
    now_secs: u64,
) -> bool {
    let Some(expected) = derive_turn_password(secret, username, now_secs) else {
        return false;
    };
    let a = password.as_bytes();
    let b = expected.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

fn derive_turn_password(secret: &[u8], username: &str, now_secs: u64) -> Option<Zeroizing<String>> {
    let (exp_str, account_part) = username.split_once(':')?;
    if account_part.is_empty() {
        return None;
    }
    let expires_at_secs: u64 = exp_str.parse().ok()?;
    if expires_at_secs <= now_secs {
        return None;
    }
    let mac = hmac_sha1(secret, username.as_bytes());
    Some(Zeroizing::new(BASE64.encode(mac)))
}

fn generate_nonce(secret: &[u8], now_secs: u64) -> String {
    let tag_input = format!("stentor-turn-nonce:{now_secs}");
    let mac = hmac_sha1(secret, tag_input.as_bytes());
    format!("{now_secs:016x}{}", hex::encode(&mac[..8]))
}

fn verify_nonce(secret: &[u8], nonce: &str, now_secs: u64) -> bool {
    if nonce.len() != 32 {
        return false;
    }
    let (ts_hex, _) = nonce.split_at(16);
    let Ok(ts) = u64::from_str_radix(ts_hex, 16) else {
        return false;
    };
    if now_secs.abs_diff(ts) > NONCE_TTL_SECS {
        return false;
    }
    let expected = generate_nonce(secret, ts);
    bool::from(nonce.as_bytes().ct_eq(expected.as_bytes()))
}

/// Running embedded STUN/TURN server handle.
pub struct TurnHandle {
    /// Bound UDP listener address.
    pub udp_addr: SocketAddr,
    /// Bound TCP listener address.
    pub tcp_addr: SocketAddr,
    shutdown: CancellationToken,
    tasks: Vec<JoinHandle<()>>,
}

impl TurnHandle {
    /// Stop all TURN listeners and active relay allocations cleanly.
    pub async fn stop(self) {
        self.shutdown.cancel();
        for task in self.tasks {
            let _ = task.await;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ClientKey {
    Udp(SocketAddr),
    Tcp(SocketAddr),
}

#[derive(Clone)]
enum ClientReplySink {
    Udp {
        sock: Arc<UdpSocket>,
        addr: SocketAddr,
    },
    Tcp {
        tx: mpsc::Sender<Vec<u8>>,
    },
}

impl ClientReplySink {
    async fn send(&self, bytes: Vec<u8>) {
        match self {
            Self::Udp { sock, addr } => {
                let _ = sock.send_to(&bytes, *addr).await;
            }
            Self::Tcp { tx } => {
                let _ = tx.try_send(bytes);
            }
        }
    }
}

struct AllocationRateLimiter {
    window_start_ms: AtomicU64,
    bytes_in_window: AtomicU64,
    packets_in_window: AtomicU64,
    max_bytes_per_sec: u64,
    max_pps: u64,
}

impl AllocationRateLimiter {
    fn new(now_ms: u64, max_bytes_per_sec: u64, max_pps: u64) -> Self {
        Self {
            window_start_ms: AtomicU64::new(now_ms),
            bytes_in_window: AtomicU64::new(0),
            packets_in_window: AtomicU64::new(0),
            max_bytes_per_sec,
            max_pps,
        }
    }

    fn allow(&self, now_ms: u64, payload_len: u64) -> bool {
        if self.max_bytes_per_sec == 0 && self.max_pps == 0 {
            return true;
        }
        let start = self.window_start_ms.load(Ordering::Relaxed);
        if now_ms.saturating_sub(start) >= 1_000
            && self
                .window_start_ms
                .compare_exchange(start, now_ms, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            self.bytes_in_window.store(0, Ordering::Relaxed);
            self.packets_in_window.store(0, Ordering::Relaxed);
        }
        if self.max_pps > 0
            && self.packets_in_window.fetch_add(1, Ordering::Relaxed) >= self.max_pps
        {
            return false;
        }
        if self.max_bytes_per_sec > 0 {
            let prev = self
                .bytes_in_window
                .fetch_add(payload_len, Ordering::Relaxed);
            if prev.saturating_add(payload_len) > self.max_bytes_per_sec {
                return false;
            }
        }
        true
    }
}

pub(crate) fn is_forbidden_peer_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || a == 0
                || (a == 100 && (b & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_peer_ip(IpAddr::V4(mapped));
            }
            let first = v6.segments()[0];
            let is_ula = (first & 0xfe00) == 0xfc00;
            let is_link_local = (first & 0xffc0) == 0xfe80;
            v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || is_ula || is_link_local
        }
    }
}

fn allow_private_peers(cfg: &CallsConfig, public_ip: Option<IpAddr>) -> bool {
    cfg.turn_allow_private_peers || public_ip.is_some_and(|ip| ip.is_loopback())
}

fn extract_account_key(username: &str) -> String {
    username
        .split_once(':')
        .map_or(username, |(_, acc)| acc)
        .to_string()
}

/// Bidirectional TURN channel binding table that keeps inverse mappings consistent
/// and prevents stale entries from accumulating on rebind.
#[derive(Default)]
struct ChannelTable {
    by_channel: HashMap<u16, (SocketAddr, u64)>,
    by_peer: HashMap<SocketAddr, u16>,
}

impl ChannelTable {
    fn bind(&mut self, channel: u16, peer_addr: SocketAddr, expires_at_ms: u64) {
        if let Some((old_peer, _)) = self.by_channel.insert(channel, (peer_addr, expires_at_ms))
            && old_peer != peer_addr
        {
            self.by_peer.remove(&old_peer);
        }
        if let Some(old_channel) = self.by_peer.insert(peer_addr, channel)
            && old_channel != channel
        {
            self.by_channel.remove(&old_channel);
        }
    }

    fn active_peer_for_channel(&self, channel: u16, now_ms: u64) -> Option<SocketAddr> {
        self.by_channel
            .get(&channel)
            .and_then(|(addr, exp)| (*exp > now_ms).then_some(*addr))
    }

    fn active_channel_for_peer(&self, peer_addr: &SocketAddr, now_ms: u64) -> Option<u16> {
        let &ch = self.by_peer.get(peer_addr)?;
        let (addr, exp) = self.by_channel.get(&ch)?;
        (*addr == *peer_addr && *exp > now_ms).then_some(ch)
    }
}

struct Allocation {
    owner_username: String,
    owner_account: String,
    client_ip: IpAddr,
    relay_sock: Arc<UdpSocket>,
    expires_at_ms: AtomicU64,
    permissions: Arc<RwLock<HashMap<IpAddr, u64>>>,
    channels: Arc<RwLock<ChannelTable>>,
    limiter: Arc<AllocationRateLimiter>,
    cancel: CancellationToken,
    relay_task: JoinHandle<()>,
}

impl Allocation {
    fn abort(&self) {
        self.cancel.cancel();
        self.relay_task.abort();
    }
}

impl Drop for Allocation {
    fn drop(&mut self) {
        self.abort();
    }
}

struct TurnState {
    secret: Zeroizing<Vec<u8>>,
    realm: String,
    public_ip: Option<IpAddr>,
    port_range: [u16; 2],
    max_allocations: usize,
    max_allocations_per_account: usize,
    max_allocations_per_ip: usize,
    max_bytes_per_sec: u64,
    max_pps: u64,
    allow_private_peers: bool,
    next_port_hint: AtomicUsize,
    clock: Arc<dyn Clock>,
    allocations: DashMap<ClientKey, Arc<Allocation>>,
}

impl TurnState {
    fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    fn now_secs(&self) -> u64 {
        self.now_ms() / 1_000
    }

    fn advertised_relay_addr(&self, local_relay_addr: SocketAddr) -> SocketAddr {
        let ip = match self.public_ip {
            Some(pub_ip) if pub_ip.is_ipv4() == local_relay_addr.is_ipv4() => {
                if pub_ip.is_unspecified() {
                    local_relay_addr.ip()
                } else {
                    pub_ip
                }
            }
            _ => local_relay_addr.ip(),
        };
        SocketAddr::new(ip, local_relay_addr.port())
    }

    async fn bind_relay_socket(&self, family_ipv6: bool) -> std::io::Result<UdpSocket> {
        let bind_ip = if family_ipv6 {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        };
        let [min_p, max_p] = self.port_range;
        if min_p == 0 && max_p == 0 {
            return UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await;
        }
        let span = usize::from(max_p.saturating_sub(min_p)).saturating_add(1);
        let attempts = span.min(64);
        let start = self.next_port_hint.fetch_add(1, Ordering::Relaxed) % span;
        for i in 0..attempts {
            let offset = (start + i) % span;
            let port = min_p.saturating_add(u16::try_from(offset).unwrap_or(0));
            if let Ok(sock) = UdpSocket::bind(SocketAddr::new(bind_ip, port)).await {
                return Ok(sock);
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AddrInUse,
            "no free UDP relay port available in configured range",
        ))
    }

    fn update_active_metric(&self) {
        metrics::gauge!("stentor_turn_allocations_active").set(self.allocations.len() as f64);
    }

    async fn cleanup_expired(&self) {
        let now_ms = self.now_ms();
        let candidates: Vec<(ClientKey, Arc<Allocation>)> = self
            .allocations
            .iter()
            .map(|entry| (*entry.key(), entry.value().clone()))
            .collect();
        for (key, alloc) in candidates {
            if alloc.expires_at_ms.load(Ordering::Relaxed) <= now_ms
                && let Some((_, removed)) = self.allocations.remove(&key)
            {
                removed.abort();
            }
        }
        self.update_active_metric();
    }

    fn shutdown_all(&self) {
        let keys: Vec<ClientKey> = self.allocations.iter().map(|e| *e.key()).collect();
        for key in keys {
            if let Some((_, alloc)) = self.allocations.remove(&key) {
                alloc.abort();
            }
        }
        self.update_active_metric();
    }
}

/// Embedded STUN/TURN server launcher.
pub struct TurnServer;

impl TurnServer {
    /// Bind UDP and TCP STUN/TURN listeners and spawn background loops.
    pub async fn spawn(
        cfg: &CallsConfig,
        secret: Vec<u8>,
        clock: Arc<dyn Clock>,
        shutdown: CancellationToken,
    ) -> Result<TurnHandle, ServerError> {
        let udp_sock = Arc::new(UdpSocket::bind(&cfg.turn_listen_udp).await?);
        let tcp_listener = TcpListener::bind(&cfg.turn_listen_tcp).await?;
        let udp_addr = udp_sock.local_addr()?;
        let tcp_addr = tcp_listener.local_addr()?;

        let public_ip = cfg.public_ip.parse::<IpAddr>().ok();
        let allow_priv = allow_private_peers(cfg, public_ip);
        let state = Arc::new(TurnState {
            secret: Zeroizing::new(secret),
            realm: cfg.realm.clone(),
            public_ip,
            port_range: cfg.udp_port_range,
            max_allocations: cfg.turn_max_allocations,
            max_allocations_per_account: cfg.turn_max_allocations_per_account,
            max_allocations_per_ip: cfg.turn_max_allocations_per_ip,
            max_bytes_per_sec: cfg.turn_max_bytes_per_sec,
            max_pps: cfg.turn_max_pps,
            allow_private_peers: allow_priv,
            next_port_hint: AtomicUsize::new(0),
            clock,
            allocations: DashMap::new(),
        });

        info!(
            %udp_addr,
            %tcp_addr,
            realm = %state.realm,
            "embedded STUN/TURN server listening"
        );

        let child_shutdown = shutdown.child_token();

        let udp_state = state.clone();
        let udp_cancel = child_shutdown.clone();
        let udp_sock_loop = udp_sock.clone();
        let udp_task = tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_STUN_FRAME_BYTES];
            loop {
                tokio::select! {
                    _ = udp_cancel.cancelled() => break,
                    res = udp_sock_loop.recv_from(&mut buf) => {
                        let Ok((len, peer)) = res else {
                            continue;
                        };
                        let pkt = &buf[..len];
                        let sink = ClientReplySink::Udp {
                            sock: udp_sock_loop.clone(),
                            addr: peer,
                        };
                        handle_packet(&udp_state, ClientKey::Udp(peer), peer, pkt, sink, false).await;
                    }
                }
            }
        });

        let tcp_state = state.clone();
        let tcp_cancel = child_shutdown.clone();
        let tcp_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = tcp_cancel.cancelled() => break,
                    res = tcp_listener.accept() => {
                        let Ok((stream, peer)) = res else {
                            continue;
                        };
                        let conn_state = tcp_state.clone();
                        let conn_cancel = tcp_cancel.clone();
                        tokio::spawn(async move {
                            handle_tcp_client(conn_state, stream, peer, conn_cancel).await;
                        });
                    }
                }
            }
        });

        let gc_state = state.clone();
        let gc_cancel = child_shutdown.clone();
        let gc_task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(30));
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = gc_cancel.cancelled() => {
                        gc_state.shutdown_all();
                        break;
                    }
                    _ = ticker.tick() => gc_state.cleanup_expired().await,
                }
            }
        });

        Ok(TurnHandle {
            udp_addr,
            tcp_addr,
            shutdown: child_shutdown,
            tasks: vec![udp_task, tcp_task, gc_task],
        })
    }
}

async fn handle_tcp_client(
    state: Arc<TurnState>,
    stream: TcpStream,
    peer: SocketAddr,
    cancel: CancellationToken,
) {
    let (mut reader, mut writer) = stream.into_split();
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(TCP_OUTBOUND_QUEUE);
    let writer_task = tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            if writer.write_all(&frame).await.is_err() {
                break;
            }
        }
    });

    let sink = ClientReplySink::Tcp { tx };
    let key = ClientKey::Tcp(peer);
    let mut header = [0u8; 4];

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            read_res = reader.read_exact(&mut header) => {
                if read_res.is_err() {
                    break;
                }
                let first = u16::from_be_bytes([header[0], header[1]]);
                let body_len = usize::from(u16::from_be_bytes([header[2], header[3]]));
                let is_channel_data = (first & 0xc000) == 0x4000;
                let total_len = if is_channel_data {
                    // RFC 5766 §11.5: ChannelData on TCP is padded to a 4-byte boundary.
                    let padded = (body_len + 3) & !3;
                    4 + padded
                } else if (first & 0xc000) == 0x0000 {
                    STUN_HEADER_LEN + body_len
                } else {
                    break;
                };
                if !(4..=MAX_STUN_FRAME_BYTES).contains(&total_len) {
                    break;
                }
                let mut frame = vec![0u8; total_len];
                frame[..4].copy_from_slice(&header);
                if reader.read_exact(&mut frame[4..]).await.is_err() {
                    break;
                }
                handle_packet(&state, key, peer, &frame, sink.clone(), true).await;
            }
        }
    }

    if let Some((_, alloc)) = state.allocations.remove(&key) {
        alloc.abort();
        state.update_active_metric();
    }
    drop(sink);
    let _ = writer_task.await;
}

async fn handle_packet(
    state: &Arc<TurnState>,
    key: ClientKey,
    client_addr: SocketAddr,
    pkt: &[u8],
    sink: ClientReplySink,
    is_tcp: bool,
) {
    if pkt.len() < 4 {
        return;
    }

    // ChannelData (RFC 5766 §11.4): top 2 bits == 0b01.
    if (pkt[0] & 0xc0) == 0x40 {
        let channel = u16::from_be_bytes([pkt[0], pkt[1]]);
        let data_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
        if pkt.len() < 4 + data_len {
            return;
        }
        handle_channel_data(state, key, channel, &pkt[4..4 + data_len]).await;
        return;
    }

    let Some(msg) = parse_stun_message(pkt) else {
        return;
    };

    match msg.msg_type {
        MSG_BINDING_REQUEST => {
            metrics::counter!("stentor_turn_requests_total", "method" => "binding").increment(1);
            let mut resp = StunBuilder::new(MSG_BINDING_RESPONSE, msg.tx_id);
            resp.push_xor_addr(ATTR_XOR_MAPPED_ADDRESS, client_addr);
            resp.push_attr(ATTR_SOFTWARE, SOFTWARE_NAME);
            let bytes = resp.finish(None, true);
            sink.send(bytes).await;
        }
        MSG_ALLOCATE_REQUEST => {
            metrics::counter!("stentor_turn_requests_total", "method" => "allocate").increment(1);
            handle_allocate(state, key, client_addr, &msg, pkt, sink, is_tcp).await;
        }
        MSG_REFRESH_REQUEST => {
            metrics::counter!("stentor_turn_requests_total", "method" => "refresh").increment(1);
            handle_refresh(state, key, &msg, pkt, sink).await;
        }
        MSG_CREATE_PERMISSION_REQUEST => {
            metrics::counter!("stentor_turn_requests_total", "method" => "create_permission")
                .increment(1);
            handle_create_permission(state, key, &msg, pkt, sink).await;
        }
        MSG_CHANNEL_BIND_REQUEST => {
            metrics::counter!("stentor_turn_requests_total", "method" => "channel_bind")
                .increment(1);
            handle_channel_bind(state, key, &msg, pkt, sink).await;
        }
        MSG_SEND_INDICATION => {
            metrics::counter!("stentor_turn_requests_total", "method" => "send").increment(1);
            handle_send_indication(state, key, &msg).await;
        }
        _ => {
            debug!(
                msg_type = msg.msg_type,
                "ignoring unsupported STUN/TURN message"
            );
        }
    }
}

enum AuthResult {
    Ok {
        username: String,
        key: Zeroizing<[u8; 16]>,
    },
    Error {
        code: u16,
        reason: &'static str,
        include_challenge: bool,
    },
}

fn authenticate_request(state: &TurnState, msg: &StunMessage<'_>, raw: &[u8]) -> AuthResult {
    let Some(username_bytes) = msg.find_attr(ATTR_USERNAME) else {
        return AuthResult::Error {
            code: 401,
            reason: "Unauthorized",
            include_challenge: true,
        };
    };
    let Some(realm_bytes) = msg.find_attr(ATTR_REALM) else {
        return AuthResult::Error {
            code: 401,
            reason: "Unauthorized",
            include_challenge: true,
        };
    };
    let Some(nonce_bytes) = msg.find_attr(ATTR_NONCE) else {
        return AuthResult::Error {
            code: 401,
            reason: "Unauthorized",
            include_challenge: true,
        };
    };
    let Some((mi_offset, mi_value)) = msg.message_integrity else {
        return AuthResult::Error {
            code: 401,
            reason: "Unauthorized",
            include_challenge: true,
        };
    };

    let Ok(username) = std::str::from_utf8(username_bytes) else {
        return AuthResult::Error {
            code: 401,
            reason: "Unauthorized",
            include_challenge: true,
        };
    };
    let Ok(realm) = std::str::from_utf8(realm_bytes) else {
        return AuthResult::Error {
            code: 401,
            reason: "Unauthorized",
            include_challenge: true,
        };
    };
    let Ok(nonce) = std::str::from_utf8(nonce_bytes) else {
        return AuthResult::Error {
            code: 401,
            reason: "Unauthorized",
            include_challenge: true,
        };
    };

    let now_secs = state.now_secs();
    if realm != state.realm {
        return AuthResult::Error {
            code: 401,
            reason: "Unauthorized",
            include_challenge: true,
        };
    }
    if !verify_nonce(&state.secret, nonce, now_secs) {
        return AuthResult::Error {
            code: 438,
            reason: "Stale Nonce",
            include_challenge: true,
        };
    }

    let Some(password) = derive_turn_password(&state.secret, username, now_secs) else {
        return AuthResult::Error {
            code: 401,
            reason: "Unauthorized",
            include_challenge: true,
        };
    };
    let lt_key = Zeroizing::new(derive_long_term_key(username, &state.realm, &password));
    if !verify_message_integrity(raw, mi_offset, mi_value, lt_key.as_slice()) {
        return AuthResult::Error {
            code: 401,
            reason: "Unauthorized",
            include_challenge: true,
        };
    }

    AuthResult::Ok {
        username: username.to_string(),
        key: lt_key,
    }
}

async fn send_error_response(
    state: &TurnState,
    sink: &ClientReplySink,
    msg_type: u16,
    tx_id: [u8; 12],
    code: u16,
    reason: &str,
    include_challenge: bool,
) {
    let mut resp = StunBuilder::new(msg_type, tx_id);
    resp.push_error_code(code, reason);
    if include_challenge {
        resp.push_attr(ATTR_REALM, state.realm.as_bytes());
        let nonce = generate_nonce(&state.secret, state.now_secs());
        resp.push_attr(ATTR_NONCE, nonce.as_bytes());
    }
    sink.send(resp.finish(None, true)).await;
}

async fn handle_allocate(
    state: &Arc<TurnState>,
    key: ClientKey,
    client_addr: SocketAddr,
    msg: &StunMessage<'_>,
    raw: &[u8],
    sink: ClientReplySink,
    is_tcp: bool,
) {
    let (_username, lt_key) = match authenticate_request(state, msg, raw) {
        AuthResult::Ok { username, key } => (username, key),
        AuthResult::Error {
            code,
            reason,
            include_challenge,
        } => {
            send_error_response(
                state,
                &sink,
                MSG_ALLOCATE_ERROR,
                msg.tx_id,
                code,
                reason,
                include_challenge,
            )
            .await;
            return;
        }
    };

    if state.allocations.contains_key(&key) {
        send_error_response(
            state,
            &sink,
            MSG_ALLOCATE_ERROR,
            msg.tx_id,
            437,
            "Allocation Mismatch",
            false,
        )
        .await;
        return;
    }

    let Some(req_transport) = msg.find_attr(ATTR_REQUESTED_TRANSPORT) else {
        send_error_response(
            state,
            &sink,
            MSG_ALLOCATE_ERROR,
            msg.tx_id,
            400,
            "Missing Requested-Transport",
            false,
        )
        .await;
        return;
    };
    if req_transport.len() < 4 || req_transport[0] != TRANSPORT_UDP {
        send_error_response(
            state,
            &sink,
            MSG_ALLOCATE_ERROR,
            msg.tx_id,
            442,
            "Unsupported Transport Protocol",
            false,
        )
        .await;
        return;
    }

    let owner_account = extract_account_key(&_username);
    let client_ip = client_addr.ip();

    let count_quotas = || {
        let mut total = 0usize;
        let mut by_account = 0usize;
        let mut by_ip = 0usize;
        for entry in &state.allocations {
            total += 1;
            if entry.value().owner_account == owner_account {
                by_account += 1;
            }
            if entry.value().client_ip == client_ip {
                by_ip += 1;
            }
        }
        (total, by_account, by_ip)
    };

    let (mut total, mut by_account, mut by_ip) = count_quotas();
    if total >= state.max_allocations
        || by_account >= state.max_allocations_per_account
        || by_ip >= state.max_allocations_per_ip
    {
        state.cleanup_expired().await;
        (total, by_account, by_ip) = count_quotas();
    }
    if total >= state.max_allocations {
        metrics::counter!("stentor_turn_dropped_total", "reason" => "global_quota").increment(1);
        send_error_response(
            state,
            &sink,
            MSG_ALLOCATE_ERROR,
            msg.tx_id,
            486,
            "Allocation Quota Reached",
            false,
        )
        .await;
        return;
    }
    if by_account >= state.max_allocations_per_account {
        metrics::counter!("stentor_turn_dropped_total", "reason" => "account_quota").increment(1);
        send_error_response(
            state,
            &sink,
            MSG_ALLOCATE_ERROR,
            msg.tx_id,
            486,
            "Allocation Quota Reached",
            false,
        )
        .await;
        return;
    }
    if by_ip >= state.max_allocations_per_ip {
        metrics::counter!("stentor_turn_dropped_total", "reason" => "ip_quota").increment(1);
        send_error_response(
            state,
            &sink,
            MSG_ALLOCATE_ERROR,
            msg.tx_id,
            486,
            "Allocation Quota Reached",
            false,
        )
        .await;
        return;
    }

    let requested_lifetime = msg
        .find_attr(ATTR_LIFETIME)
        .and_then(parse_u32_attr)
        .unwrap_or(DEFAULT_ALLOC_LIFETIME_SECS);
    let lifetime = requested_lifetime.clamp(1, MAX_ALLOC_LIFETIME_SECS);

    let relay_sock = match state.bind_relay_socket(client_addr.is_ipv6()).await {
        Ok(s) => Arc::new(s),
        Err(err) => {
            warn!(error = %err, "failed to allocate TURN relay socket");
            send_error_response(
                state,
                &sink,
                MSG_ALLOCATE_ERROR,
                msg.tx_id,
                508,
                "Insufficient Capacity",
                false,
            )
            .await;
            return;
        }
    };
    let Ok(local_relay_addr) = relay_sock.local_addr() else {
        return;
    };
    let relay_addr = state.advertised_relay_addr(local_relay_addr);
    let now_ms = state.now_ms();
    let expires_at_ms = now_ms.saturating_add(u64::from(lifetime).saturating_mul(1_000));

    let permissions = Arc::new(RwLock::new(HashMap::<IpAddr, u64>::new()));
    let channels = Arc::new(RwLock::new(ChannelTable::default()));
    let limiter = Arc::new(AllocationRateLimiter::new(
        now_ms,
        state.max_bytes_per_sec,
        state.max_pps,
    ));
    let alloc_cancel = CancellationToken::new();

    let task_cancel = alloc_cancel.clone();
    let task_sock = relay_sock.clone();
    let task_perms = permissions.clone();
    let task_channels = channels.clone();
    let task_limiter = limiter.clone();
    let task_state = state.clone();
    let task_sink = sink.clone();
    let relay_task = tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_STUN_FRAME_BYTES];
        loop {
            tokio::select! {
                _ = task_cancel.cancelled() => break,
                res = task_sock.recv_from(&mut buf) => {
                    let Ok((len, peer_addr)) = res else {
                        continue;
                    };
                    let now_ms = task_state.now_ms();
                    let allowed = task_perms
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .get(&peer_addr.ip())
                        .is_some_and(|exp| *exp > now_ms);
                    if !allowed {
                        continue;
                    }
                    if !task_limiter.allow(now_ms, len as u64) {
                        metrics::counter!("stentor_turn_dropped_total", "reason" => "rate_limited")
                            .increment(1);
                        continue;
                    }
                    let payload = &buf[..len];
                    let maybe_ch = task_channels
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .active_channel_for_peer(&peer_addr, now_ms);
                    let frame = if let Some(ch) = maybe_ch {
                        encode_channel_data(ch, payload, is_tcp)
                    } else {
                        encode_data_indication(peer_addr, payload)
                    };
                    metrics::counter!("stentor_turn_relayed_bytes_total").increment(len as u64);
                    task_sink.send(frame).await;
                }
            }
        }
    });

    let alloc = Arc::new(Allocation {
        owner_username: _username,
        owner_account,
        client_ip,
        relay_sock,
        expires_at_ms: AtomicU64::new(expires_at_ms),
        permissions,
        channels,
        limiter,
        cancel: alloc_cancel,
        relay_task,
    });
    if let Some(previous) = state.allocations.insert(key, alloc) {
        previous.abort();
    }
    state.update_active_metric();

    let mut resp = StunBuilder::new(MSG_ALLOCATE_RESPONSE, msg.tx_id);
    resp.push_xor_addr(ATTR_XOR_RELAYED_ADDRESS, relay_addr);
    resp.push_u32_attr(ATTR_LIFETIME, lifetime);
    resp.push_xor_addr(ATTR_XOR_MAPPED_ADDRESS, client_addr);
    resp.push_attr(ATTR_SOFTWARE, SOFTWARE_NAME);
    sink.send(resp.finish(Some(lt_key.as_slice()), true)).await;
}

async fn handle_refresh(
    state: &Arc<TurnState>,
    key: ClientKey,
    msg: &StunMessage<'_>,
    raw: &[u8],
    sink: ClientReplySink,
) {
    let (_username, lt_key) = match authenticate_request(state, msg, raw) {
        AuthResult::Ok { username, key } => (username, key),
        AuthResult::Error {
            code,
            reason,
            include_challenge,
        } => {
            send_error_response(
                state,
                &sink,
                MSG_REFRESH_ERROR,
                msg.tx_id,
                code,
                reason,
                include_challenge,
            )
            .await;
            return;
        }
    };

    let Some(existing) = state.allocations.get(&key).map(|e| e.value().clone()) else {
        send_error_response(
            state,
            &sink,
            MSG_REFRESH_ERROR,
            msg.tx_id,
            437,
            "Allocation Mismatch",
            false,
        )
        .await;
        return;
    };
    if existing.owner_username != _username {
        send_error_response(
            state,
            &sink,
            MSG_REFRESH_ERROR,
            msg.tx_id,
            441,
            "Wrong Credentials",
            false,
        )
        .await;
        return;
    }

    let requested = msg
        .find_attr(ATTR_LIFETIME)
        .and_then(parse_u32_attr)
        .unwrap_or(DEFAULT_ALLOC_LIFETIME_SECS);

    let granted = if requested == 0 {
        if let Some((_, removed)) = state.allocations.remove(&key) {
            removed.abort();
            state.update_active_metric();
        }
        0
    } else {
        let clamped = requested.clamp(1, MAX_ALLOC_LIFETIME_SECS);
        let new_expiry = state
            .now_ms()
            .saturating_add(u64::from(clamped).saturating_mul(1_000));
        existing.expires_at_ms.store(new_expiry, Ordering::Relaxed);
        clamped
    };

    let mut resp = StunBuilder::new(MSG_REFRESH_RESPONSE, msg.tx_id);
    resp.push_u32_attr(ATTR_LIFETIME, granted);
    sink.send(resp.finish(Some(lt_key.as_slice()), true)).await;
}

async fn handle_create_permission(
    state: &Arc<TurnState>,
    key: ClientKey,
    msg: &StunMessage<'_>,
    raw: &[u8],
    sink: ClientReplySink,
) {
    let (_username, lt_key) = match authenticate_request(state, msg, raw) {
        AuthResult::Ok { username, key } => (username, key),
        AuthResult::Error {
            code,
            reason,
            include_challenge,
        } => {
            send_error_response(
                state,
                &sink,
                MSG_CREATE_PERMISSION_ERROR,
                msg.tx_id,
                code,
                reason,
                include_challenge,
            )
            .await;
            return;
        }
    };

    let Some(alloc) = state.allocations.get(&key).map(|e| e.value().clone()) else {
        send_error_response(
            state,
            &sink,
            MSG_CREATE_PERMISSION_ERROR,
            msg.tx_id,
            437,
            "Allocation Mismatch",
            false,
        )
        .await;
        return;
    };
    if alloc.owner_username != _username {
        send_error_response(
            state,
            &sink,
            MSG_CREATE_PERMISSION_ERROR,
            msg.tx_id,
            441,
            "Wrong Credentials",
            false,
        )
        .await;
        return;
    }

    let mut peer_ips = Vec::new();
    for (attr_type, val) in &msg.attrs {
        if *attr_type == ATTR_XOR_PEER_ADDRESS
            && let Some(addr) = parse_xor_addr(val, &msg.tx_id)
        {
            if !state.allow_private_peers && is_forbidden_peer_ip(addr.ip()) {
                metrics::counter!("stentor_turn_dropped_total", "reason" => "ssrf_blocked")
                    .increment(1);
                send_error_response(
                    state,
                    &sink,
                    MSG_CREATE_PERMISSION_ERROR,
                    msg.tx_id,
                    403,
                    "Forbidden",
                    false,
                )
                .await;
                return;
            }
            peer_ips.push(addr.ip());
        }
    }

    if peer_ips.is_empty() {
        send_error_response(
            state,
            &sink,
            MSG_CREATE_PERMISSION_ERROR,
            msg.tx_id,
            400,
            "Missing XOR-PEER-ADDRESS",
            false,
        )
        .await;
        return;
    }

    let exp = state.now_ms().saturating_add(PERMISSION_TTL_MS);
    {
        let mut perms = alloc
            .permissions
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for ip in peer_ips {
            perms.insert(ip, exp);
        }
    }

    let resp = StunBuilder::new(MSG_CREATE_PERMISSION_RESPONSE, msg.tx_id);
    sink.send(resp.finish(Some(lt_key.as_slice()), true)).await;
}

async fn handle_channel_bind(
    state: &Arc<TurnState>,
    key: ClientKey,
    msg: &StunMessage<'_>,
    raw: &[u8],
    sink: ClientReplySink,
) {
    let (_username, lt_key) = match authenticate_request(state, msg, raw) {
        AuthResult::Ok { username, key } => (username, key),
        AuthResult::Error {
            code,
            reason,
            include_challenge,
        } => {
            send_error_response(
                state,
                &sink,
                MSG_CHANNEL_BIND_ERROR,
                msg.tx_id,
                code,
                reason,
                include_challenge,
            )
            .await;
            return;
        }
    };

    let Some(alloc) = state.allocations.get(&key).map(|e| e.value().clone()) else {
        send_error_response(
            state,
            &sink,
            MSG_CHANNEL_BIND_ERROR,
            msg.tx_id,
            437,
            "Allocation Mismatch",
            false,
        )
        .await;
        return;
    };
    if alloc.owner_username != _username {
        send_error_response(
            state,
            &sink,
            MSG_CHANNEL_BIND_ERROR,
            msg.tx_id,
            441,
            "Wrong Credentials",
            false,
        )
        .await;
        return;
    }

    let Some(ch_bytes) = msg.find_attr(ATTR_CHANNEL_NUMBER) else {
        send_error_response(
            state,
            &sink,
            MSG_CHANNEL_BIND_ERROR,
            msg.tx_id,
            400,
            "Missing Channel-Number",
            false,
        )
        .await;
        return;
    };
    let Some(peer_bytes) = msg.find_attr(ATTR_XOR_PEER_ADDRESS) else {
        send_error_response(
            state,
            &sink,
            MSG_CHANNEL_BIND_ERROR,
            msg.tx_id,
            400,
            "Missing XOR-PEER-ADDRESS",
            false,
        )
        .await;
        return;
    };
    if ch_bytes.len() < 4 {
        return;
    }
    let ch = u16::from_be_bytes([ch_bytes[0], ch_bytes[1]]);
    if !(0x4000..=0x7fff).contains(&ch) {
        send_error_response(
            state,
            &sink,
            MSG_CHANNEL_BIND_ERROR,
            msg.tx_id,
            400,
            "Invalid Channel Number",
            false,
        )
        .await;
        return;
    }
    let Some(peer_addr) = parse_xor_addr(peer_bytes, &msg.tx_id) else {
        return;
    };
    if !state.allow_private_peers && is_forbidden_peer_ip(peer_addr.ip()) {
        metrics::counter!("stentor_turn_dropped_total", "reason" => "ssrf_blocked").increment(1);
        send_error_response(
            state,
            &sink,
            MSG_CHANNEL_BIND_ERROR,
            msg.tx_id,
            403,
            "Forbidden",
            false,
        )
        .await;
        return;
    }

    let now_ms = state.now_ms();
    let exp = now_ms.saturating_add(CHANNEL_TTL_MS);
    alloc
        .permissions
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(peer_addr.ip(), exp);
    alloc
        .channels
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .bind(ch, peer_addr, exp);

    let resp = StunBuilder::new(MSG_CHANNEL_BIND_RESPONSE, msg.tx_id);
    sink.send(resp.finish(Some(lt_key.as_slice()), true)).await;
}

async fn handle_send_indication(state: &Arc<TurnState>, key: ClientKey, msg: &StunMessage<'_>) {
    let Some(alloc) = state.allocations.get(&key).map(|e| e.value().clone()) else {
        return;
    };
    let Some(peer_bytes) = msg.find_attr(ATTR_XOR_PEER_ADDRESS) else {
        return;
    };
    let Some(peer_addr) = parse_xor_addr(peer_bytes, &msg.tx_id) else {
        return;
    };
    if !state.allow_private_peers && is_forbidden_peer_ip(peer_addr.ip()) {
        metrics::counter!("stentor_turn_dropped_total", "reason" => "ssrf_blocked").increment(1);
        return;
    }
    let Some(data) = msg.find_attr(ATTR_DATA) else {
        return;
    };
    let now_ms = state.now_ms();
    let allowed = alloc
        .permissions
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&peer_addr.ip())
        .is_some_and(|exp| *exp > now_ms);
    if !allowed {
        return;
    }
    if !alloc.limiter.allow(now_ms, data.len() as u64) {
        metrics::counter!("stentor_turn_dropped_total", "reason" => "rate_limited").increment(1);
        return;
    }
    if alloc.relay_sock.send_to(data, peer_addr).await.is_ok() {
        metrics::counter!("stentor_turn_relayed_bytes_total").increment(data.len() as u64);
    }
}

async fn handle_channel_data(state: &Arc<TurnState>, key: ClientKey, channel: u16, data: &[u8]) {
    let Some(alloc) = state.allocations.get(&key).map(|e| e.value().clone()) else {
        return;
    };
    let now_ms = state.now_ms();
    let target = alloc
        .channels
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .active_peer_for_channel(channel, now_ms);
    let Some(peer_addr) = target else {
        return;
    };
    if !alloc.limiter.allow(now_ms, data.len() as u64) {
        metrics::counter!("stentor_turn_dropped_total", "reason" => "rate_limited").increment(1);
        return;
    }
    if alloc.relay_sock.send_to(data, peer_addr).await.is_ok() {
        metrics::counter!("stentor_turn_relayed_bytes_total").increment(data.len() as u64);
    }
}

struct StunMessage<'a> {
    msg_type: u16,
    tx_id: [u8; 12],
    attrs: Vec<(u16, &'a [u8])>,
    message_integrity: Option<(usize, &'a [u8])>,
}

impl<'a> StunMessage<'a> {
    fn find_attr(&self, attr_type: u16) -> Option<&'a [u8]> {
        self.attrs
            .iter()
            .find(|(t, _)| *t == attr_type)
            .map(|(_, v)| *v)
    }
}

fn parse_stun_message(raw: &[u8]) -> Option<StunMessage<'_>> {
    if raw.len() < STUN_HEADER_LEN {
        return None;
    }
    let msg_type = u16::from_be_bytes([raw[0], raw[1]]);
    if (msg_type & 0xc000) != 0 {
        return None;
    }
    let msg_len = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
    if !msg_len.is_multiple_of(4) {
        return None;
    }
    let magic = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
    if magic != STUN_MAGIC_COOKIE {
        return None;
    }
    if raw.len() < STUN_HEADER_LEN + msg_len {
        return None;
    }
    let mut tx_id = [0u8; 12];
    tx_id.copy_from_slice(&raw[8..20]);

    let end = STUN_HEADER_LEN + msg_len;
    let mut offset = STUN_HEADER_LEN;
    let mut attrs = Vec::new();
    let mut message_integrity = None;

    while offset + 4 <= end {
        let attr_type = u16::from_be_bytes([raw[offset], raw[offset + 1]]);
        let attr_len = usize::from(u16::from_be_bytes([raw[offset + 2], raw[offset + 3]]));
        let val_start = offset + 4;
        let val_end = val_start.checked_add(attr_len)?;
        if val_end > end {
            return None;
        }
        let val = &raw[val_start..val_end];
        if attr_type == ATTR_MESSAGE_INTEGRITY {
            if attr_len != 20 {
                return None;
            }
            message_integrity = Some((offset, val));
        } else if attr_type == ATTR_FINGERPRINT {
            // RFC 8489 §14.7: FINGERPRINT must be 4 bytes and the last attribute.
            if attr_len != 4 || val_end != end {
                metrics::counter!("stentor_turn_dropped_total", "reason" => "bad_fingerprint")
                    .increment(1);
                return None;
            }
            let got = parse_u32_attr(val)?;
            let expected = stun_fingerprint(&raw[..offset]);
            if got != expected {
                metrics::counter!("stentor_turn_dropped_total", "reason" => "bad_fingerprint")
                    .increment(1);
                return None;
            }
        }
        attrs.push((attr_type, val));
        let padded = (attr_len + 3) & !3;
        offset = val_start.checked_add(padded)?;
    }

    if offset != end {
        return None;
    }

    Some(StunMessage {
        msg_type,
        tx_id,
        attrs,
        message_integrity,
    })
}

fn verify_message_integrity(raw: &[u8], mi_offset: usize, mi_value: &[u8], key: &[u8]) -> bool {
    if mi_offset < STUN_HEADER_LEN || mi_offset > raw.len() || mi_value.len() != 20 {
        return false;
    }
    // RFC 5389 §15.4: length field covers up to and including MESSAGE-INTEGRITY (24 bytes).
    let adjusted_len = (mi_offset - STUN_HEADER_LEN) + 24;
    let Ok(len_u16) = u16::try_from(adjusted_len) else {
        return false;
    };
    let Ok(mut mac) = HmacSha1::new_from_slice(key) else {
        return false;
    };
    mac.update(&raw[..2]);
    mac.update(&len_u16.to_be_bytes());
    mac.update(&raw[4..mi_offset]);
    let expected = mac.finalize().into_bytes();
    bool::from(mi_value.ct_eq(expected.as_slice()))
}

fn parse_u32_attr(val: &[u8]) -> Option<u32> {
    let arr: [u8; 4] = val.try_into().ok()?;
    Some(u32::from_be_bytes(arr))
}

fn parse_xor_addr(val: &[u8], tx_id: &[u8; 12]) -> Option<SocketAddr> {
    if val.len() < 4 {
        return None;
    }
    let family = val[1];
    let xport = u16::from_be_bytes([val[2], val[3]]);
    let port = xport ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
    match family {
        0x01 if val.len() >= 8 => {
            let ip = Ipv4Addr::new(
                val[4] ^ cookie[0],
                val[5] ^ cookie[1],
                val[6] ^ cookie[2],
                val[7] ^ cookie[3],
            );
            Some(SocketAddr::new(IpAddr::V4(ip), port))
        }
        0x02 if val.len() >= 20 => {
            let mut octets = [0u8; 16];
            for i in 0..4 {
                octets[i] = val[4 + i] ^ cookie[i];
            }
            for i in 0..12 {
                octets[4 + i] = val[8 + i] ^ tx_id[i];
            }
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => None,
    }
}

struct StunBuilder {
    buf: Vec<u8>,
    tx_id: [u8; 12],
}

impl StunBuilder {
    fn new(msg_type: u16, tx_id: [u8; 12]) -> Self {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(&msg_type.to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes());
        buf.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        buf.extend_from_slice(&tx_id);
        Self { buf, tx_id }
    }

    fn push_attr(&mut self, attr_type: u16, value: &[u8]) {
        let len = u16::try_from(value.len()).unwrap_or(0);
        self.buf.extend_from_slice(&attr_type.to_be_bytes());
        self.buf.extend_from_slice(&len.to_be_bytes());
        self.buf.extend_from_slice(&value[..usize::from(len)]);
        let pad = (4 - (usize::from(len) % 4)) % 4;
        self.buf.resize(self.buf.len() + pad, 0);
    }

    fn push_u32_attr(&mut self, attr_type: u16, value: u32) {
        self.push_attr(attr_type, &value.to_be_bytes());
    }

    fn push_xor_addr(&mut self, attr_type: u16, addr: SocketAddr) {
        let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
        let xport = addr.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
        let mut val = Vec::with_capacity(20);
        val.push(0);
        match addr.ip() {
            IpAddr::V4(ip) => {
                val.push(0x01);
                val.extend_from_slice(&xport.to_be_bytes());
                let octets = ip.octets();
                for i in 0..4 {
                    val.push(octets[i] ^ cookie[i]);
                }
            }
            IpAddr::V6(ip) => {
                val.push(0x02);
                val.extend_from_slice(&xport.to_be_bytes());
                let octets = ip.octets();
                for i in 0..4 {
                    val.push(octets[i] ^ cookie[i]);
                }
                for i in 0..12 {
                    val.push(octets[4 + i] ^ self.tx_id[i]);
                }
            }
        }
        self.push_attr(attr_type, &val);
    }

    fn push_error_code(&mut self, code: u16, reason: &str) {
        let class = (code / 100) as u8;
        let number = (code % 100) as u8;
        let mut val = Vec::with_capacity(4 + reason.len());
        val.push(0);
        val.push(0);
        val.push(class);
        val.push(number);
        val.extend_from_slice(reason.as_bytes());
        self.push_attr(ATTR_ERROR_CODE, &val);
    }

    fn finish(mut self, integrity_key: Option<&[u8]>, add_fingerprint: bool) -> Vec<u8> {
        if let Some(key) = integrity_key {
            let len_with_mi = (self.buf.len() - STUN_HEADER_LEN) + 24;
            let len_u16 = u16::try_from(len_with_mi).unwrap_or(0);
            self.buf[2..4].copy_from_slice(&len_u16.to_be_bytes());
            let mac = hmac_sha1(key, &self.buf);
            self.push_attr(ATTR_MESSAGE_INTEGRITY, &mac);
        }
        if add_fingerprint {
            let len_with_fp = (self.buf.len() - STUN_HEADER_LEN) + 8;
            let len_u16 = u16::try_from(len_with_fp).unwrap_or(0);
            self.buf[2..4].copy_from_slice(&len_u16.to_be_bytes());
            let fp = stun_fingerprint(&self.buf);
            self.push_u32_attr(ATTR_FINGERPRINT, fp);
        }
        let final_len = u16::try_from(self.buf.len() - STUN_HEADER_LEN).unwrap_or(0);
        self.buf[2..4].copy_from_slice(&final_len.to_be_bytes());
        self.buf
    }
}

fn encode_data_indication(peer: SocketAddr, data: &[u8]) -> Vec<u8> {
    let tx_id = [0x53u8; 12];
    let mut b = StunBuilder::new(MSG_DATA_INDICATION, tx_id);
    b.push_xor_addr(ATTR_XOR_PEER_ADDRESS, peer);
    b.push_attr(ATTR_DATA, data);
    b.finish(None, false)
}

fn encode_channel_data(channel: u16, data: &[u8], pad_for_tcp: bool) -> Vec<u8> {
    let len = u16::try_from(data.len()).unwrap_or(0);
    let mut out = Vec::with_capacity(4 + usize::from(len) + 3);
    out.extend_from_slice(&channel.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&data[..usize::from(len)]);
    if pad_for_tcp {
        let pad = (4 - (usize::from(len) % 4)) % 4;
        out.resize(out.len() + pad, 0);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use stentor_core::FakeClock;

    fn test_calls_config() -> CallsConfig {
        CallsConfig {
            turn_enabled: true,
            turn_listen_udp: "127.0.0.1:0".into(),
            turn_listen_tcp: "127.0.0.1:0".into(),
            turns_listen: "127.0.0.1:0".into(),
            public_ip: "127.0.0.1".into(),
            realm: "test.stentor.local".into(),
            credential_ttl_secs: 3600,
            udp_port_range: [0, 0],
            ..CallsConfig::default()
        }
    }

    #[test]
    fn turn_credentials_roundtrip_expiry_and_tamper() {
        let secret = b"test-shared-secret-32-bytes-long";
        let account = AccountId::new_v7();
        let now = 1_700_000_000u64;
        let creds = generate_turn_credentials(secret, account, 300, now);

        assert!(creds.username.starts_with("1700000300:"));
        assert_eq!(creds.expires_at_secs, now + 300);
        assert!(verify_turn_credential(
            secret,
            &creds.username,
            &creds.password,
            now
        ));
        assert!(verify_turn_credential(
            secret,
            &creds.username,
            &creds.password,
            now + 299
        ));
        // Expired at exact boundary.
        assert!(!verify_turn_credential(
            secret,
            &creds.username,
            &creds.password,
            now + 300
        ));
        // Tampered password rejected.
        assert!(!verify_turn_credential(
            secret,
            &creds.username,
            "AAAA",
            now
        ));
        // Wrong secret rejected.
        assert!(!verify_turn_credential(
            b"wrong-secret",
            &creds.username,
            &creds.password,
            now
        ));
    }

    #[test]
    fn stun_fingerprint_and_long_term_key_are_deterministic() {
        let key = derive_long_term_key("user", "realm", "pass");
        // Verified independently: MD5("user:realm:pass") = 8493fbc53ba582fb4c044c456bdc40eb
        let expected_md5 = hex::decode("8493fbc53ba582fb4c044c456bdc40eb").expect("hex");
        assert_eq!(&key[..], &expected_md5[..]);

        let binding = StunBuilder::new(MSG_BINDING_REQUEST, [1u8; 12]).finish(None, true);
        let msg = parse_stun_message(&binding).expect("parse binding");
        let fp = msg.find_attr(ATTR_FINGERPRINT).expect("fingerprint attr");
        let got = parse_u32_attr(fp).expect("u32");
        let expected_fp = stun_fingerprint(&binding[..binding.len() - 8]);
        assert_eq!(got, expected_fp);
    }

    #[tokio::test]
    async fn stun_binding_roundtrip_over_udp_loopback() {
        let cfg = test_calls_config();
        let clock = Arc::new(FakeClock::new(1_700_000_000_000));
        let shutdown = CancellationToken::new();
        let handle = TurnServer::spawn(&cfg, b"secret".to_vec(), clock, shutdown)
            .await
            .expect("spawn turn");

        let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");
        let client_addr = client.local_addr().expect("client addr");
        let tx_id = [0x42u8; 12];
        let req = StunBuilder::new(MSG_BINDING_REQUEST, tx_id).finish(None, true);
        client.send_to(&req, handle.udp_addr).await.expect("send");

        let mut buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .expect("timeout")
            .expect("recv");
        let resp = parse_stun_message(&buf[..n]).expect("parse response");
        assert_eq!(resp.msg_type, MSG_BINDING_RESPONSE);
        assert_eq!(resp.tx_id, tx_id);
        let mapped = parse_xor_addr(
            resp.find_attr(ATTR_XOR_MAPPED_ADDRESS).expect("mapped"),
            &tx_id,
        )
        .expect("xor decode");
        assert_eq!(mapped, client_addr);

        handle.stop().await;
    }

    #[tokio::test]
    async fn turn_allocate_permission_send_and_data_indication_relay() {
        let secret = b"turn-e2e-relay-secret-32-bytes!!".to_vec();
        let cfg = test_calls_config();
        let now_ms = 1_700_000_000_000u64;
        let clock = Arc::new(FakeClock::new(now_ms));
        let shutdown = CancellationToken::new();
        let handle = TurnServer::spawn(&cfg, secret.clone(), clock, shutdown)
            .await
            .expect("spawn turn");

        let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");
        let peer = UdpSocket::bind("127.0.0.1:0").await.expect("peer bind");
        let peer_addr = peer.local_addr().expect("peer addr");

        // Step 1: Unauthenticated ALLOCATE -> 401 with REALM + NONCE.
        let tx1 = [1u8; 12];
        let mut req1 = StunBuilder::new(MSG_ALLOCATE_REQUEST, tx1);
        req1.push_attr(ATTR_REQUESTED_TRANSPORT, &[TRANSPORT_UDP, 0, 0, 0]);
        client
            .send_to(&req1.finish(None, true), handle.udp_addr)
            .await
            .expect("send alloc1");

        let mut buf = [0u8; 4096];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .expect("timeout1")
            .expect("recv1");
        let err_msg = parse_stun_message(&buf[..n]).expect("parse 401");
        assert_eq!(err_msg.msg_type, MSG_ALLOCATE_ERROR);
        let err_attr = err_msg.find_attr(ATTR_ERROR_CODE).expect("err code");
        assert_eq!((err_attr[2], err_attr[3]), (4, 1));
        let realm = std::str::from_utf8(err_msg.find_attr(ATTR_REALM).expect("realm"))
            .expect("realm utf8")
            .to_string();
        let nonce = std::str::from_utf8(err_msg.find_attr(ATTR_NONCE).expect("nonce"))
            .expect("nonce utf8")
            .to_string();

        // Step 2: Authenticated ALLOCATE with draft-uberti-behave-turn-rest-00 creds.
        let creds = generate_turn_credentials(&secret, AccountId::new_v7(), 600, now_ms / 1_000);
        let lt_key = derive_long_term_key(&creds.username, &realm, &creds.password);
        let tx2 = [2u8; 12];
        let mut req2 = StunBuilder::new(MSG_ALLOCATE_REQUEST, tx2);
        req2.push_attr(ATTR_REQUESTED_TRANSPORT, &[TRANSPORT_UDP, 0, 0, 0]);
        req2.push_attr(ATTR_USERNAME, creds.username.as_bytes());
        req2.push_attr(ATTR_REALM, realm.as_bytes());
        req2.push_attr(ATTR_NONCE, nonce.as_bytes());
        client
            .send_to(&req2.finish(Some(&lt_key), true), handle.udp_addr)
            .await
            .expect("send alloc2");

        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .expect("timeout2")
            .expect("recv2");
        let alloc_ok = parse_stun_message(&buf[..n]).expect("parse alloc ok");
        assert_eq!(alloc_ok.msg_type, MSG_ALLOCATE_RESPONSE);
        let relayed_addr = parse_xor_addr(
            alloc_ok
                .find_attr(ATTR_XOR_RELAYED_ADDRESS)
                .expect("relayed"),
            &tx2,
        )
        .expect("decode relayed");

        // Step 3: CREATE_PERMISSION for peer IP.
        let tx3 = [3u8; 12];
        let mut perm = StunBuilder::new(MSG_CREATE_PERMISSION_REQUEST, tx3);
        perm.push_xor_addr(ATTR_XOR_PEER_ADDRESS, peer_addr);
        perm.push_attr(ATTR_USERNAME, creds.username.as_bytes());
        perm.push_attr(ATTR_REALM, realm.as_bytes());
        perm.push_attr(ATTR_NONCE, nonce.as_bytes());
        client
            .send_to(&perm.finish(Some(&lt_key), true), handle.udp_addr)
            .await
            .expect("send perm");
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .expect("timeout3")
            .expect("recv3");
        let perm_ok = parse_stun_message(&buf[..n]).expect("parse perm ok");
        assert_eq!(perm_ok.msg_type, MSG_CREATE_PERMISSION_RESPONSE);

        // Step 4: Client sends SEND indication -> peer receives payload from relayed_addr.
        let tx4 = [4u8; 12];
        let mut send_ind = StunBuilder::new(MSG_SEND_INDICATION, tx4);
        send_ind.push_xor_addr(ATTR_XOR_PEER_ADDRESS, peer_addr);
        send_ind.push_attr(ATTR_DATA, b"hello-over-turn");
        client
            .send_to(&send_ind.finish(None, false), handle.udp_addr)
            .await
            .expect("send ind");
        let (n, from) = tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut buf))
            .await
            .expect("timeout4")
            .expect("peer recv");
        assert_eq!(&buf[..n], b"hello-over-turn");
        assert_eq!(from, relayed_addr);

        // Step 5: Peer sends back -> client receives DATA indication.
        peer.send_to(b"reply-from-peer", relayed_addr)
            .await
            .expect("peer reply");
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .expect("timeout5")
            .expect("client recv data ind");
        let data_ind = parse_stun_message(&buf[..n]).expect("parse data ind");
        assert_eq!(data_ind.msg_type, MSG_DATA_INDICATION);
        assert_eq!(
            data_ind.find_attr(ATTR_DATA).expect("data"),
            b"reply-from-peer"
        );
        let data_peer = parse_xor_addr(
            data_ind.find_attr(ATTR_XOR_PEER_ADDRESS).expect("xor peer"),
            &data_ind.tx_id,
        )
        .expect("decode data peer");
        assert_eq!(data_peer, peer_addr);

        // Step 6: REFRESH with lifetime=0 tears down allocation.
        let tx6 = [6u8; 12];
        let mut refresh = StunBuilder::new(MSG_REFRESH_REQUEST, tx6);
        refresh.push_u32_attr(ATTR_LIFETIME, 0);
        refresh.push_attr(ATTR_USERNAME, creds.username.as_bytes());
        refresh.push_attr(ATTR_REALM, realm.as_bytes());
        refresh.push_attr(ATTR_NONCE, nonce.as_bytes());
        client
            .send_to(&refresh.finish(Some(&lt_key), true), handle.udp_addr)
            .await
            .expect("send refresh");
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .expect("timeout6")
            .expect("recv6");
        let ref_ok = parse_stun_message(&buf[..n]).expect("parse refresh ok");
        assert_eq!(ref_ok.msg_type, MSG_REFRESH_RESPONSE);
        assert_eq!(
            parse_u32_attr(ref_ok.find_attr(ATTR_LIFETIME).expect("lifetime")),
            Some(0)
        );

        handle.stop().await;
    }

    #[tokio::test]
    async fn turn_channel_bind_and_channel_data_roundtrip() {
        let secret = b"turn-channel-secret-32-bytes!!!!".to_vec();
        let cfg = test_calls_config();
        let now_ms = 1_700_000_000_000u64;
        let clock = Arc::new(FakeClock::new(now_ms));
        let shutdown = CancellationToken::new();
        let handle = TurnServer::spawn(&cfg, secret.clone(), clock, shutdown)
            .await
            .expect("spawn turn");

        let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");
        let peer = UdpSocket::bind("127.0.0.1:0").await.expect("peer bind");
        let peer_addr = peer.local_addr().expect("peer addr");

        let creds = generate_turn_credentials(&secret, AccountId::new_v7(), 600, now_ms / 1_000);
        let nonce = generate_nonce(&secret, now_ms / 1_000);
        let lt_key = derive_long_term_key(&creds.username, &cfg.realm, &creds.password);

        let mut req = StunBuilder::new(MSG_ALLOCATE_REQUEST, [10u8; 12]);
        req.push_attr(ATTR_REQUESTED_TRANSPORT, &[TRANSPORT_UDP, 0, 0, 0]);
        req.push_attr(ATTR_USERNAME, creds.username.as_bytes());
        req.push_attr(ATTR_REALM, cfg.realm.as_bytes());
        req.push_attr(ATTR_NONCE, nonce.as_bytes());
        client
            .send_to(&req.finish(Some(&lt_key), true), handle.udp_addr)
            .await
            .expect("alloc");
        let mut buf = [0u8; 4096];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .expect("t1")
            .expect("r1");
        let alloc_ok = parse_stun_message(&buf[..n]).expect("parse alloc");
        let relayed_addr = parse_xor_addr(
            alloc_ok.find_attr(ATTR_XOR_RELAYED_ADDRESS).expect("rel"),
            &[10u8; 12],
        )
        .expect("addr");

        let ch = 0x4001u16;
        let mut bind = StunBuilder::new(MSG_CHANNEL_BIND_REQUEST, [11u8; 12]);
        bind.push_attr(ATTR_CHANNEL_NUMBER, &[0x40, 0x01, 0, 0]);
        bind.push_xor_addr(ATTR_XOR_PEER_ADDRESS, peer_addr);
        bind.push_attr(ATTR_USERNAME, creds.username.as_bytes());
        bind.push_attr(ATTR_REALM, cfg.realm.as_bytes());
        bind.push_attr(ATTR_NONCE, nonce.as_bytes());
        client
            .send_to(&bind.finish(Some(&lt_key), true), handle.udp_addr)
            .await
            .expect("bind");
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .expect("t2")
            .expect("r2");
        assert_eq!(
            parse_stun_message(&buf[..n]).expect("parse").msg_type,
            MSG_CHANNEL_BIND_RESPONSE
        );

        let cd = encode_channel_data(ch, b"rtp-sim", false);
        client.send_to(&cd, handle.udp_addr).await.expect("send cd");
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut buf))
            .await
            .expect("t3")
            .expect("peer recv");
        assert_eq!(&buf[..n], b"rtp-sim");

        peer.send_to(b"rtcp-ok", relayed_addr)
            .await
            .expect("peer send");
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .expect("t4")
            .expect("client recv cd");
        assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), ch);
        assert_eq!(u16::from_be_bytes([buf[2], buf[3]]), 7);
        assert_eq!(&buf[4..n], b"rtcp-ok");

        handle.stop().await;
    }

    #[test]
    fn stun_fingerprint_validation_accepts_valid_and_rejects_bad_or_malformed() {
        let mut valid = StunBuilder::new(MSG_BINDING_REQUEST, [0x11u8; 12]).finish(None, true);
        assert!(parse_stun_message(&valid).is_some());

        // Corrupt last byte of FINGERPRINT -> rejected.
        let last = valid.len() - 1;
        valid[last] ^= 0x01;
        assert!(parse_stun_message(&valid).is_none());

        // Non-multiple-of-4 message length -> rejected.
        let mut bad_len = StunBuilder::new(MSG_BINDING_REQUEST, [0x12u8; 12]).finish(None, false);
        bad_len[3] = 2;
        bad_len.extend_from_slice(&[0u8, 0u8]);
        assert!(parse_stun_message(&bad_len).is_none());

        // Attribute after FINGERPRINT -> rejected (RFC 8489 §14.7).
        let mut after_fp = StunBuilder::new(MSG_BINDING_REQUEST, [0x13u8; 12]);
        let fp_len = u16::try_from((after_fp.buf.len() - STUN_HEADER_LEN) + 8).expect("len");
        after_fp.buf[2..4].copy_from_slice(&fp_len.to_be_bytes());
        let fp = stun_fingerprint(&after_fp.buf);
        after_fp.push_u32_attr(ATTR_FINGERPRINT, fp);
        after_fp.push_attr(ATTR_SOFTWARE, b"late");
        let total = u16::try_from(after_fp.buf.len() - STUN_HEADER_LEN).expect("len");
        after_fp.buf[2..4].copy_from_slice(&total.to_be_bytes());
        assert!(parse_stun_message(&after_fp.buf).is_none());
    }

    #[test]
    fn ssrf_peer_ip_blocking_checks_all_reserved_ranges() {
        let blocked = [
            "127.0.0.1",
            "0.0.0.0",
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "169.254.169.254",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:100.64.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.5",
        ];
        for s in blocked {
            let ip: IpAddr = s.parse().expect("ip");
            assert!(is_forbidden_peer_ip(ip), "expected {s} to be blocked");
        }
        for s in ["203.0.113.10", "198.51.100.7", "2001:db8::1"] {
            let ip: IpAddr = s.parse().expect("ip");
            assert!(!is_forbidden_peer_ip(ip), "expected {s} to be allowed");
        }
    }

    #[tokio::test]
    async fn turn_ssrf_blocks_private_peers_when_public_ip_is_non_loopback() {
        let secret = b"turn-ssrf-secret-32-bytes!!!!!!!".to_vec();
        let mut cfg = test_calls_config();
        cfg.public_ip = "203.0.113.10".into();
        cfg.turn_allow_private_peers = false;
        let now_ms = 1_700_000_000_000u64;
        let clock = Arc::new(FakeClock::new(now_ms));
        let shutdown = CancellationToken::new();
        let handle = TurnServer::spawn(&cfg, secret.clone(), clock, shutdown)
            .await
            .expect("spawn turn");

        let client = UdpSocket::bind("127.0.0.1:0").await.expect("client bind");
        let creds = generate_turn_credentials(&secret, AccountId::new_v7(), 600, now_ms / 1_000);
        let nonce = generate_nonce(&secret, now_ms / 1_000);
        let lt_key = derive_long_term_key(&creds.username, &cfg.realm, &creds.password);

        let mut req = StunBuilder::new(MSG_ALLOCATE_REQUEST, [20u8; 12]);
        req.push_attr(ATTR_REQUESTED_TRANSPORT, &[TRANSPORT_UDP, 0, 0, 0]);
        req.push_attr(ATTR_USERNAME, creds.username.as_bytes());
        req.push_attr(ATTR_REALM, cfg.realm.as_bytes());
        req.push_attr(ATTR_NONCE, nonce.as_bytes());
        client
            .send_to(&req.finish(Some(&lt_key), true), handle.udp_addr)
            .await
            .expect("alloc");
        let mut buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .expect("t")
            .expect("r");
        assert_eq!(
            parse_stun_message(&buf[..n]).expect("parse").msg_type,
            MSG_ALLOCATE_RESPONSE
        );

        for forbidden in [
            "127.0.0.1:9999",
            "10.0.0.1:9999",
            "169.254.169.254:80",
            "[::ffff:127.0.0.1]:9999",
        ] {
            let addr: SocketAddr = forbidden.parse().expect("addr");
            let mut perm = StunBuilder::new(MSG_CREATE_PERMISSION_REQUEST, [21u8; 12]);
            perm.push_xor_addr(ATTR_XOR_PEER_ADDRESS, addr);
            perm.push_attr(ATTR_USERNAME, creds.username.as_bytes());
            perm.push_attr(ATTR_REALM, cfg.realm.as_bytes());
            perm.push_attr(ATTR_NONCE, nonce.as_bytes());
            client
                .send_to(&perm.finish(Some(&lt_key), true), handle.udp_addr)
                .await
                .expect("send perm");
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
                .await
                .expect("t")
                .expect("r");
            let resp = parse_stun_message(&buf[..n]).expect("parse perm err");
            assert_eq!(resp.msg_type, MSG_CREATE_PERMISSION_ERROR);
            let err = resp.find_attr(ATTR_ERROR_CODE).expect("err code");
            assert_eq!((err[2], err[3]), (4, 3), "expected 403 for {forbidden}");

            let mut bind = StunBuilder::new(MSG_CHANNEL_BIND_REQUEST, [22u8; 12]);
            bind.push_attr(ATTR_CHANNEL_NUMBER, &[0x40, 0x02, 0, 0]);
            bind.push_xor_addr(ATTR_XOR_PEER_ADDRESS, addr);
            bind.push_attr(ATTR_USERNAME, creds.username.as_bytes());
            bind.push_attr(ATTR_REALM, cfg.realm.as_bytes());
            bind.push_attr(ATTR_NONCE, nonce.as_bytes());
            client
                .send_to(&bind.finish(Some(&lt_key), true), handle.udp_addr)
                .await
                .expect("send bind");
            let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
                .await
                .expect("t")
                .expect("r");
            let resp = parse_stun_message(&buf[..n]).expect("parse bind err");
            assert_eq!(resp.msg_type, MSG_CHANNEL_BIND_ERROR);
            let err = resp.find_attr(ATTR_ERROR_CODE).expect("err code");
            assert_eq!((err[2], err[3]), (4, 3), "expected 403 for {forbidden}");
        }

        // Non-private documentation IP is allowed.
        let mut ok_perm = StunBuilder::new(MSG_CREATE_PERMISSION_REQUEST, [23u8; 12]);
        ok_perm.push_xor_addr(
            ATTR_XOR_PEER_ADDRESS,
            "203.0.113.42:9999".parse().expect("addr"),
        );
        ok_perm.push_attr(ATTR_USERNAME, creds.username.as_bytes());
        ok_perm.push_attr(ATTR_REALM, cfg.realm.as_bytes());
        ok_perm.push_attr(ATTR_NONCE, nonce.as_bytes());
        client
            .send_to(&ok_perm.finish(Some(&lt_key), true), handle.udp_addr)
            .await
            .expect("send ok perm");
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .expect("t")
            .expect("r");
        assert_eq!(
            parse_stun_message(&buf[..n]).expect("parse ok").msg_type,
            MSG_CREATE_PERMISSION_RESPONSE
        );

        handle.stop().await;
    }

    #[tokio::test]
    async fn turn_allocation_caps_per_account_and_per_ip() {
        let secret = b"turn-caps-secret-32-bytes!!!!!!!".to_vec();
        let mut cfg = test_calls_config();
        cfg.turn_max_allocations = 10;
        cfg.turn_max_allocations_per_account = 1;
        cfg.turn_max_allocations_per_ip = 2;
        let now_ms = 1_700_000_000_000u64;
        let clock = Arc::new(FakeClock::new(now_ms));
        let shutdown = CancellationToken::new();
        let handle = TurnServer::spawn(&cfg, secret.clone(), clock, shutdown)
            .await
            .expect("spawn turn");

        let nonce = generate_nonce(&secret, now_ms / 1_000);
        let acc1 = generate_turn_credentials(&secret, AccountId::new_v7(), 600, now_ms / 1_000);
        let acc2 = generate_turn_credentials(&secret, AccountId::new_v7(), 600, now_ms / 1_000);
        let acc3 = generate_turn_credentials(&secret, AccountId::new_v7(), 600, now_ms / 1_000);

        let try_alloc = |creds: &TurnCredentials, tx_id: u8| {
            let realm = cfg.realm.clone();
            let nonce = nonce.clone();
            let udp_addr = handle.udp_addr;
            let user = creds.username.clone();
            let pass = creds.password.clone();
            async move {
                let s = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
                let key = derive_long_term_key(&user, &realm, &pass);
                let mut req = StunBuilder::new(MSG_ALLOCATE_REQUEST, [tx_id; 12]);
                req.push_attr(ATTR_REQUESTED_TRANSPORT, &[TRANSPORT_UDP, 0, 0, 0]);
                req.push_attr(ATTR_USERNAME, user.as_bytes());
                req.push_attr(ATTR_REALM, realm.as_bytes());
                req.push_attr(ATTR_NONCE, nonce.as_bytes());
                s.send_to(&req.finish(Some(&key), true), udp_addr)
                    .await
                    .expect("send");
                let mut buf = [0u8; 2048];
                let (n, _) = tokio::time::timeout(Duration::from_secs(2), s.recv_from(&mut buf))
                    .await
                    .expect("t")
                    .expect("r");
                let msg = parse_stun_message(&buf[..n]).expect("parse");
                let err = msg.find_attr(ATTR_ERROR_CODE).map(|e| (e[2], e[3]));
                (msg.msg_type, err)
            }
        };

        // First allocation for acc1 succeeds.
        assert_eq!(try_alloc(&acc1, 30).await.0, MSG_ALLOCATE_RESPONSE);
        // Second allocation for acc1 hits per-account cap (486).
        assert_eq!(
            try_alloc(&acc1, 31).await,
            (MSG_ALLOCATE_ERROR, Some((4, 86)))
        );
        // First allocation for acc2 succeeds (2nd total from 127.0.0.1).
        assert_eq!(try_alloc(&acc2, 32).await.0, MSG_ALLOCATE_RESPONSE);
        // Third allocation from 127.0.0.1 (different account) hits per-IP cap (486).
        assert_eq!(
            try_alloc(&acc3, 33).await,
            (MSG_ALLOCATE_ERROR, Some((4, 86)))
        );

        handle.stop().await;
    }

    #[test]
    fn turn_relay_rate_limiter_enforces_pps_and_bytes_per_sec() {
        let lim = AllocationRateLimiter::new(1_000, 200, 2);
        assert!(lim.allow(1_000, 100));
        assert!(lim.allow(1_100, 100));
        // 3rd packet within 1s window exceeds PPS limit (2).
        assert!(!lim.allow(1_200, 1));
        // Window resets at +1000 ms.
        assert!(lim.allow(2_000, 150));
        // Next 100 bytes exceeds 200 B/s limit.
        assert!(!lim.allow(2_100, 100));
        // Next window allows again.
        assert!(lim.allow(3_000, 50));
    }

    #[test]
    fn channel_table_cleans_stale_inverse_mappings_on_rebind() {
        let mut table = ChannelTable::default();
        let peer_a: SocketAddr = "203.0.113.1:5000".parse().expect("peer a");
        let peer_b: SocketAddr = "203.0.113.2:5001".parse().expect("peer b");

        table.bind(0x4001, peer_a, 10_000);
        assert_eq!(table.active_peer_for_channel(0x4001, 1_000), Some(peer_a));
        assert_eq!(table.active_channel_for_peer(&peer_a, 1_000), Some(0x4001));

        // Rebind channel 0x4001 to peer_b -> peer_a inverse entry must be removed.
        table.bind(0x4001, peer_b, 10_000);
        assert_eq!(table.active_peer_for_channel(0x4001, 1_000), Some(peer_b));
        assert_eq!(table.active_channel_for_peer(&peer_a, 1_000), None);
        assert_eq!(table.active_channel_for_peer(&peer_b, 1_000), Some(0x4001));
        assert_eq!(table.by_peer.len(), 1);
        assert_eq!(table.by_channel.len(), 1);

        // Rebind peer_b to channel 0x4002 -> old channel 0x4001 must be removed.
        table.bind(0x4002, peer_b, 10_000);
        assert_eq!(table.active_peer_for_channel(0x4001, 1_000), None);
        assert_eq!(table.active_peer_for_channel(0x4002, 1_000), Some(peer_b));
        assert_eq!(table.active_channel_for_peer(&peer_b, 1_000), Some(0x4002));
        assert_eq!(table.by_peer.len(), 1);
        assert_eq!(table.by_channel.len(), 1);

        // Expired entries are rejected.
        assert_eq!(table.active_peer_for_channel(0x4002, 10_000), None);
        assert_eq!(table.active_channel_for_peer(&peer_b, 10_000), None);
    }
}
