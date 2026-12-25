//! TOML + environment configuration matching `plan.md` §6.12.

use figment::{
    Figment,
    providers::{Env, Format, Serialized, Toml},
};
use serde::{Deserialize, Serialize};
use std::path::Path;

use crate::error::{CoreError, Result};

/// Top-level Stentor server configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StentorConfig {
    /// HTTP/WebSocket listener settings.
    pub server: ServerConfig,
    /// TLS termination mode.
    pub tls: TlsConfig,
    /// Database backend settings.
    pub storage: StorageConfig,
    /// Mailbox retention settings.
    pub mailbox: MailboxConfig,
    /// Authentication & registration policy.
    pub auth: AuthConfig,
    /// Gateway framing and rate-limit defaults.
    pub gateway: GatewayConfig,
    /// System-wide caps.
    pub limits: LimitsConfig,
    /// Encrypted blob storage settings (Phase 5 media & files).
    pub blobs: BlobsConfig,
    /// 1:1 call signaling and embedded STUN/TURN settings (Phase 6).
    pub calls: CallsConfig,
    /// Single-node SFU settings for group calls & screen share (Phase 7).
    pub sfu: SfuConfig,
    /// Content-free push notification dispatcher settings (Phase 9).
    pub push: PushConfig,
    /// Admin API and web console settings (Phase 10).
    pub admin: AdminConfig,
    /// Privacy hardening settings: sealed sender, message franking, audit retention (Phase 10).
    pub privacy: PrivacyConfig,
    /// Encrypted backup and restore defaults (Phase 10).
    pub backup: BackupConfig,
    /// Metadata-only plugin API and SSRF-hardened webhook dispatcher settings (Phase 11).
    pub plugins: PluginsConfig,
    /// Logging and metrics settings.
    pub observability: ObservabilityConfig,
}

/// Listener configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
    /// Socket address to bind (`ip:port`).
    pub listen: String,
    /// Publicly reachable base URL.
    pub public_url: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:8443".into(),
            public_url: "http://127.0.0.1:8443".into(),
        }
    }
}

/// TLS configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TlsConfig {
    /// TLS mode: `off` (dev/reverse proxy), `files`, or `acme`.
    pub mode: TlsMode,
    /// Path to PEM certificate chain.
    pub cert: Option<String>,
    /// Path to PEM private key.
    pub key: Option<String>,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            mode: TlsMode::Off,
            cert: None,
            key: None,
        }
    }
}

/// Supported TLS modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TlsMode {
    /// Terminate TLS upstream or run plain HTTP/WS locally.
    Off,
    /// Load certificate and private key from disk.
    Files,
    /// Reserved for ACME automation (later phase).
    Acme,
}

/// Storage configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct StorageConfig {
    /// Database backend (`sqlite` or `postgres`).
    pub backend: StorageBackend,
    /// Connection URL.
    pub url: String,
    /// Maximum pool connections.
    pub max_connections: u32,
    /// Minimum idle pool connections for PostgreSQL (Phase 10).
    pub postgres_min_connections: u32,
    /// Pool connection acquire timeout in seconds for PostgreSQL (Phase 10).
    pub postgres_acquire_timeout_secs: u64,
    /// Periodic SQLite `PRAGMA wal_checkpoint(PASSIVE)` interval in seconds (`0` disables).
    pub wal_checkpoint_interval_secs: u64,
    /// Enable PostgreSQL `LISTEN/NOTIFY` multi-node pub/sub bus (Phase 10).
    pub listen_notify_enabled: bool,
    /// PostgreSQL `LISTEN/NOTIFY` channel name.
    pub listen_notify_channel: String,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            backend: StorageBackend::Sqlite,
            url: "sqlite://data/stentor.db?mode=rwc".into(),
            max_connections: 16,
            postgres_min_connections: 1,
            postgres_acquire_timeout_secs: 10,
            wal_checkpoint_interval_secs: 60,
            listen_notify_enabled: false,
            listen_notify_channel: "stentor_events".into(),
        }
    }
}

/// Supported database backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StorageBackend {
    /// Embedded SQLite WAL database (solo default).
    Sqlite,
    /// PostgreSQL database (scale-out).
    Postgres,
}

/// Mailbox retention classes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MailboxConfig {
    /// Default unacked application message TTL in days.
    pub message_ttl_days: u32,
    /// Independent MLS handshake/commit retention window in days.
    pub handshake_ttl_days: u32,
}

impl Default for MailboxConfig {
    fn default() -> Self {
        Self {
            message_ttl_days: 30,
            handshake_ttl_days: 180,
        }
    }
}

/// Authentication configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthConfig {
    /// Account registration mode (`open`, `invite-only`, `closed`).
    pub registration: RegistrationMode,
    /// Session token lifetime in days.
    pub token_ttl_days: u32,
    /// Minimum password length for password registration.
    pub min_password_len: usize,
    /// Allow registering new accounts via HTTP `/v1/auth/register`.
    pub methods: Vec<String>,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            registration: RegistrationMode::InviteOnly,
            token_ttl_days: 90,
            min_password_len: 10,
            methods: vec!["password".into(), "invite".into()],
        }
    }
}

/// Registration policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RegistrationMode {
    /// Anyone may create an account.
    Open,
    /// A valid invite code is required.
    InviteOnly,
    /// Registration is disabled; use CLI `stentor user add`.
    Closed,
}

/// Gateway runtime limits.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GatewayConfig {
    /// Maximum incoming/outgoing protobuf frame size in bytes.
    pub max_frame_bytes: usize,
    /// Per-connection WebSocket read buffer capacity in bytes (default: 8 KiB).
    pub ws_read_buffer_bytes: usize,
    /// Per-connection WebSocket write buffer target size in bytes (default: 8 KiB).
    pub ws_write_buffer_bytes: usize,
    /// Maximum queued outbound frames per connection before applying backpressure.
    pub max_outbound_window: usize,
    /// Maximum concurrent WebSocket connections.
    pub max_connections: usize,
    /// Idle heartbeat interval in seconds.
    pub heartbeat_interval_secs: u64,
    /// Connection close timeout if client stops responding to heartbeats.
    pub idle_timeout_secs: u64,
    /// Max auth/WS requests per second per IP before rate limiting.
    pub rate_limit_per_sec: u32,
    /// Burst size for per-IP rate limiter.
    pub rate_limit_burst: u32,
    /// Maximum items returned in a single `SyncBatch`.
    pub max_sync_items: u32,
    /// Maximum total ciphertext bytes returned in a single `SyncBatch`.
    pub max_sync_bytes: u32,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            max_frame_bytes: 256 * 1024,
            ws_read_buffer_bytes: 8 * 1024,
            ws_write_buffer_bytes: 8 * 1024,
            max_outbound_window: 128,
            max_connections: 10_000,
            heartbeat_interval_secs: 30,
            idle_timeout_secs: 90,
            rate_limit_per_sec: 50,
            rate_limit_burst: 100,
            max_sync_items: 100,
            max_sync_bytes: 1024 * 1024,
        }
    }
}

/// Global deployment caps.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LimitsConfig {
    /// Maximum group size.
    pub max_group_size: usize,
    /// Member count threshold above which individual group receipts default off.
    pub group_receipt_cap: usize,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_group_size: 1024,
            group_receipt_cap: 64,
        }
    }
}

/// Encrypted blob storage configuration (Phase 5 media & files + Phase 10 S3-protocol adapter).
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BlobsConfig {
    /// Blob backend identifier (`"disk"` or `"s3"`).
    pub backend: String,
    /// Filesystem root directory for sharded encrypted blobs (used when `backend = "disk"`).
    pub path: String,
    /// Default blob retention TTL in days before GC eligibility.
    pub ttl_days: u32,
    /// Grace window in hours after `ref_count` reaches 0 before physical GC deletion.
    pub gc_grace_hours: u32,
    /// Maximum allowed single encrypted blob size in MiB.
    pub max_blob_mb: u64,
    /// Maximum cumulative encrypted blob storage quota per account in MiB.
    pub account_quota_mb: u64,
    /// Call `sync_all()` on finalization before atomic rename for durability.
    pub fsync: bool,
    /// When `fsync` is `true`, also call `sync_all()` on `begin` and every `put_chunk`
    /// (default: `false` to avoid per-chunk SSD flush jitter while keeping atomic finalize durability).
    pub fsync_per_chunk: bool,
    /// Maximum allowed chunk size in bytes for `PATCH /v1/blobs/{id}`.
    pub chunk_max_bytes: usize,
    /// Lifetime in seconds for minted short-lived blob capability tokens.
    pub capability_ttl_secs: u64,
    /// Optional S3-compatible endpoint URL (e.g. `https://garage.example.com`).
    pub s3_endpoint: Option<String>,
    /// Optional S3 bucket name for ciphertext blobs.
    pub s3_bucket: Option<String>,
    /// S3 signing region (default: `"us-east-1"`).
    pub s3_region: String,
    /// S3 access key ID (load via env; redacted in `Debug`).
    pub s3_access_key: Option<String>,
    /// S3 secret access key (load via env; redacted in `Debug`).
    pub s3_secret_key: Option<String>,
    /// Use path-style S3 URLs (`/{bucket}/{key}` — recommended for Garage/SeaweedFS/MinIO).
    pub s3_path_style: bool,
    /// Allow loopback/private S3 endpoints (default: `false`; SSRF guard).
    pub s3_allow_private_endpoints: bool,
}

impl std::fmt::Debug for BlobsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlobsConfig")
            .field("backend", &self.backend)
            .field("path", &self.path)
            .field("ttl_days", &self.ttl_days)
            .field("gc_grace_hours", &self.gc_grace_hours)
            .field("max_blob_mb", &self.max_blob_mb)
            .field("account_quota_mb", &self.account_quota_mb)
            .field("fsync", &self.fsync)
            .field("fsync_per_chunk", &self.fsync_per_chunk)
            .field("chunk_max_bytes", &self.chunk_max_bytes)
            .field("capability_ttl_secs", &self.capability_ttl_secs)
            .field("s3_endpoint", &self.s3_endpoint)
            .field("s3_bucket", &self.s3_bucket)
            .field("s3_region", &self.s3_region)
            .field(
                "s3_access_key",
                &self.s3_access_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "s3_secret_key",
                &self.s3_secret_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("s3_path_style", &self.s3_path_style)
            .field(
                "s3_allow_private_endpoints",
                &self.s3_allow_private_endpoints,
            )
            .finish()
    }
}

impl Default for BlobsConfig {
    fn default() -> Self {
        Self {
            backend: "disk".into(),
            path: "data/blobs".into(),
            ttl_days: 30,
            gc_grace_hours: 24,
            max_blob_mb: 2048,
            account_quota_mb: 4096,
            fsync: true,
            fsync_per_chunk: false,
            chunk_max_bytes: 4 * 1024 * 1024,
            capability_ttl_secs: 300,
            s3_endpoint: None,
            s3_bucket: None,
            s3_region: "us-east-1".into(),
            s3_access_key: None,
            s3_secret_key: None,
            s3_path_style: true,
            s3_allow_private_endpoints: false,
        }
    }
}

/// Supported TLS modes for embedded TURN-over-TLS (TURNS).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnsMode {
    /// Serve TURNS on dedicated port `:5349` (default; avoids sharing `:443` with HTTPS/WSS).
    Port5349,
    /// Serve TURNS directly on `:443` on a dedicated secondary IP or hostname.
    DedicatedIp443,
    /// Route TURNS behind an external L4 SNI/ALPN multiplexer sharing `:443`.
    ExternalSniMux,
    /// Disable embedded TURNS listener (UDP/TCP `:3478` or external coturn only).
    Off,
}

/// 1:1 call signaling and embedded STUN/TURN configuration (Phase 6).
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CallsConfig {
    /// Enable the embedded STUN/TURN server.
    pub turn_enabled: bool,
    /// UDP bind address for STUN/TURN (`ip:port`).
    pub turn_listen_udp: String,
    /// TCP bind address for STUN/TURN (`ip:port`).
    pub turn_listen_tcp: String,
    /// TURNS TLS topology mode (`port_5349`, `dedicated_ip_443`, `external_sni_mux`, `off`).
    pub turns_mode: TurnsMode,
    /// Bind address for the TURNS TLS listener (`ip:port`).
    pub turns_listen: String,
    /// Publicly advertised reflexive/relay IP address for TURN allocations.
    pub public_ip: String,
    /// Authentication realm for TURN long-term/ephemeral credentials.
    pub realm: String,
    /// Ephemeral `draft-uberti-behave-turn-rest-00` credential TTL in seconds.
    pub credential_ttl_secs: u64,
    /// Inclusive UDP port range `[min, max]` reserved for TURN relay allocations.
    pub udp_port_range: [u16; 2],
    /// Maximum concurrent global TURN allocations (default: 256).
    pub turn_max_allocations: usize,
    /// Maximum concurrent TURN allocations per authenticated account (default: 64).
    pub turn_max_allocations_per_account: usize,
    /// Maximum concurrent TURN allocations per client IP address (default: 64).
    pub turn_max_allocations_per_ip: usize,
    /// Maximum relayed bytes per second per allocation (`0` = unlimited, default: 16 MiB/s).
    pub turn_max_bytes_per_sec: u64,
    /// Maximum relayed packets per second per allocation (`0` = unlimited, default: 5,000 pps).
    pub turn_max_pps: u64,
    /// Explicitly allow loopback/private/link-local peer IPs in `CREATE_PERMISSION`/`CHANNEL_BIND`.
    /// Defaults to `false`; automatically allowed when `public_ip` is loopback for local dev/tests.
    pub turn_allow_private_peers: bool,
    /// Incoming 1:1 ring timeout in seconds before transitioning to `Missed`.
    pub ring_timeout_secs: u64,
    /// Shared HMAC secret for ephemeral TURN credentials.
    /// Load via environment (`STENTOR__CALLS__TURN_SHARED_SECRET`) or file; never commit secrets.
    /// When `None`, the server generates an ephemeral CSPRNG secret at startup.
    pub turn_shared_secret: Option<String>,
}

impl std::fmt::Debug for CallsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallsConfig")
            .field("turn_enabled", &self.turn_enabled)
            .field("turn_listen_udp", &self.turn_listen_udp)
            .field("turn_listen_tcp", &self.turn_listen_tcp)
            .field("turns_mode", &self.turns_mode)
            .field("turns_listen", &self.turns_listen)
            .field("public_ip", &self.public_ip)
            .field("realm", &self.realm)
            .field("credential_ttl_secs", &self.credential_ttl_secs)
            .field("udp_port_range", &self.udp_port_range)
            .field("turn_max_allocations", &self.turn_max_allocations)
            .field(
                "turn_max_allocations_per_account",
                &self.turn_max_allocations_per_account,
            )
            .field(
                "turn_max_allocations_per_ip",
                &self.turn_max_allocations_per_ip,
            )
            .field("turn_max_bytes_per_sec", &self.turn_max_bytes_per_sec)
            .field("turn_max_pps", &self.turn_max_pps)
            .field("turn_allow_private_peers", &self.turn_allow_private_peers)
            .field("ring_timeout_secs", &self.ring_timeout_secs)
            .field(
                "turn_shared_secret",
                &self.turn_shared_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl Default for CallsConfig {
    fn default() -> Self {
        Self {
            turn_enabled: true,
            turn_listen_udp: "0.0.0.0:3478".into(),
            turn_listen_tcp: "0.0.0.0:3478".into(),
            turns_mode: TurnsMode::Port5349,
            turns_listen: "0.0.0.0:5349".into(),
            public_ip: "127.0.0.1".into(),
            realm: "stentor.local".into(),
            credential_ttl_secs: 3600,
            udp_port_range: [50000, 50999],
            turn_max_allocations: 256,
            turn_max_allocations_per_account: 64,
            turn_max_allocations_per_ip: 64,
            turn_max_bytes_per_sec: 16 * 1024 * 1024,
            turn_max_pps: 5_000,
            turn_allow_private_peers: false,
            ring_timeout_secs: 45,
            turn_shared_secret: None,
        }
    }
}

/// Single-node SFU configuration for group calls and screen sharing (Phase 7).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SfuConfig {
    /// Enable the embedded single-node SFU.
    pub enabled: bool,
    /// UDP bind address for SFU WebRTC media (`ip:port`).
    pub listen_udp: String,
    /// Public IP advertised in SFU ICE candidates.
    pub public_ip: String,
    /// Maximum concurrent group call rooms hosted on this node.
    pub max_rooms: usize,
    /// Maximum concurrent participants allowed in a single room.
    pub max_participants_per_room: usize,
    /// Default `last-N` active speaker video streams forwarded per subscriber.
    pub last_n: usize,
    /// Maximum packets retained per publisher track in the NACK retransmission cache.
    pub nack_cache_packets: usize,
    /// SFrame epoch transition grace window in milliseconds (RFC 9605 / ADR-0015).
    pub sframe_epoch_grace_ms: u64,
    /// Minimum interval between PLI requests sent to a publisher track (ms).
    pub pli_cooldown_ms: u64,
}

impl Default for SfuConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_udp: "0.0.0.0:3480".into(),
            public_ip: "127.0.0.1".into(),
            max_rooms: 128,
            max_participants_per_room: 50,
            last_n: 9,
            nack_cache_packets: 256,
            sframe_epoch_grace_ms: 5_000,
            pli_cooldown_ms: 250,
        }
    }
}

/// Content-free push notification dispatcher configuration (Phase 9).
///
/// All third-party push adapters (FCM, APNs) are optional and off by default.
/// Payloads dispatched through any provider MUST remain strictly content-free:
/// only opaque wake signals, never plaintext, sender names, or group names.
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PushConfig {
    /// Enable server-side content-free push dispatch.
    pub enabled: bool,
    /// Enabled push provider names (`"webpush"`, `"unifiedpush"`, `"fcm"`, `"apns"`).
    pub providers: Vec<String>,
    /// Per-device coalescing window in milliseconds to prevent wake storms on bursts.
    pub coalesce_window_ms: u64,
    /// Default push TTL in seconds when not overridden by the wake event.
    pub default_ttl_secs: u32,
    /// Outbound HTTP timeout in seconds for push provider requests.
    pub http_timeout_secs: u64,
    /// Maximum retry attempts for transient 5xx/transport errors.
    pub max_retries: u32,
    /// Allow loopback/private/link-local push endpoints (default: `false`; SSRF guard).
    /// Enable only for local development or integration tests with mock HTTP receivers.
    pub allow_private_endpoints: bool,
    /// VAPID P-256 uncompressed public key (base64url) for Web Push (RFC 8292).
    pub push_vapid_public_key: Option<String>,
    /// VAPID P-256 private scalar (base64url) for Web Push (RFC 8292). Redacted in `Debug`.
    pub push_vapid_private_key: Option<String>,
    /// VAPID contact subject URI (e.g. `mailto:admin@example.com`).
    pub push_vapid_subject: Option<String>,
    /// Enable the UnifiedPush HTTP POST distributor adapter.
    pub push_unifiedpush_enabled: bool,
    /// Maximum accepted UnifiedPush endpoint URL length in bytes.
    pub push_unifiedpush_max_endpoint_bytes: usize,
    /// Enable the optional FCM HTTP v1 adapter (off by default).
    pub push_fcm_enabled: bool,
    /// Google Cloud / Firebase project ID for FCM HTTP v1.
    pub push_fcm_project_id: Option<String>,
    /// Optional FCM HTTP v1 endpoint URL override (e.g. for local mock testing).
    pub push_fcm_endpoint_url: Option<String>,
    /// OAuth2 bearer token for FCM HTTP v1 (load via env; redacted in `Debug`).
    pub push_fcm_bearer_token: Option<String>,
    /// Optional path to an FCM service-account JSON file.
    pub push_fcm_service_account_path: Option<String>,
    /// Enable the optional APNs adapter (off by default).
    pub push_apns_enabled: bool,
    /// Optional APNs endpoint URL override (e.g. for local mock testing).
    pub push_apns_endpoint_url: Option<String>,
    /// APNs bundle topic (`apns-topic` header, e.g. `com.example.stentor`).
    pub push_apns_topic: Option<String>,
    /// Apple Developer Team ID (`iss` claim in APNs ES256 JWT).
    pub push_apns_team_id: Option<String>,
    /// Apple APNs Auth Key ID (`kid` header in APNs ES256 JWT).
    pub push_apns_key_id: Option<String>,
    /// PEM-encoded PKCS#8 P-256 private key for signing APNs JWTs (redacted in `Debug`).
    pub push_apns_private_key_pem: Option<String>,
    /// Optional pre-signed APNs bearer JWT override for testing (redacted in `Debug`).
    pub push_apns_bearer_token: Option<String>,
    /// Use APNs sandbox gateway when `push_apns_endpoint_url` is unset.
    pub push_apns_sandbox: bool,
}

impl std::fmt::Debug for PushConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushConfig")
            .field("enabled", &self.enabled)
            .field("providers", &self.providers)
            .field("coalesce_window_ms", &self.coalesce_window_ms)
            .field("default_ttl_secs", &self.default_ttl_secs)
            .field("http_timeout_secs", &self.http_timeout_secs)
            .field("max_retries", &self.max_retries)
            .field("allow_private_endpoints", &self.allow_private_endpoints)
            .field("push_vapid_public_key", &self.push_vapid_public_key)
            .field(
                "push_vapid_private_key",
                &self.push_vapid_private_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("push_vapid_subject", &self.push_vapid_subject)
            .field("push_unifiedpush_enabled", &self.push_unifiedpush_enabled)
            .field(
                "push_unifiedpush_max_endpoint_bytes",
                &self.push_unifiedpush_max_endpoint_bytes,
            )
            .field("push_fcm_enabled", &self.push_fcm_enabled)
            .field("push_fcm_project_id", &self.push_fcm_project_id)
            .field("push_fcm_endpoint_url", &self.push_fcm_endpoint_url)
            .field(
                "push_fcm_bearer_token",
                &self.push_fcm_bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "push_fcm_service_account_path",
                &self.push_fcm_service_account_path,
            )
            .field("push_apns_enabled", &self.push_apns_enabled)
            .field("push_apns_endpoint_url", &self.push_apns_endpoint_url)
            .field("push_apns_topic", &self.push_apns_topic)
            .field("push_apns_team_id", &self.push_apns_team_id)
            .field("push_apns_key_id", &self.push_apns_key_id)
            .field(
                "push_apns_private_key_pem",
                &self
                    .push_apns_private_key_pem
                    .as_ref()
                    .map(|_| "[REDACTED]"),
            )
            .field(
                "push_apns_bearer_token",
                &self.push_apns_bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("push_apns_sandbox", &self.push_apns_sandbox)
            .finish()
    }
}

impl Default for PushConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            providers: vec!["webpush".into(), "unifiedpush".into()],
            coalesce_window_ms: 2_000,
            default_ttl_secs: 86_400,
            http_timeout_secs: 10,
            max_retries: 2,
            allow_private_endpoints: false,
            push_vapid_public_key: None,
            push_vapid_private_key: None,
            push_vapid_subject: None,
            push_unifiedpush_enabled: true,
            push_unifiedpush_max_endpoint_bytes: 2048,
            push_fcm_enabled: false,
            push_fcm_project_id: None,
            push_fcm_endpoint_url: None,
            push_fcm_bearer_token: None,
            push_fcm_service_account_path: None,
            push_apns_enabled: false,
            push_apns_endpoint_url: None,
            push_apns_topic: None,
            push_apns_team_id: None,
            push_apns_key_id: None,
            push_apns_private_key_pem: None,
            push_apns_bearer_token: None,
            push_apns_sandbox: true,
        }
    }
}

/// Admin API and web console configuration (Phase 10).
///
/// Blind server invariant: admin endpoints expose ONLY operational metadata,
/// account counts, invite management, and audit entries — never message plaintext,
/// E2EE keys, or recovery blobs.
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AdminConfig {
    /// Enable `/v1/admin/*` HTTP routes (off by default).
    pub admin_enabled: bool,
    /// SHA-256 hex digest of the full-privilege admin bearer token (redacted in `Debug`).
    pub admin_token_hash: Option<String>,
    /// Optional SHA-256 hex digest of a read-only/invite operator token (RBAC; redacted in `Debug`).
    pub admin_operator_token_hash: Option<String>,
    /// Maximum audit log entries retained before pruning.
    pub admin_max_audit_entries: u64,
}

impl std::fmt::Debug for AdminConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminConfig")
            .field("admin_enabled", &self.admin_enabled)
            .field(
                "admin_token_hash",
                &self.admin_token_hash.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "admin_operator_token_hash",
                &self
                    .admin_operator_token_hash
                    .as_ref()
                    .map(|_| "[REDACTED]"),
            )
            .field("admin_max_audit_entries", &self.admin_max_audit_entries)
            .finish()
    }
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            admin_enabled: false,
            admin_token_hash: None,
            admin_operator_token_hash: None,
            admin_max_audit_entries: 100_000,
        }
    }
}

/// Privacy hardening configuration (Phase 10: sealed sender, message franking, audit retention).
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PrivacyConfig {
    /// Enable sealed-sender stripping of sender identifiers on `Deliver` and routing logs.
    pub sealed_sender_enabled: bool,
    /// Enable HMAC-commitment message franking binding tags on message delivery.
    pub franking_enabled: bool,
    /// Optional 32-byte (64 hex chars) HMAC-SHA256 franking key (redacted in `Debug`).
    /// When `None` and `franking_enabled = true`, an ephemeral CSPRNG key is generated at startup.
    pub franking_key_hex: Option<String>,
    /// Retention period in days for tamper-evident audit log entries.
    pub audit_retention_days: u32,
}

impl std::fmt::Debug for PrivacyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivacyConfig")
            .field("sealed_sender_enabled", &self.sealed_sender_enabled)
            .field("franking_enabled", &self.franking_enabled)
            .field(
                "franking_key_hex",
                &self.franking_key_hex.as_ref().map(|_| "[REDACTED]"),
            )
            .field("audit_retention_days", &self.audit_retention_days)
            .finish()
    }
}

impl Default for PrivacyConfig {
    fn default() -> Self {
        Self {
            sealed_sender_enabled: false,
            franking_enabled: false,
            franking_key_hex: None,
            audit_retention_days: 90,
        }
    }
}

/// Encrypted backup and restore defaults (Phase 10).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BackupConfig {
    /// Default directory for encrypted backup archives.
    pub default_path: String,
    /// Suggested number of backup snapshots to retain.
    pub retention_count: usize,
}

impl Default for BackupConfig {
    fn default() -> Self {
        Self {
            default_path: "data/backups".into(),
            retention_count: 7,
        }
    }
}

/// Configuration for a single outbound metadata-only webhook endpoint (Phase 11).
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WebhookEndpointConfig {
    /// Stable webhook identifier.
    pub id: String,
    /// Destination HTTP/HTTPS URL (SSRF-validated before every delivery).
    pub url: String,
    /// HMAC-SHA256 signing secret (redacted in `Debug`).
    pub secret: String,
    /// Optional event-kind filter (empty = all metadata events).
    pub events: Vec<String>,
    /// Whether this endpoint is active.
    pub enabled: bool,
}

impl std::fmt::Debug for WebhookEndpointConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookEndpointConfig")
            .field("id", &self.id)
            .field("url", &self.url)
            .field("secret", &"[REDACTED]")
            .field("events", &self.events)
            .field("enabled", &self.enabled)
            .finish()
    }
}

impl Default for WebhookEndpointConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            url: String::new(),
            secret: String::new(),
            events: Vec::new(),
            enabled: true,
        }
    }
}

/// Metadata-only Plugin API and SSRF-hardened webhook dispatcher configuration (Phase 11).
///
/// Off by default. Plugins and webhooks NEVER receive message plaintext or keys.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PluginsConfig {
    /// Enable the plugin and webhook event dispatcher.
    pub enabled: bool,
    /// Maximum registered webhook endpoints.
    pub max_webhooks: usize,
    /// Outbound webhook HTTP timeout in seconds.
    pub webhook_timeout_secs: u64,
    /// Maximum retry attempts after transient errors.
    pub webhook_max_retries: u32,
    /// Base exponential backoff delay in milliseconds.
    pub webhook_backoff_base_ms: u64,
    /// Maximum dead-letter records retained in memory.
    pub dead_letter_capacity: usize,
    /// Allow loopback/private/link-local webhook endpoints (default: `false`; SSRF guard).
    pub allow_private_endpoints: bool,
    /// Statically configured webhook endpoints.
    pub webhooks: Vec<WebhookEndpointConfig>,
}

impl Default for PluginsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_webhooks: 64,
            webhook_timeout_secs: 10,
            webhook_max_retries: 3,
            webhook_backoff_base_ms: 200,
            dead_letter_capacity: 1_000,
            allow_private_endpoints: false,
            webhooks: Vec::new(),
        }
    }
}

/// Observability configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ObservabilityConfig {
    /// Log format (`pretty` or `json`).
    pub log_format: LogFormat,
    /// Default tracing filter string (e.g. `info,stentor=debug`).
    pub log_filter: String,
    /// Enable Prometheus `/metrics` endpoint.
    pub metrics_enabled: bool,
}

impl Default for ObservabilityConfig {
    fn default() -> Self {
        Self {
            log_format: LogFormat::Pretty,
            log_filter: "info,stentor=info".into(),
            metrics_enabled: true,
        }
    }
}

/// Supported log formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LogFormat {
    /// Human-readable log lines.
    Pretty,
    /// Structured JSON log lines.
    Json,
}

impl StentorConfig {
    /// Load configuration from defaults, optional TOML file, and `STENTOR__` env overrides.
    pub fn load(config_path: Option<&Path>) -> Result<Self> {
        let mut figment = Figment::from(Serialized::defaults(Self::default()));
        if let Some(path) = config_path {
            figment = figment.merge(Toml::file(path));
        }
        figment = figment.merge(Env::prefixed("STENTOR__").split("__"));
        let cfg: Self = figment
            .extract()
            .map_err(|e| CoreError::Config(e.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate configuration invariants.
    pub fn validate(&self) -> Result<()> {
        if self.server.listen.trim().is_empty() {
            return Err(CoreError::Config("server.listen cannot be empty".into()));
        }
        if self.gateway.max_frame_bytes < 1024 {
            return Err(CoreError::Config(
                "gateway.max_frame_bytes must be at least 1024".into(),
            ));
        }
        if self.gateway.ws_read_buffer_bytes < 1024 {
            return Err(CoreError::Config(
                "gateway.ws_read_buffer_bytes must be at least 1024".into(),
            ));
        }
        if self.gateway.max_outbound_window == 0 {
            return Err(CoreError::Config(
                "gateway.max_outbound_window must be >= 1".into(),
            ));
        }
        if self.gateway.max_connections == 0 {
            return Err(CoreError::Config(
                "gateway.max_connections must be >= 1".into(),
            ));
        }
        if self.auth.min_password_len < 8 {
            return Err(CoreError::Config(
                "auth.min_password_len must be at least 8".into(),
            ));
        }
        if self.mailbox.message_ttl_days == 0 {
            return Err(CoreError::Config(
                "mailbox.message_ttl_days must be >= 1".into(),
            ));
        }
        if self.mailbox.handshake_ttl_days < self.mailbox.message_ttl_days {
            return Err(CoreError::Config(
                "mailbox.handshake_ttl_days must be >= mailbox.message_ttl_days".into(),
            ));
        }
        if self.tls.mode == TlsMode::Files && (self.tls.cert.is_none() || self.tls.key.is_none()) {
            return Err(CoreError::Config(
                "tls.mode = 'files' requires both tls.cert and tls.key".into(),
            ));
        }
        if self.blobs.path.trim().is_empty() {
            return Err(CoreError::Config("blobs.path cannot be empty".into()));
        }
        if self.blobs.ttl_days == 0 {
            return Err(CoreError::Config("blobs.ttl_days must be >= 1".into()));
        }
        if self.blobs.max_blob_mb == 0 {
            return Err(CoreError::Config("blobs.max_blob_mb must be >= 1".into()));
        }
        if self.blobs.chunk_max_bytes == 0 {
            return Err(CoreError::Config(
                "blobs.chunk_max_bytes must be >= 1".into(),
            ));
        }
        if self.blobs.capability_ttl_secs == 0 {
            return Err(CoreError::Config(
                "blobs.capability_ttl_secs must be >= 1".into(),
            ));
        }
        if self.calls.ring_timeout_secs == 0 {
            return Err(CoreError::Config(
                "calls.ring_timeout_secs must be >= 1".into(),
            ));
        }
        if self.calls.turn_enabled {
            if self.calls.turn_listen_udp.trim().is_empty() {
                return Err(CoreError::Config(
                    "calls.turn_listen_udp cannot be empty when turn_enabled = true".into(),
                ));
            }
            if self.calls.turn_listen_tcp.trim().is_empty() {
                return Err(CoreError::Config(
                    "calls.turn_listen_tcp cannot be empty when turn_enabled = true".into(),
                ));
            }
            if self.calls.turns_mode != TurnsMode::Off && self.calls.turns_listen.trim().is_empty()
            {
                return Err(CoreError::Config(
                    "calls.turns_listen cannot be empty when turns_mode != 'off'".into(),
                ));
            }
            if self.calls.public_ip.trim().is_empty() {
                return Err(CoreError::Config(
                    "calls.public_ip cannot be empty when turn_enabled = true".into(),
                ));
            }
            if self.calls.realm.trim().is_empty() {
                return Err(CoreError::Config(
                    "calls.realm cannot be empty when turn_enabled = true".into(),
                ));
            }
            if self.calls.credential_ttl_secs == 0 {
                return Err(CoreError::Config(
                    "calls.credential_ttl_secs must be >= 1".into(),
                ));
            }
            let [min_port, max_port] = self.calls.udp_port_range;
            if min_port == 0 || min_port > max_port {
                return Err(CoreError::Config(
                    "calls.udp_port_range must satisfy 1 <= min <= max".into(),
                ));
            }
            if self.calls.turn_max_allocations == 0
                || self.calls.turn_max_allocations_per_account == 0
                || self.calls.turn_max_allocations_per_ip == 0
            {
                return Err(CoreError::Config(
                    "calls TURN allocation caps must be >= 1".into(),
                ));
            }
        }
        if let Some(secret) = &self.calls.turn_shared_secret
            && secret.trim().is_empty()
        {
            return Err(CoreError::Config(
                "calls.turn_shared_secret cannot be empty when set".into(),
            ));
        }
        if self.sfu.enabled {
            if self.sfu.listen_udp.trim().is_empty() {
                return Err(CoreError::Config(
                    "sfu.listen_udp cannot be empty when enabled = true".into(),
                ));
            }
            if self.sfu.public_ip.trim().is_empty() {
                return Err(CoreError::Config(
                    "sfu.public_ip cannot be empty when enabled = true".into(),
                ));
            }
            if self.sfu.max_rooms == 0 || self.sfu.max_participants_per_room == 0 {
                return Err(CoreError::Config(
                    "sfu room and participant caps must be >= 1".into(),
                ));
            }
            if self.sfu.last_n == 0 {
                return Err(CoreError::Config("sfu.last_n must be >= 1".into()));
            }
        }
        if self.push.http_timeout_secs == 0 {
            return Err(CoreError::Config(
                "push.http_timeout_secs must be >= 1".into(),
            ));
        }
        if self.push.default_ttl_secs == 0 {
            return Err(CoreError::Config(
                "push.default_ttl_secs must be >= 1".into(),
            ));
        }
        if self.push.push_unifiedpush_max_endpoint_bytes < 64 {
            return Err(CoreError::Config(
                "push.push_unifiedpush_max_endpoint_bytes must be >= 64".into(),
            ));
        }
        if self.push.push_vapid_private_key.is_some()
            && self
                .push
                .push_vapid_subject
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
        {
            return Err(CoreError::Config(
                "push.push_vapid_subject is required when push_vapid_private_key is set".into(),
            ));
        }
        if let Some(tok) = &self.push.push_fcm_bearer_token
            && tok.trim().is_empty()
        {
            return Err(CoreError::Config(
                "push.push_fcm_bearer_token cannot be empty when set".into(),
            ));
        }
        if let Some(pem) = &self.push.push_apns_private_key_pem
            && pem.trim().is_empty()
        {
            return Err(CoreError::Config(
                "push.push_apns_private_key_pem cannot be empty when set".into(),
            ));
        }
        if self.blobs.backend != "disk" && self.blobs.backend != "s3" {
            return Err(CoreError::Config(
                "blobs.backend must be 'disk' or 's3'".into(),
            ));
        }
        if self.blobs.backend == "s3"
            && (self
                .blobs
                .s3_endpoint
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
                || self
                    .blobs
                    .s3_bucket
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty()))
        {
            return Err(CoreError::Config(
                "blobs.backend = 's3' requires blobs.s3_endpoint and blobs.s3_bucket".into(),
            ));
        }
        if self.storage.listen_notify_enabled
            && self.storage.listen_notify_channel.trim().is_empty()
        {
            return Err(CoreError::Config(
                "storage.listen_notify_channel cannot be empty when enabled".into(),
            ));
        }
        if self.admin.admin_enabled
            && self
                .admin
                .admin_token_hash
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
        {
            return Err(CoreError::Config(
                "admin.admin_token_hash is required when admin.admin_enabled = true".into(),
            ));
        }
        if self.privacy.audit_retention_days == 0 {
            return Err(CoreError::Config(
                "privacy.audit_retention_days must be >= 1".into(),
            ));
        }
        if self.plugins.max_webhooks == 0 {
            return Err(CoreError::Config(
                "plugins.max_webhooks must be >= 1".into(),
            ));
        }
        if self.plugins.webhook_timeout_secs == 0 {
            return Err(CoreError::Config(
                "plugins.webhook_timeout_secs must be >= 1".into(),
            ));
        }
        if self.plugins.webhooks.len() > self.plugins.max_webhooks {
            return Err(CoreError::Config(
                "plugins.webhooks exceeds plugins.max_webhooks".into(),
            ));
        }
        for wh in &self.plugins.webhooks {
            if wh.id.trim().is_empty() || wh.url.trim().is_empty() {
                return Err(CoreError::Config(
                    "plugins.webhooks entries require non-empty id and url".into(),
                ));
            }
            if wh.secret.trim().is_empty() {
                return Err(CoreError::Config(
                    "plugins.webhooks entries require non-empty HMAC secret".into(),
                ));
            }
        }
        Ok(())
    }

    /// Render a default commented TOML configuration file for `stentor init`.
    #[must_use]
    pub fn render_default_toml(&self) -> String {
        toml::to_string_pretty(self).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn default_config_is_valid_and_renders_toml() {
        let cfg = StentorConfig::default();
        cfg.validate().expect("valid default");
        let rendered = cfg.render_default_toml();
        let mut tmp = tempfile::NamedTempFile::new().expect("temp");
        tmp.write_all(rendered.as_bytes()).expect("write");
        let reloaded = StentorConfig::load(Some(tmp.path())).expect("reload");
        assert_eq!(reloaded.server.listen, cfg.server.listen);
        assert_eq!(reloaded.mailbox.handshake_ttl_days, 180);
    }

    #[test]
    fn rejects_handshake_ttl_shorter_than_message_ttl() {
        let mut cfg = StentorConfig::default();
        cfg.mailbox.message_ttl_days = 30;
        cfg.mailbox.handshake_ttl_days = 7;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn blobs_config_defaults_and_serde_backcompat() {
        let cfg = StentorConfig::default();
        assert_eq!(cfg.blobs.path, "data/blobs");
        assert_eq!(cfg.blobs.ttl_days, 30);
        assert_eq!(cfg.blobs.gc_grace_hours, 24);
        assert_eq!(cfg.blobs.max_blob_mb, 2048);
        assert_eq!(cfg.blobs.account_quota_mb, 4096);
        assert!(cfg.blobs.fsync);
        assert!(!cfg.blobs.fsync_per_chunk);
        assert_eq!(cfg.gateway.ws_read_buffer_bytes, 8 * 1024);
        assert_eq!(cfg.gateway.ws_write_buffer_bytes, 8 * 1024);
        assert_eq!(cfg.calls.turn_max_allocations, 256);
        assert_eq!(cfg.calls.turn_max_allocations_per_account, 64);
        assert_eq!(cfg.calls.turn_max_allocations_per_ip, 64);
        assert_eq!(cfg.calls.turn_max_bytes_per_sec, 16 * 1024 * 1024);
        assert_eq!(cfg.calls.turn_max_pps, 5_000);
        assert!(!cfg.calls.turn_allow_private_peers);
        assert_eq!(cfg.blobs.chunk_max_bytes, 4 * 1024 * 1024);
        assert_eq!(cfg.blobs.capability_ttl_secs, 300);

        // Existing TOML without [blobs] still parses with defaults.
        let mut tmp = tempfile::NamedTempFile::new().expect("temp");
        tmp.write_all(b"[server]\nlisten = \"127.0.0.1:9999\"\n")
            .expect("write");
        let loaded = StentorConfig::load(Some(tmp.path())).expect("load");
        assert_eq!(loaded.server.listen, "127.0.0.1:9999");
        assert_eq!(loaded.blobs.path, "data/blobs");
        assert_eq!(loaded.blobs.chunk_max_bytes, 4 * 1024 * 1024);
    }

    #[test]
    fn calls_config_defaults_toml_roundtrip_and_redacts_secret() {
        let cfg = StentorConfig::default();
        assert!(cfg.calls.turn_enabled);
        assert_eq!(cfg.calls.turn_listen_udp, "0.0.0.0:3478");
        assert_eq!(cfg.calls.turn_listen_tcp, "0.0.0.0:3478");
        assert_eq!(cfg.calls.turns_mode, TurnsMode::Port5349);
        assert_eq!(cfg.calls.turns_listen, "0.0.0.0:5349");
        assert_eq!(cfg.calls.public_ip, "127.0.0.1");
        assert_eq!(cfg.calls.realm, "stentor.local");
        assert_eq!(cfg.calls.credential_ttl_secs, 3600);
        assert_eq!(cfg.calls.udp_port_range, [50000, 50999]);
        assert_eq!(cfg.calls.ring_timeout_secs, 45);
        assert!(cfg.calls.turn_shared_secret.is_none());

        // Existing TOML without [calls] still loads with defaults.
        let mut legacy = tempfile::NamedTempFile::new().expect("temp");
        legacy
            .write_all(b"[server]\nlisten = \"127.0.0.1:9999\"\n")
            .expect("write");
        let reloaded = StentorConfig::load(Some(legacy.path())).expect("load");
        assert_eq!(reloaded.calls.turns_mode, TurnsMode::Port5349);
        assert_eq!(reloaded.calls.udp_port_range, [50000, 50999]);

        // Round-trip explicit [calls] with every TurnsMode variant spelling.
        let mut explicit = tempfile::NamedTempFile::new().expect("temp");
        explicit
            .write_all(
                b"[calls]\nturns_mode = \"external_sni_mux\"\nudp_port_range = [49152, 49200]\nring_timeout_secs = 60\n",
            )
            .expect("write");
        let parsed = StentorConfig::load(Some(explicit.path())).expect("load");
        assert_eq!(parsed.calls.turns_mode, TurnsMode::ExternalSniMux);
        assert_eq!(parsed.calls.udp_port_range, [49152, 49200]);
        assert_eq!(parsed.calls.ring_timeout_secs, 60);

        let mut with_secret = cfg;
        with_secret.calls.turn_shared_secret = Some("super-secret-value".into());
        let dbg = format!("{with_secret:?}");
        assert!(!dbg.contains("super-secret-value"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn calls_config_validation_rejects_invalid_values() {
        let mut bad_range = StentorConfig::default();
        bad_range.calls.udp_port_range = [51000, 50000];
        assert!(bad_range.validate().is_err());

        let mut zero_port = StentorConfig::default();
        zero_port.calls.udp_port_range = [0, 50000];
        assert!(zero_port.validate().is_err());

        let mut zero_ring = StentorConfig::default();
        zero_ring.calls.ring_timeout_secs = 0;
        assert!(zero_ring.validate().is_err());

        let mut zero_ttl = StentorConfig::default();
        zero_ttl.calls.credential_ttl_secs = 0;
        assert!(zero_ttl.validate().is_err());

        let mut empty_turns = StentorConfig::default();
        empty_turns.calls.turns_listen = "  ".into();
        assert!(empty_turns.validate().is_err());

        // Allowed when turns_mode is Off.
        empty_turns.calls.turns_mode = TurnsMode::Off;
        assert!(empty_turns.validate().is_ok());

        let mut empty_secret = StentorConfig::default();
        empty_secret.calls.turn_shared_secret = Some("   ".into());
        assert!(empty_secret.validate().is_err());
    }
}
