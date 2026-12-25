//! SSRF-hardened outbound metadata-only webhook dispatcher (Phase 11).
//!
//! Built directly on `hyper` + `tokio-rustls` + `webpki-roots` (matching
//! `crate::server::push_providers::http_client`) so no additional HTTP stack is
//! added. Every outbound delivery:
//! - Enforces [`PluginEvent::validate_metadata_only`] before serializing,
//!   signing, or connecting (blind-server invariant).
//! - Allows only `http` / `https` URLs with no userinfo or fragment.
//! - Resolves DNS once, checks **every** resolved IP against
//!   [`is_forbidden_webhook_ip`] (reusing
//!   `crate::server::turn::is_forbidden_peer_ip` plus RFC 6598 CGNAT
//!   `100.64.0.0/10`) unless `allow_private_endpoints` is `true`, and connects
//!   directly to the validated `SocketAddr` (mitigating DNS rebinding).
//! - Rejects HTTP redirects (checking `Location` against SSRF rules).
//! - Signs requests with `HMAC-SHA256` over `"{timestamp}.{event_id}.{body}"`
//!   in `X-Stentor-Signature-256: sha256=<hex>`.
//! - Retries transient `5xx` and transport errors with capped exponential
//!   backoff up to `webhook_max_retries`, then records a metadata-only
//!   [`WebhookDeadLetter`] into a bounded ring buffer.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use hmac::{Hmac, KeyInit, Mac};
use http::{HeaderName, HeaderValue, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use sha2::Sha256;
use stentor_core::{
    Clock, MessageId,
    config::{PluginsConfig, WebhookEndpointConfig},
    plugins::{PluginError, PluginEvent, WebhookDeadLetter, WebhookDeliveryStatus},
};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tracing::{info_span, warn};
use zeroize::Zeroizing;

use crate::server::turn::is_forbidden_peer_ip;

type HmacSha256 = Hmac<Sha256>;

/// Delivery timestamp header (Unix epoch seconds).
pub const HEADER_TIMESTAMP: &str = "X-Stentor-Timestamp";
/// Unique event identifier header (UUIDv7).
pub const HEADER_EVENT_ID: &str = "X-Stentor-Event-Id";
/// Event classification header (`PluginEventKind::as_str`).
pub const HEADER_EVENT_KIND: &str = "X-Stentor-Event-Kind";
/// HMAC-SHA256 signature header formatted as `sha256=<lowercase hex>`.
pub const HEADER_SIGNATURE_256: &str = "X-Stentor-Signature-256";

const MAX_RESPONSE_BODY_BYTES: usize = 16 * 1024;
const MAX_BACKOFF_MS: u64 = 30_000;
const MAX_RETRY_SHIFT: u32 = 16;

/// Errors returned by webhook validation, registration, and dispatch.
#[derive(Debug, Error)]
pub enum WebhookError {
    /// Event metadata contained a forbidden plaintext or secret key.
    #[error("webhook event metadata contains forbidden key: {0}")]
    ForbiddenMetadataKey(String),
    /// Target URL or resolved IP was blocked by SSRF policy.
    #[error("webhook endpoint blocked by SSRF policy: {0}")]
    SsrfBlocked(String),
    /// Target URL failed syntactic validation.
    #[error("invalid webhook URL: {0}")]
    InvalidUrl(String),
    /// Webhook dispatcher is disabled.
    #[error("webhook dispatcher is disabled")]
    Disabled,
    /// Endpoint registry reached `max_webhooks`.
    #[error("webhook capacity exceeded (max {0})")]
    CapacityExceeded(usize),
    /// Duplicate webhook identifier.
    #[error("webhook '{0}' is already registered")]
    DuplicateWebhook(String),
    /// Serialization error.
    #[error("webhook serialization error: {0}")]
    Serialization(String),
    /// Transport failure.
    #[error("webhook transport error: {0}")]
    Transport(String),
}

impl From<PluginError> for WebhookError {
    fn from(value: PluginError) -> Self {
        match value {
            PluginError::ForbiddenMetadataKey(k) => Self::ForbiddenMetadataKey(k),
            PluginError::Disabled => Self::Disabled,
            PluginError::InvalidWebhookTarget(msg) => Self::InvalidUrl(msg),
            PluginError::HookFailed(msg) => Self::Transport(msg),
        }
    }
}

/// Parsed components of an outbound webhook HTTP/HTTPS URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedWebhookUrl {
    /// Scheme (`"http"` or `"https"`).
    pub scheme: String,
    /// Host without brackets for IPv6 literals.
    pub host: String,
    /// TCP port (defaults to 80 for HTTP, 443 for HTTPS).
    pub port: u16,
    /// Request target (`path` + optional `?query`), always starting with `/`.
    pub path_and_query: String,
    /// HTTP `Host` header value.
    pub host_header: String,
}

impl ParsedWebhookUrl {
    /// Returns `true` when the URL uses TLS (`https`).
    #[must_use]
    pub fn is_tls(&self) -> bool {
        self.scheme == "https"
    }
}

/// Outcome returned for each matching webhook endpoint during dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookDeliveryResult {
    /// Configured webhook identifier.
    pub webhook_id: String,
    /// Dispatched event ID.
    pub event_id: MessageId,
    /// Final delivery classification.
    pub status: WebhookDeliveryStatus,
    /// Total attempts performed (0 if blocked before connecting).
    pub attempts: u32,
    /// HTTP status code from the last attempt, if a response was received.
    pub http_status: Option<u16>,
    /// Non-secret error summary when delivery did not succeed.
    pub error: Option<String>,
}

#[derive(Clone)]
struct RegisteredWebhook {
    id: String,
    url: String,
    secret: Zeroizing<String>,
    events: Vec<String>,
    enabled: bool,
}

impl From<WebhookEndpointConfig> for RegisteredWebhook {
    fn from(cfg: WebhookEndpointConfig) -> Self {
        Self {
            id: cfg.id,
            url: cfg.url,
            secret: Zeroizing::new(cfg.secret),
            events: cfg.events,
            enabled: cfg.enabled,
        }
    }
}

/// Returns `true` if `ip` must be rejected by outbound webhook SSRF policy.
///
/// Reuses `crate::server::turn::is_forbidden_peer_ip` (blocking loopback,
/// RFC 1918, link-local including `169.254.169.254`, unspecified, multicast,
/// broadcast, `0.0.0.0/8`, IPv6 ULA/link-local, and `::ffff:` IPv4-mapped
/// equivalents) and additionally blocks RFC 6598 CGNAT (`100.64.0.0/10`).
#[must_use]
pub fn is_forbidden_webhook_ip(ip: IpAddr) -> bool {
    if is_forbidden_peer_ip(ip) {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 100 && (b & 0xc0) == 64
        }
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .is_some_and(|v4| is_forbidden_webhook_ip(IpAddr::V4(v4))),
    }
}

fn is_link_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return mapped.is_link_local();
            }
            (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Compute the HMAC-SHA256 webhook signature header value (`sha256=<hex>`).
///
/// Signed input format: `"{timestamp}.{event_id}.{body}"`.
#[must_use]
pub fn sign_webhook_payload(secret: &str, timestamp: u64, event_id: &str, body: &str) -> String {
    // HMAC-SHA256 accepts keys of any length; handle trait error defensively.
    let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else {
        return "sha256=".to_string();
    };
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(event_id.as_bytes());
    mac.update(b".");
    mac.update(body.as_bytes());
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

/// Verify an `X-Stentor-Signature-256` header in constant time.
#[must_use]
pub fn verify_webhook_signature(
    secret: &str,
    timestamp: u64,
    event_id: &str,
    body: &str,
    signature_header: &str,
) -> bool {
    let expected = sign_webhook_payload(secret, timestamp, event_id, body);
    expected
        .as_bytes()
        .ct_eq(signature_header.trim().as_bytes())
        .into()
}

/// Compute capped exponential backoff delay in milliseconds for a 1-indexed retry.
#[must_use]
pub fn compute_backoff_ms(base_ms: u64, retry_number: u32) -> u64 {
    if retry_number == 0 || base_ms == 0 {
        return 0;
    }
    let shift = retry_number.saturating_sub(1).min(MAX_RETRY_SHIFT);
    base_ms.saturating_mul(1u64 << shift).min(MAX_BACKOFF_MS)
}

/// Parse and syntactically validate an outbound webhook HTTP/HTTPS URL.
pub fn parse_webhook_url(raw: &str) -> Result<ParsedWebhookUrl, WebhookError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(WebhookError::InvalidUrl(
            "webhook URL cannot be empty".into(),
        ));
    }
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(WebhookError::InvalidUrl(
            "webhook URL contains whitespace or control characters".into(),
        ));
    }
    if trimmed.contains('#') {
        return Err(WebhookError::InvalidUrl(
            "webhook URL must not contain a fragment".into(),
        ));
    }

    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| WebhookError::InvalidUrl("webhook URL missing scheme".into()))?;
    let scheme_lower = scheme.to_ascii_lowercase();
    let default_port = match scheme_lower.as_str() {
        "https" => 443u16,
        "http" => 80u16,
        _ => {
            return Err(WebhookError::InvalidUrl(format!(
                "unsupported webhook URL scheme: {scheme_lower}"
            )));
        }
    };

    let (authority, path_and_query) = match rest.find(['/', '?']) {
        Some(idx) => {
            let auth = &rest[..idx];
            let tail = &rest[idx..];
            let pq = if tail.starts_with('?') {
                format!("/{tail}")
            } else {
                tail.to_string()
            };
            (auth, pq)
        }
        None => (rest, "/".to_string()),
    };

    if authority.is_empty() {
        return Err(WebhookError::InvalidUrl("webhook URL missing host".into()));
    }
    if authority.contains('@') {
        return Err(WebhookError::InvalidUrl(
            "webhook URL must not contain userinfo".into(),
        ));
    }

    let (host, port, is_ipv6_literal) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let (ip_str, tail) = after_bracket.split_once(']').ok_or_else(|| {
            WebhookError::InvalidUrl("unterminated IPv6 literal in webhook URL".into())
        })?;
        if ip_str.parse::<Ipv6Addr>().is_err() {
            return Err(WebhookError::InvalidUrl(
                "invalid IPv6 literal in webhook URL".into(),
            ));
        }
        let port = parse_optional_port(tail, default_port)?;
        (ip_str.to_ascii_lowercase(), port, true)
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(WebhookError::InvalidUrl(
                "IPv6 host must be enclosed in brackets".into(),
            ));
        }
        let port = port_str
            .parse::<u16>()
            .map_err(|_| WebhookError::InvalidUrl("invalid port in webhook URL".into()))?;
        if port == 0 {
            return Err(WebhookError::InvalidUrl("port 0 is invalid".into()));
        }
        (h.to_ascii_lowercase(), port, false)
    } else {
        (authority.to_ascii_lowercase(), default_port, false)
    };

    if host.is_empty() {
        return Err(WebhookError::InvalidUrl("webhook URL host is empty".into()));
    }

    let formatted_host = if is_ipv6_literal {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let host_header = if port == default_port {
        formatted_host
    } else {
        format!("{formatted_host}:{port}")
    };

    Ok(ParsedWebhookUrl {
        scheme: scheme_lower,
        host,
        port,
        path_and_query,
        host_header,
    })
}

fn parse_optional_port(tail: &str, default_port: u16) -> Result<u16, WebhookError> {
    if tail.is_empty() {
        return Ok(default_port);
    }
    let port_str = tail
        .strip_prefix(':')
        .ok_or_else(|| WebhookError::InvalidUrl("unexpected characters after host".into()))?;
    let port = port_str
        .parse::<u16>()
        .map_err(|_| WebhookError::InvalidUrl("invalid port in webhook URL".into()))?;
    if port == 0 {
        return Err(WebhookError::InvalidUrl("port 0 is invalid".into()));
    }
    Ok(port)
}

/// Validate a webhook URL syntactically and reject forbidden local/private literal
/// hosts immediately (no DNS lookup) when `allow_private_endpoints` is `false`.
pub fn validate_webhook_url(
    raw: &str,
    allow_private_endpoints: bool,
) -> Result<ParsedWebhookUrl, WebhookError> {
    let parsed = parse_webhook_url(raw)?;
    if !allow_private_endpoints {
        check_host_literal(&parsed.host)?;
    }
    Ok(parsed)
}

fn check_host_literal(host: &str) -> Result<(), WebhookError> {
    let host_lower = host.trim_end_matches('.');
    if host_lower == "localhost" || host_lower.ends_with(".localhost") {
        return Err(WebhookError::SsrfBlocked("local_host_forbidden".into()));
    }
    if let Ok(ip) = host.parse::<IpAddr>()
        && is_forbidden_webhook_ip(ip)
    {
        return Err(WebhookError::SsrfBlocked("forbidden_ip_literal".into()));
    }
    Ok(())
}

/// Parse, validate against SSRF rules, and resolve all target socket addresses.
///
/// If *any* resolved IP fails [`is_forbidden_webhook_ip`] when
/// `allow_private_endpoints` is `false`, the entire endpoint is rejected before
/// any TCP connection is attempted.
pub async fn validate_and_resolve_webhook(
    raw: &str,
    allow_private_endpoints: bool,
) -> Result<(ParsedWebhookUrl, Vec<SocketAddr>), WebhookError> {
    let parsed = validate_webhook_url(raw, allow_private_endpoints)?;

    let addrs: Vec<SocketAddr> = if let Ok(ip) = parsed.host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, parsed.port)]
    } else {
        let resolved = tokio::net::lookup_host((parsed.host.as_str(), parsed.port))
            .await
            .map_err(|e| WebhookError::Transport(format!("dns_failed: {e}")))?;
        resolved.collect()
    };

    if addrs.is_empty() {
        return Err(WebhookError::Transport("dns_empty".into()));
    }

    if !allow_private_endpoints {
        for addr in &addrs {
            if is_forbidden_webhook_ip(addr.ip()) {
                return Err(WebhookError::SsrfBlocked("resolved_forbidden_ip".into()));
            }
        }
    }

    Ok((parsed, addrs))
}

fn classify_redirect_location(location: &str, allow_private_endpoints: bool) -> WebhookError {
    // Never treat a redirect to a link-local / cloud metadata IP as benign,
    // even when private endpoints are enabled for local testing.
    if let Ok(parsed) = parse_webhook_url(location)
        && let Ok(ip) = parsed.host.parse::<IpAddr>()
        && is_link_local_ip(ip)
    {
        return WebhookError::SsrfBlocked("redirect_to_link_local_blocked".into());
    }
    if !allow_private_endpoints && validate_webhook_url(location, false).is_err() {
        return WebhookError::SsrfBlocked("redirect_to_forbidden_endpoint".into());
    }
    WebhookError::SsrfBlocked("redirect_rejected".into())
}

/// Bounded ring buffer of dead-lettered webhook delivery records.
#[derive(Clone)]
struct DeadLetterBuffer {
    capacity: usize,
    entries: Arc<Mutex<VecDeque<WebhookDeadLetter>>>,
}

impl DeadLetterBuffer {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: Arc::new(Mutex::new(VecDeque::with_capacity(capacity.min(64)))),
        }
    }

    fn push(&self, record: WebhookDeadLetter) {
        if self.capacity == 0 {
            return;
        }
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while guard.len() >= self.capacity {
            guard.pop_front();
        }
        guard.push_back(record);
    }

    fn snapshot(&self) -> Vec<WebhookDeadLetter> {
        let guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.iter().cloned().collect()
    }

    fn clear(&self) {
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.clear();
    }
}

/// SSRF-hardened outbound webhook dispatcher with HMAC-SHA256 signing,
/// capped exponential backoff retries, and a bounded dead-letter ring buffer.
#[derive(Clone)]
pub struct WebhookDispatcher {
    enabled: bool,
    max_webhooks: usize,
    timeout: Duration,
    max_retries: u32,
    backoff_base_ms: u64,
    allow_private_endpoints: bool,
    clock: Arc<dyn Clock>,
    tls_connector: TlsConnector,
    endpoints: Arc<Mutex<Vec<RegisteredWebhook>>>,
    dead_letters: DeadLetterBuffer,
}

impl WebhookDispatcher {
    /// Build a [`WebhookDispatcher`] from [`PluginsConfig`].
    ///
    /// Statically configured endpoints are retained so SSRF-forbidden entries
    /// visibly fail as [`WebhookDeliveryStatus::Blocked`] (without connecting)
    /// and record dead-letters/metrics on dispatch.
    #[must_use]
    pub fn from_config(config: PluginsConfig, clock: Arc<dyn Clock>) -> Self {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls_config = match rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
        {
            Ok(builder) => builder.with_root_certificates(roots).with_no_client_auth(),
            Err(_) => rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        };

        let mut initial = Vec::new();
        for ep in config.webhooks.into_iter().take(config.max_webhooks) {
            initial.push(RegisteredWebhook::from(ep));
        }

        Self {
            enabled: config.enabled,
            max_webhooks: config.max_webhooks,
            timeout: Duration::from_secs(config.webhook_timeout_secs.max(1)),
            max_retries: config.webhook_max_retries,
            backoff_base_ms: config.webhook_backoff_base_ms,
            allow_private_endpoints: config.allow_private_endpoints,
            clock,
            tls_connector: TlsConnector::from(Arc::new(tls_config)),
            endpoints: Arc::new(Mutex::new(initial)),
            dead_letters: DeadLetterBuffer::new(config.dead_letter_capacity),
        }
    }

    /// Whether outbound webhook dispatching is enabled.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Number of registered webhook endpoints.
    #[must_use]
    pub fn endpoint_count(&self) -> usize {
        self.endpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Dynamically register a webhook endpoint after validating its URL against SSRF policy.
    pub fn register_endpoint(&self, endpoint: WebhookEndpointConfig) -> Result<(), WebhookError> {
        if endpoint.id.trim().is_empty() {
            return Err(WebhookError::InvalidUrl(
                "webhook id cannot be empty".into(),
            ));
        }
        validate_webhook_url(&endpoint.url, self.allow_private_endpoints)?;

        let mut guard = self
            .endpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= self.max_webhooks {
            return Err(WebhookError::CapacityExceeded(self.max_webhooks));
        }
        if guard.iter().any(|existing| existing.id == endpoint.id) {
            return Err(WebhookError::DuplicateWebhook(endpoint.id));
        }
        guard.push(RegisteredWebhook::from(endpoint));
        Ok(())
    }

    /// Snapshot all currently buffered dead-letter records (oldest first).
    #[must_use]
    pub fn dead_letters(&self) -> Vec<WebhookDeadLetter> {
        self.dead_letters.snapshot()
    }

    /// Clear all dead-letter records.
    pub fn clear_dead_letters(&self) {
        self.dead_letters.clear();
    }

    /// Validate a metadata-only event and deliver it to all matching enabled endpoints.
    ///
    /// Enforces [`PluginEvent::validate_metadata_only`] before serializing,
    /// signing, or sending so forbidden keys are rejected without connecting
    /// or recording any payload into dead-letters or metrics.
    pub async fn dispatch(
        &self,
        event: &PluginEvent,
    ) -> Result<Vec<WebhookDeliveryResult>, WebhookError> {
        event.validate_metadata_only()?;
        if !self.enabled {
            return Ok(Vec::new());
        }

        let body =
            serde_json::to_string(event).map_err(|e| WebhookError::Serialization(e.to_string()))?;
        let event_kind = event.kind.as_str();
        let event_id_str = event.event_id.to_string();

        let targets: Vec<RegisteredWebhook> = {
            let guard = self
                .endpoints
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .iter()
                .filter(|ep| {
                    ep.enabled
                        && (ep.events.is_empty()
                            || ep.events.iter().any(|ev_name| ev_name == event_kind))
                })
                .cloned()
                .collect()
        };

        let mut results = Vec::with_capacity(targets.len());
        for target in targets {
            let outcome = self
                .deliver_one(&target, event, &event_id_str, event_kind, &body)
                .await;
            results.push(outcome);
        }
        Ok(results)
    }

    async fn deliver_one(
        &self,
        endpoint: &RegisteredWebhook,
        event: &PluginEvent,
        event_id_str: &str,
        event_kind: &str,
        body: &str,
    ) -> WebhookDeliveryResult {
        let _span = info_span!(
            "webhook.deliver",
            webhook_id = endpoint.id.as_str(),
            event_id = event_id_str,
            event_kind = event_kind
        );

        let (parsed, addrs) =
            match validate_and_resolve_webhook(&endpoint.url, self.allow_private_endpoints).await {
                Ok(v) => v,
                Err(err) => {
                    let is_ssrf = matches!(
                        err,
                        WebhookError::SsrfBlocked(_) | WebhookError::InvalidUrl(_)
                    );
                    let summary = sanitize_error_summary(&err);
                    if is_ssrf {
                        metrics::counter!(
                            "stentor_webhook_deliveries_total",
                            "outcome" => "blocked"
                        )
                        .increment(1);
                    } else {
                        metrics::counter!(
                            "stentor_webhook_deliveries_total",
                            "outcome" => "dead_lettered"
                        )
                        .increment(1);
                    }
                    self.record_dead_letter(endpoint, event, 0, &summary);
                    return WebhookDeliveryResult {
                        webhook_id: endpoint.id.clone(),
                        event_id: event.event_id,
                        status: if is_ssrf {
                            WebhookDeliveryStatus::Blocked
                        } else {
                            WebhookDeliveryStatus::DeadLettered
                        },
                        attempts: 0,
                        http_status: None,
                        error: Some(summary),
                    };
                }
            };

        let body_bytes = Bytes::from(body.to_owned());
        let timestamp_secs = self.clock.now_ms() / 1_000;
        let timestamp_str = timestamp_secs.to_string();
        let signature = sign_webhook_payload(&endpoint.secret, timestamp_secs, event_id_str, body);

        let mut last_error = "transport_error".to_string();
        let mut last_status: Option<u16> = None;

        for attempt in 0..=self.max_retries {
            if attempt > 0 {
                metrics::counter!(
                    "stentor_webhook_deliveries_total",
                    "outcome" => "retrying"
                )
                .increment(1);
                let delay_ms = compute_backoff_ms(self.backoff_base_ms, attempt);
                if delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
            }

            let start = Instant::now();
            let attempt_res = tokio::time::timeout(
                self.timeout,
                self.send_once(
                    &parsed,
                    &addrs,
                    &timestamp_str,
                    event_id_str,
                    event_kind,
                    &signature,
                    body_bytes.clone(),
                ),
            )
            .await;
            let elapsed_ms = start.elapsed().as_secs_f64() * 1_000.0;
            metrics::histogram!("stentor_webhook_latency_ms").record(elapsed_ms);

            match attempt_res {
                Ok(Ok(status_code)) => {
                    metrics::counter!(
                        "stentor_webhook_deliveries_total",
                        "outcome" => "delivered"
                    )
                    .increment(1);
                    return WebhookDeliveryResult {
                        webhook_id: endpoint.id.clone(),
                        event_id: event.event_id,
                        status: WebhookDeliveryStatus::Delivered,
                        attempts: attempt.saturating_add(1),
                        http_status: Some(status_code.as_u16()),
                        error: None,
                    };
                }
                Ok(Err(AttemptFailure {
                    error,
                    http_status,
                    retryable,
                    blocked,
                })) => {
                    last_status = http_status;
                    last_error = sanitize_error_summary(&error);
                    if blocked {
                        metrics::counter!(
                            "stentor_webhook_deliveries_total",
                            "outcome" => "blocked"
                        )
                        .increment(1);
                        self.record_dead_letter(
                            endpoint,
                            event,
                            attempt.saturating_add(1),
                            &last_error,
                        );
                        return WebhookDeliveryResult {
                            webhook_id: endpoint.id.clone(),
                            event_id: event.event_id,
                            status: WebhookDeliveryStatus::Blocked,
                            attempts: attempt.saturating_add(1),
                            http_status: last_status,
                            error: Some(last_error),
                        };
                    }
                    if !retryable || attempt == self.max_retries {
                        break;
                    }
                }
                Err(_) => {
                    last_status = None;
                    last_error = "transport_timeout".to_string();
                    if attempt == self.max_retries {
                        break;
                    }
                }
            }
        }

        let total_attempts = self.max_retries.saturating_add(1);
        metrics::counter!(
            "stentor_webhook_deliveries_total",
            "outcome" => "dead_lettered"
        )
        .increment(1);
        self.record_dead_letter(endpoint, event, total_attempts, &last_error);
        warn!(
            webhook_id = endpoint.id.as_str(),
            event_kind = event_kind,
            attempts = total_attempts,
            error = last_error.as_str(),
            "webhook delivery dead-lettered"
        );
        WebhookDeliveryResult {
            webhook_id: endpoint.id.clone(),
            event_id: event.event_id,
            status: WebhookDeliveryStatus::DeadLettered,
            attempts: total_attempts,
            http_status: last_status,
            error: Some(last_error),
        }
    }

    fn record_dead_letter(
        &self,
        endpoint: &RegisteredWebhook,
        event: &PluginEvent,
        attempts: u32,
        last_error: &str,
    ) {
        self.dead_letters.push(WebhookDeadLetter {
            webhook_id: endpoint.id.clone(),
            event_id: event.event_id,
            event_kind: event.kind.as_str().to_string(),
            attempts,
            last_error: last_error.to_string(),
            failed_at_ms: self.clock.now_ms(),
        });
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_once(
        &self,
        parsed: &ParsedWebhookUrl,
        addrs: &[SocketAddr],
        timestamp: &str,
        event_id: &str,
        event_kind: &str,
        signature: &str,
        body: Bytes,
    ) -> Result<StatusCode, AttemptFailure> {
        let target_addr = addrs[0];
        let tcp = TcpStream::connect(target_addr).await.map_err(|_| {
            AttemptFailure::retryable(WebhookError::Transport("tcp_connect_failed".into()))
        })?;
        let _ = tcp.set_nodelay(true);

        let request = Request::builder()
            .method(Method::POST)
            .uri(&parsed.path_and_query)
            .header(http::header::HOST, &parsed.host_header)
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(http::header::CONTENT_LENGTH, body.len().to_string())
            .header(http::header::CONNECTION, "close")
            .header(
                HeaderName::from_static("x-stentor-timestamp"),
                header_val(timestamp)?,
            )
            .header(
                HeaderName::from_static("x-stentor-event-id"),
                header_val(event_id)?,
            )
            .header(
                HeaderName::from_static("x-stentor-event-kind"),
                header_val(event_kind)?,
            )
            .header(
                HeaderName::from_static("x-stentor-signature-256"),
                header_val(signature)?,
            )
            .body(Full::new(body))
            .map_err(|_| {
                AttemptFailure::fatal(WebhookError::InvalidUrl("bad_http_request".into()), None)
            })?;

        let response = if parsed.is_tls() {
            let server_name = ServerName::try_from(parsed.host.clone()).map_err(|_| {
                AttemptFailure::fatal(WebhookError::InvalidUrl("invalid_tls_sni".into()), None)
            })?;
            let tls_stream = self
                .tls_connector
                .connect(server_name, tcp)
                .await
                .map_err(|_| {
                    AttemptFailure::retryable(WebhookError::Transport(
                        "tls_handshake_failed".into(),
                    ))
                })?;
            self.drive_http1(TokioIo::new(tls_stream), request).await?
        } else {
            self.drive_http1(TokioIo::new(tcp), request).await?
        };

        let status = response.status();
        // Always drain up to the bounded response cap so servers don't see RST prematurely,
        // without ever persisting or logging untrusted response bodies.
        if status.is_success() {
            let _ = Limited::new(response.into_body(), MAX_RESPONSE_BODY_BYTES)
                .collect()
                .await;
            return Ok(status);
        }

        if status.is_redirection() {
            let err = match response
                .headers()
                .get(http::header::LOCATION)
                .and_then(|v| v.to_str().ok())
            {
                Some(loc) => classify_redirect_location(loc, self.allow_private_endpoints),
                None => WebhookError::SsrfBlocked("redirect_rejected".into()),
            };
            return Err(AttemptFailure::blocked(err, status.as_u16()));
        }

        let code = status.as_u16();
        let err = WebhookError::Transport(format!("http_status_{code}"));
        if status.is_server_error() {
            Err(AttemptFailure::retryable_with_status(err, code))
        } else {
            Err(AttemptFailure::fatal(err, Some(code)))
        }
    }

    async fn drive_http1<IO>(
        &self,
        io: IO,
        request: Request<Full<Bytes>>,
    ) -> Result<hyper::Response<hyper::body::Incoming>, AttemptFailure>
    where
        IO: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
    {
        let (mut sender, conn) = http1::handshake(io).await.map_err(|_| {
            AttemptFailure::retryable(WebhookError::Transport("http_handshake_failed".into()))
        })?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender.send_request(request).await.map_err(|_| {
            AttemptFailure::retryable(WebhookError::Transport("http_send_failed".into()))
        })
    }
}

struct AttemptFailure {
    error: WebhookError,
    http_status: Option<u16>,
    retryable: bool,
    blocked: bool,
}

impl AttemptFailure {
    fn retryable(error: WebhookError) -> Self {
        Self {
            error,
            http_status: None,
            retryable: true,
            blocked: false,
        }
    }

    fn retryable_with_status(error: WebhookError, status: u16) -> Self {
        Self {
            error,
            http_status: Some(status),
            retryable: true,
            blocked: false,
        }
    }

    fn fatal(error: WebhookError, http_status: Option<u16>) -> Self {
        Self {
            error,
            http_status,
            retryable: false,
            blocked: false,
        }
    }

    fn blocked(error: WebhookError, status: u16) -> Self {
        Self {
            error,
            http_status: Some(status),
            retryable: false,
            blocked: true,
        }
    }
}

fn header_val(raw: &str) -> Result<HeaderValue, AttemptFailure> {
    HeaderValue::from_str(raw).map_err(|_| {
        AttemptFailure::fatal(
            WebhookError::InvalidUrl("invalid_header_value".into()),
            None,
        )
    })
}

fn sanitize_error_summary(err: &WebhookError) -> String {
    match err {
        WebhookError::SsrfBlocked(code) => format!("ssrf_blocked:{code}"),
        WebhookError::InvalidUrl(_) => "invalid_url".to_string(),
        WebhookError::Transport(detail) => detail.clone(),
        WebhookError::ForbiddenMetadataKey(_) => "forbidden_metadata_key".to_string(),
        WebhookError::Disabled => "disabled".to_string(),
        WebhookError::CapacityExceeded(_) => "capacity_exceeded".to_string(),
        WebhookError::DuplicateWebhook(_) => "duplicate_webhook".to_string(),
        WebhookError::Serialization(_) => "serialization_error".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn parse_webhook_url_supports_ipv4_ipv6_and_query() {
        let u = parse_webhook_url("https://hooks.example.org/stentor?env=prod").expect("url");
        assert_eq!(u.scheme, "https");
        assert_eq!(u.host, "hooks.example.org");
        assert_eq!(u.port, 443);
        assert_eq!(u.path_and_query, "/stentor?env=prod");
        assert_eq!(u.host_header, "hooks.example.org");

        let v6 = parse_webhook_url("http://[2001:db8::1]:8443/hook").expect("v6");
        assert_eq!(v6.host, "2001:db8::1");
        assert_eq!(v6.port, 8443);
        assert_eq!(v6.host_header, "[2001:db8::1]:8443");
    }

    #[test]
    fn ssrf_blocks_loopback_rfc1918_metadata_cgnat_ipv6_and_mapped() {
        for bad_ip in [
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.254",
            "0.0.0.0",
            "::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:100.64.1.2",
        ] {
            let ip: IpAddr = bad_ip.parse().expect("valid ip literal");
            assert!(
                is_forbidden_webhook_ip(ip),
                "expected {bad_ip} to be blocked"
            );
        }

        for ok_ip in [
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            IpAddr::V4(Ipv4Addr::new(100, 63, 255, 255)),
            IpAddr::V4(Ipv4Addr::new(100, 128, 0, 1)),
            "2001:db8::1".parse().expect("ipv6"),
        ] {
            assert!(
                !is_forbidden_webhook_ip(ok_ip),
                "expected {ok_ip} to be allowed"
            );
        }

        for bad_url in [
            "http://127.0.0.1:8080/hook",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/hook",
            "http://100.64.0.10/hook",
            "http://[::1]/hook",
            "http://[::ffff:127.0.0.1]/hook",
            "http://localhost/hook",
            "http://sub.localhost/hook",
            "ftp://example.com/hook",
            "https://user:pass@example.com/hook",
            "https://example.com/hook#fragment",
        ] {
            assert!(
                validate_webhook_url(bad_url, false).is_err(),
                "expected {bad_url} to be rejected"
            );
        }

        assert!(validate_webhook_url("http://127.0.0.1:8080/hook", true).is_ok());
        assert!(validate_webhook_url("https://203.0.113.10/hook", false).is_ok());
    }

    #[test]
    fn redirect_classifier_blocks_link_local_metadata_even_with_private_enabled() {
        let err = classify_redirect_location("http://169.254.169.254/latest/meta-data/", true);
        assert!(matches!(err, WebhookError::SsrfBlocked(_)));
        let err2 = classify_redirect_location("http://10.0.0.5/internal", false);
        assert!(matches!(err2, WebhookError::SsrfBlocked(_)));
    }

    #[test]
    fn hmac_signing_and_constant_time_verification() {
        let sig = sign_webhook_payload(
            "whsec_test_key",
            1_730_000_000,
            "01930000-0000-7000-8000-000000000001",
            r#"{"kind":"room_created"}"#,
        );
        assert!(sig.starts_with("sha256="));
        assert_eq!(sig.len(), 7 + 64);

        // Known-answer check using independent HMAC-SHA256 computation.
        let mut mac = HmacSha256::new_from_slice(b"whsec_test_key").expect("hmac");
        mac.update(b"1730000000.01930000-0000-7000-8000-000000000001.{\"kind\":\"room_created\"}");
        let expected = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
        assert_eq!(sig, expected);

        assert!(verify_webhook_signature(
            "whsec_test_key",
            1_730_000_000,
            "01930000-0000-7000-8000-000000000001",
            r#"{"kind":"room_created"}"#,
            &sig,
        ));
        assert!(!verify_webhook_signature(
            "wrong_key",
            1_730_000_000,
            "01930000-0000-7000-8000-000000000001",
            r#"{"kind":"room_created"}"#,
            &sig,
        ));
        assert!(!verify_webhook_signature(
            "whsec_test_key",
            1_730_000_001,
            "01930000-0000-7000-8000-000000000001",
            r#"{"kind":"room_created"}"#,
            &sig,
        ));
    }

    #[test]
    fn exponential_backoff_doubles_and_caps() {
        assert_eq!(compute_backoff_ms(100, 0), 0);
        assert_eq!(compute_backoff_ms(100, 1), 100);
        assert_eq!(compute_backoff_ms(100, 2), 200);
        assert_eq!(compute_backoff_ms(100, 3), 400);
        assert_eq!(compute_backoff_ms(10_000, 5), MAX_BACKOFF_MS);
    }
}
