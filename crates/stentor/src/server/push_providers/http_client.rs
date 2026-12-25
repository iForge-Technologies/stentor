//! Minimal SSRF-hardened HTTP/1.1 POST client for outbound push adapters.
//!
//! Built directly on `hyper` + `tokio-rustls` + `webpki-roots` so no additional
//! HTTP client stack is required. Every outbound request:
//! - Allows only `http` and `https` schemes with no userinfo or fragment.
//! - Resolves DNS once, checks **every** resolved IP against
//!   `crate::server::turn::is_forbidden_peer_ip` unless `allow_private_endpoints`
//!   is `true`, and connects directly to the validated `SocketAddr` (mitigating
//!   DNS rebinding).
//! - Rejects HTTP redirects (checking `Location` against SSRF rules).
//! - Bounds request timeouts and response body reads.
//! - Maps `404`/`410` to [`PushError::EndpointGone`], `429` to
//!   [`PushError::RateLimited`] (with optional `Retry-After`), and other non-2xx
//!   responses to [`PushError::Transport`].

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use stentor_core::push::PushError;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::server::turn::is_forbidden_peer_ip;

const MAX_RESPONSE_BODY_BYTES: usize = 16 * 1024;
const MAX_RETRY_AFTER_SECS: u64 = 3_600;
const RETRY_BASE_BACKOFF_MS: u64 = 50;

/// Parsed components of an outbound push HTTP/HTTPS URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPushUrl {
    /// Scheme (`"http"` or `"https"`).
    pub scheme: String,
    /// Host without brackets for IPv6 literals.
    pub host: String,
    /// TCP port (defaults to 80 for HTTP, 443 for HTTPS).
    pub port: u16,
    /// Request target (`path` + optional `?query`), always starting with `/`.
    pub path_and_query: String,
    /// Canonical origin (`scheme://host[:non_default_port]`).
    pub origin: String,
    /// HTTP `Host` header value.
    pub host_header: String,
}

impl ParsedPushUrl {
    /// Returns `true` when the URL uses TLS (`https`).
    #[must_use]
    pub fn is_tls(&self) -> bool {
        self.scheme == "https"
    }
}

/// Response returned by [`HttpPushClient::post_json`] for 2xx statuses.
#[derive(Debug, Clone)]
pub struct HttpPushResponse {
    /// HTTP status code (always 2xx).
    pub status: StatusCode,
    /// Response body bytes (truncated/capped at 16 KiB).
    pub body: Bytes,
}

/// Parse and syntactically validate an outbound push endpoint URL.
pub fn parse_push_url(raw: &str) -> Result<ParsedPushUrl, PushError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(PushError::InvalidTarget("push URL cannot be empty".into()));
    }
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(PushError::InvalidTarget(
            "push URL contains whitespace or control characters".into(),
        ));
    }
    if trimmed.contains('#') {
        return Err(PushError::InvalidTarget(
            "push URL must not contain a fragment".into(),
        ));
    }

    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| PushError::InvalidTarget("push URL missing scheme".into()))?;
    let scheme_lower = scheme.to_ascii_lowercase();
    let default_port = match scheme_lower.as_str() {
        "https" => 443u16,
        "http" => 80u16,
        _ => {
            return Err(PushError::InvalidTarget(format!(
                "unsupported push URL scheme: {scheme_lower}"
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
        return Err(PushError::InvalidTarget("push URL missing host".into()));
    }
    if authority.contains('@') {
        return Err(PushError::InvalidTarget(
            "push URL must not contain userinfo".into(),
        ));
    }

    let (host, port, is_ipv6_literal) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let (ip_str, tail) = after_bracket.split_once(']').ok_or_else(|| {
            PushError::InvalidTarget("unterminated IPv6 literal in push URL".into())
        })?;
        if ip_str.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(PushError::InvalidTarget(
                "invalid IPv6 literal in push URL".into(),
            ));
        }
        let port = parse_optional_port(tail, default_port)?;
        (ip_str.to_ascii_lowercase(), port, true)
    } else if let Some((h, port_str)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(PushError::InvalidTarget(
                "IPv6 host must be enclosed in brackets".into(),
            ));
        }
        let port = port_str
            .parse::<u16>()
            .map_err(|_| PushError::InvalidTarget("invalid port in push URL".into()))?;
        if port == 0 {
            return Err(PushError::InvalidTarget("port 0 is invalid".into()));
        }
        (h.to_ascii_lowercase(), port, false)
    } else {
        (authority.to_ascii_lowercase(), default_port, false)
    };

    if host.is_empty() {
        return Err(PushError::InvalidTarget("push URL host is empty".into()));
    }

    let formatted_host = if is_ipv6_literal {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let host_header = if port == default_port {
        formatted_host.clone()
    } else {
        format!("{formatted_host}:{port}")
    };
    let origin = format!("{scheme_lower}://{host_header}");

    Ok(ParsedPushUrl {
        scheme: scheme_lower,
        host,
        port,
        path_and_query,
        origin,
        host_header,
    })
}

fn parse_optional_port(tail: &str, default_port: u16) -> Result<u16, PushError> {
    if tail.is_empty() {
        return Ok(default_port);
    }
    let port_str = tail
        .strip_prefix(':')
        .ok_or_else(|| PushError::InvalidTarget("unexpected characters after host".into()))?;
    let port = port_str
        .parse::<u16>()
        .map_err(|_| PushError::InvalidTarget("invalid port in push URL".into()))?;
    if port == 0 {
        return Err(PushError::InvalidTarget("port 0 is invalid".into()));
    }
    Ok(port)
}

/// Validate a push URL syntactically and reject literal private/loopback hosts
/// immediately when `allow_private_endpoints` is `false` (no DNS lookup).
pub fn validate_registration_url(
    raw: &str,
    allow_private_endpoints: bool,
) -> Result<ParsedPushUrl, PushError> {
    let parsed = parse_push_url(raw)?;
    if !allow_private_endpoints {
        check_host_literal(&parsed.host)?;
    }
    Ok(parsed)
}

fn check_host_literal(host: &str) -> Result<(), PushError> {
    let host_lower = host.trim_end_matches('.');
    if host_lower == "localhost" || host_lower.ends_with(".localhost") {
        return Err(PushError::InvalidTarget(
            "push endpoint resolves to forbidden local host".into(),
        ));
    }
    if let Ok(ip) = host.parse::<IpAddr>()
        && is_forbidden_peer_ip(ip)
    {
        return Err(PushError::InvalidTarget(
            "push endpoint IP is forbidden by SSRF policy".into(),
        ));
    }
    Ok(())
}

/// Parse, validate against SSRF rules, and resolve all target socket addresses.
///
/// Every returned [`SocketAddr`] is verified with `is_forbidden_peer_ip` when
/// `allow_private_endpoints` is `false`. If *any* resolved address is blocked,
/// the entire request is rejected.
pub async fn validate_and_resolve_endpoint(
    raw: &str,
    allow_private_endpoints: bool,
) -> Result<(ParsedPushUrl, Vec<SocketAddr>), PushError> {
    let parsed = validate_registration_url(raw, allow_private_endpoints)?;

    let addrs: Vec<SocketAddr> = if let Ok(ip) = parsed.host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, parsed.port)]
    } else {
        let resolved = tokio::net::lookup_host((parsed.host.as_str(), parsed.port))
            .await
            .map_err(|e| PushError::Transport(format!("DNS resolution failed: {e}")))?;
        resolved.collect()
    };

    if addrs.is_empty() {
        return Err(PushError::Transport("DNS returned no addresses".into()));
    }

    if !allow_private_endpoints {
        for addr in &addrs {
            if is_forbidden_peer_ip(addr.ip()) {
                return Err(PushError::InvalidTarget(
                    "push endpoint resolved to forbidden IP address".into(),
                ));
            }
        }
    }

    Ok((parsed, addrs))
}

/// Parse an HTTP `Retry-After` header containing delta-seconds.
#[must_use]
pub fn parse_retry_after_secs(headers: &HeaderMap) -> Option<u64> {
    let raw = headers
        .get(http::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim();
    raw.parse::<u64>().ok().map(|s| s.min(MAX_RETRY_AFTER_SECS))
}

/// SSRF-hardened HTTP/1.1 POST client with pinned DNS resolution and TLS via `rustls`.
#[derive(Clone)]
pub struct HttpPushClient {
    timeout: Duration,
    max_retries: u32,
    allow_private_endpoints: bool,
    tls_connector: TlsConnector,
}

impl HttpPushClient {
    /// Create a new push HTTP client using `webpki-roots` and `aws_lc_rs` TLS.
    #[must_use]
    pub fn new(timeout: Duration, max_retries: u32, allow_private_endpoints: bool) -> Self {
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
        Self {
            timeout,
            max_retries,
            allow_private_endpoints,
            tls_connector: TlsConnector::from(Arc::new(tls_config)),
        }
    }

    /// Send an HTTP/1.1 `POST` with JSON body and caller-supplied headers.
    ///
    /// Retries transient transport failures and 5xx responses up to `max_retries`
    /// times. Never retries 4xx, `404`/`410`, `429`, redirects, or SSRF errors.
    pub async fn post_json(
        &self,
        url: &str,
        headers: &[(String, String)],
        body: String,
    ) -> Result<HttpPushResponse, PushError> {
        let (parsed, addrs) =
            validate_and_resolve_endpoint(url, self.allow_private_endpoints).await?;
        let body_bytes = Bytes::from(body);

        let mut last_err = PushError::Transport("no delivery attempt made".into());
        for attempt in 0..=self.max_retries {
            if attempt > 0 {
                let backoff = Duration::from_millis(RETRY_BASE_BACKOFF_MS * u64::from(attempt));
                tokio::time::sleep(backoff).await;
            }
            match tokio::time::timeout(
                self.timeout,
                self.send_once(&parsed, &addrs, headers, body_bytes.clone()),
            )
            .await
            {
                Ok(Ok(resp)) => return Ok(resp),
                Ok(Err((err, retryable))) => {
                    if !retryable || attempt == self.max_retries {
                        return Err(err);
                    }
                    last_err = err;
                }
                Err(_) => {
                    last_err = PushError::Transport("push HTTP request timed out".into());
                    if attempt == self.max_retries {
                        return Err(last_err);
                    }
                }
            }
        }
        Err(last_err)
    }

    async fn send_once(
        &self,
        parsed: &ParsedPushUrl,
        addrs: &[SocketAddr],
        headers: &[(String, String)],
        body: Bytes,
    ) -> Result<HttpPushResponse, (PushError, bool)> {
        let target_addr = addrs[0];
        let tcp = TcpStream::connect(target_addr).await.map_err(|e| {
            (
                PushError::Transport(format!("TCP connect failed: {e}")),
                true,
            )
        })?;
        let _ = tcp.set_nodelay(true);

        let mut req_builder = Request::builder()
            .method(Method::POST)
            .uri(&parsed.path_and_query)
            .header(http::header::HOST, &parsed.host_header)
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(http::header::CONTENT_LENGTH, body.len().to_string())
            .header(http::header::CONNECTION, "close");

        for (k, v) in headers {
            let name = HeaderName::from_bytes(k.as_bytes()).map_err(|e| {
                (
                    PushError::InvalidTarget(format!("invalid header name: {e}")),
                    false,
                )
            })?;
            let value = HeaderValue::from_str(v).map_err(|e| {
                (
                    PushError::InvalidTarget(format!("invalid header value: {e}")),
                    false,
                )
            })?;
            req_builder = req_builder.header(name, value);
        }

        let request = req_builder.body(Full::new(body)).map_err(|e| {
            (
                PushError::InvalidTarget(format!("bad HTTP request: {e}")),
                false,
            )
        })?;

        let response = if parsed.is_tls() {
            let server_name = ServerName::try_from(parsed.host.clone()).map_err(|_| {
                (
                    PushError::InvalidTarget("invalid TLS server name".into()),
                    false,
                )
            })?;
            let tls_stream = self
                .tls_connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| {
                    (
                        PushError::Transport(format!("TLS handshake failed: {e}")),
                        true,
                    )
                })?;
            self.drive_http1(TokioIo::new(tls_stream), request).await?
        } else {
            self.drive_http1(TokioIo::new(tcp), request).await?
        };

        let status = response.status();
        if status.is_success() {
            let collected = Limited::new(response.into_body(), MAX_RESPONSE_BODY_BYTES)
                .collect()
                .await
                .map_or_else(|_| Bytes::new(), |c| c.to_bytes());
            return Ok(HttpPushResponse {
                status,
                body: collected,
            });
        }

        if status.is_redirection() {
            if let Some(loc) = response
                .headers()
                .get(http::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                && !self.allow_private_endpoints
                && validate_registration_url(loc, false).is_err()
            {
                return Err((
                    PushError::InvalidTarget("redirect to forbidden endpoint blocked".into()),
                    false,
                ));
            }
            return Err((
                PushError::Transport(format!("push endpoint redirect rejected ({status})")),
                false,
            ));
        }

        match status {
            StatusCode::NOT_FOUND | StatusCode::GONE => Err((PushError::EndpointGone, false)),
            StatusCode::TOO_MANY_REQUESTS => Err((
                PushError::RateLimited {
                    retry_after_secs: parse_retry_after_secs(response.headers()),
                },
                false,
            )),
            s if s.is_server_error() => Err((
                PushError::Transport(format!("upstream push error: {}", s.as_u16())),
                true,
            )),
            s => Err((
                PushError::Transport(format!("upstream push error: {}", s.as_u16())),
                false,
            )),
        }
    }

    async fn drive_http1<IO>(
        &self,
        io: IO,
        request: Request<Full<Bytes>>,
    ) -> Result<hyper::Response<hyper::body::Incoming>, (PushError, bool)>
    where
        IO: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
    {
        let (mut sender, conn) = http1::handshake(io).await.map_err(|e| {
            (
                PushError::Transport(format!("HTTP handshake failed: {e}")),
                true,
            )
        })?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
            .send_request(request)
            .await
            .map_err(|e| (PushError::Transport(format!("HTTP send failed: {e}")), true))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_push_url_handles_ipv4_ipv6_and_ports() {
        let u = parse_push_url("https://push.example.com/v1/send?foo=1").expect("url");
        assert_eq!(u.scheme, "https");
        assert_eq!(u.host, "push.example.com");
        assert_eq!(u.port, 443);
        assert_eq!(u.origin, "https://push.example.com");
        assert_eq!(u.path_and_query, "/v1/send?foo=1");

        let v6 = parse_push_url("http://[::1]:8080/hook").expect("v6");
        assert_eq!(v6.host, "::1");
        assert_eq!(v6.port, 8080);
        assert_eq!(v6.host_header, "[::1]:8080");
        assert_eq!(v6.origin, "http://[::1]:8080");
    }

    #[test]
    fn ssrf_blocks_private_loopback_and_mapped_ipv6() {
        for bad in [
            "http://127.0.0.1:9999/push",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/push",
            "http://192.168.1.1/push",
            "http://172.16.0.1/push",
            "http://[::1]/push",
            "http://[::ffff:127.0.0.1]/push",
            "http://localhost/push",
            "http://sub.localhost:8080/push",
            "ftp://example.com/push",
            "https://user:pass@example.com/push",
            "https://example.com/push#frag",
        ] {
            assert!(
                validate_registration_url(bad, false).is_err(),
                "expected {bad} to be rejected"
            );
        }
        assert!(validate_registration_url("http://127.0.0.1:9999/push", true).is_ok());
        assert!(validate_registration_url("https://203.0.113.10/push", false).is_ok());
    }

    #[test]
    fn parse_retry_after_header_bounds_value() {
        let mut h = HeaderMap::new();
        h.insert(http::header::RETRY_AFTER, HeaderValue::from_static("120"));
        assert_eq!(parse_retry_after_secs(&h), Some(120));
        h.insert(
            http::header::RETRY_AFTER,
            HeaderValue::from_static("999999"),
        );
        assert_eq!(parse_retry_after_secs(&h), Some(MAX_RETRY_AFTER_SECS));
        h.insert(
            http::header::RETRY_AFTER,
            HeaderValue::from_static("not-a-number"),
        );
        assert_eq!(parse_retry_after_secs(&h), None);
    }
}
