//! Phase 10 self-hosted S3-protocol [`BlobStore`] adapter (Garage, SeaweedFS, MinIO, Ceph).
//!
//! **Blind server / ciphertext-only invariant:** this adapter NEVER transmits
//! filenames, MIME types, thumbnails, or custom plaintext metadata headers to
//! the S3 server. Every object is stored with `Content-Type: application/octet-stream`
//! under opaque hex-sharded keys (`staging/{id}` and `blobs/{aa}/{bb}/{id}`).
//!
//! **SSRF hardening:** endpoint URLs are validated and DNS-resolved once per request,
//! rejecting loopback, private, link-local, unspecified, multicast, and mapped IPv6
//! addresses via `crate::server::turn::is_forbidden_peer_ip` unless
//! `s3_allow_private_endpoints = true`. Connections pin the validated `SocketAddr`.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use hmac::{Hmac, KeyInit, Mac};
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use sha2::{Digest, Sha256};
use stentor_core::{Clock, SystemClock, config::BlobsConfig};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::server::{
    media::{BlobStat, BlobStore, BlobStoreError, validate_blob_id},
    turn::is_forbidden_peer_ip,
};

type HmacSha256 = Hmac<Sha256>;

const S3_SERVICE: &str = "s3";
const SIGV4_ALGORITHM: &str = "AWS4-HMAC-SHA256";
const EMPTY_SHA256_HEX: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_RESPONSE_BODY_BYTES: usize = 64 * 1024 * 1024;
const MAX_LIST_PAGES: usize = 50;
const WRITE_LOCK_SHARDS: usize = 64;

fn write_lock_shard(blob_id: &str) -> usize {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for b in blob_id.bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    (hash as usize) % WRITE_LOCK_SHARDS
}

/// Configuration for [`S3ProtocolBlobStore`].
#[derive(Clone)]
pub struct S3BlobConfig {
    /// Endpoint base URL (e.g. `https://garage.example.com` or `http://127.0.0.1:9000`).
    pub endpoint: String,
    /// Target bucket name.
    pub bucket: String,
    /// SigV4 signing region (e.g. `"us-east-1"` or `"garage"`).
    pub region: String,
    /// Access key ID (redacted in `Debug`, zeroized on drop).
    pub access_key: Zeroizing<String>,
    /// Secret access key (redacted in `Debug`, zeroized on drop).
    pub secret_key: Zeroizing<String>,
    /// Use path-style URLs (`/{bucket}/{key}`) instead of virtual-hosted style.
    pub path_style: bool,
    /// Allow private/loopback endpoints (default: `false`; SSRF protection).
    pub allow_private_endpoints: bool,
    /// Per-request timeout.
    pub timeout: Duration,
}

impl std::fmt::Debug for S3BlobConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3BlobConfig")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("access_key", &"[REDACTED]")
            .field("secret_key", &"[REDACTED]")
            .field("path_style", &self.path_style)
            .field("allow_private_endpoints", &self.allow_private_endpoints)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl S3BlobConfig {
    /// Build an [`S3BlobConfig`] from the server's [`BlobsConfig`].
    pub fn from_blobs_config(cfg: &BlobsConfig) -> Result<Self, BlobStoreError> {
        let endpoint = cfg
            .s3_endpoint
            .clone()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| BlobStoreError::Conflict("blobs.s3_endpoint is required".into()))?;
        let bucket = cfg
            .s3_bucket
            .clone()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| BlobStoreError::Conflict("blobs.s3_bucket is required".into()))?;
        let access_key = cfg
            .s3_access_key
            .clone()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| BlobStoreError::Conflict("blobs.s3_access_key is required".into()))?;
        let secret_key = cfg
            .s3_secret_key
            .clone()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| BlobStoreError::Conflict("blobs.s3_secret_key is required".into()))?;
        Ok(Self {
            endpoint,
            bucket,
            region: cfg.s3_region.clone(),
            access_key: Zeroizing::new(access_key),
            secret_key: Zeroizing::new(secret_key),
            path_style: cfg.s3_path_style,
            allow_private_endpoints: cfg.s3_allow_private_endpoints,
            timeout: DEFAULT_HTTP_TIMEOUT,
        })
    }
}

#[derive(Debug, Clone)]
struct ParsedEndpoint {
    scheme: String,
    host: String,
    port: u16,
    default_port: u16,
    base_path: String,
    is_ipv6_literal: bool,
}

impl ParsedEndpoint {
    fn is_tls(&self) -> bool {
        self.scheme == "https"
    }

    fn host_header(&self, virtual_bucket: Option<&str>) -> String {
        let raw_host = match virtual_bucket {
            Some(bucket) => format!("{bucket}.{}", self.host),
            None if self.is_ipv6_literal => format!("[{}]", self.host),
            None => self.host.clone(),
        };
        if self.port == self.default_port {
            raw_host
        } else {
            format!("{raw_host}:{}", self.port)
        }
    }
}

fn validate_bucket_name(bucket: &str) -> Result<(), BlobStoreError> {
    if bucket.len() < 3
        || bucket.len() > 63
        || !bucket
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        || bucket.starts_with('-')
        || bucket.ends_with('-')
        || bucket.contains("..")
    {
        return Err(BlobStoreError::Conflict(format!(
            "invalid S3 bucket name: {bucket}"
        )));
    }
    Ok(())
}

fn parse_endpoint(raw: &str, allow_private: bool) -> Result<ParsedEndpoint, BlobStoreError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty()
        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || trimmed.contains('#')
        || trimmed.contains('?')
    {
        return Err(BlobStoreError::Conflict("invalid S3 endpoint URL".into()));
    }
    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| BlobStoreError::Conflict("S3 endpoint missing scheme".into()))?;
    let scheme_lower = scheme.to_ascii_lowercase();
    let default_port = match scheme_lower.as_str() {
        "https" => 443,
        "http" => 80,
        _ => {
            return Err(BlobStoreError::Conflict(format!(
                "unsupported S3 endpoint scheme: {scheme_lower}"
            )));
        }
    };
    let (authority, base_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/').to_string()),
        None => (rest, String::new()),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(BlobStoreError::Conflict(
            "S3 endpoint authority invalid or contains userinfo".into(),
        ));
    }

    let (host, port, is_ipv6_literal) = if let Some(after) = authority.strip_prefix('[') {
        let (ip_str, tail) = after
            .split_once(']')
            .ok_or_else(|| BlobStoreError::Conflict("unterminated IPv6 literal".into()))?;
        if ip_str.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(BlobStoreError::Conflict("invalid IPv6 literal".into()));
        }
        let port = if tail.is_empty() {
            default_port
        } else {
            let p_str = tail
                .strip_prefix(':')
                .ok_or_else(|| BlobStoreError::Conflict("invalid port syntax".into()))?;
            p_str
                .parse::<u16>()
                .ok()
                .filter(|&p| p != 0)
                .ok_or_else(|| BlobStoreError::Conflict("invalid port".into()))?
        };
        (ip_str.to_ascii_lowercase(), port, true)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(BlobStoreError::Conflict(
                "IPv6 host must be bracketed".into(),
            ));
        }
        let port = p_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p != 0)
            .ok_or_else(|| BlobStoreError::Conflict("invalid port".into()))?;
        (h.to_ascii_lowercase(), port, false)
    } else {
        (authority.to_ascii_lowercase(), default_port, false)
    };

    if !allow_private {
        let h_norm = host.trim_end_matches('.');
        if h_norm == "localhost" || h_norm.ends_with(".localhost") {
            return Err(BlobStoreError::Conflict(
                "S3 endpoint blocked by SSRF policy (localhost)".into(),
            ));
        }
        if let Ok(ip) = host.parse::<IpAddr>()
            && is_forbidden_peer_ip(ip)
        {
            return Err(BlobStoreError::Conflict(
                "S3 endpoint IP blocked by SSRF policy".into(),
            ));
        }
    }

    Ok(ParsedEndpoint {
        scheme: scheme_lower,
        host,
        port,
        default_port,
        base_path,
        is_ipv6_literal,
    })
}

async fn resolve_endpoint_addr(
    endpoint: &ParsedEndpoint,
    connect_host: &str,
    allow_private: bool,
) -> Result<SocketAddr, BlobStoreError> {
    if !allow_private {
        let norm = connect_host.trim_end_matches('.');
        if norm == "localhost" || norm.ends_with(".localhost") {
            return Err(BlobStoreError::Conflict(
                "S3 host blocked by SSRF policy".into(),
            ));
        }
    }
    let addrs: Vec<SocketAddr> = if let Ok(ip) = connect_host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, endpoint.port)]
    } else {
        tokio::net::lookup_host((connect_host, endpoint.port))
            .await
            .map_err(|e| BlobStoreError::Io(std::io::Error::other(format!("DNS failed: {e}"))))?
            .collect()
    };
    if addrs.is_empty() {
        return Err(BlobStoreError::Io(std::io::Error::other(
            "DNS returned no addresses for S3 endpoint",
        )));
    }
    if !allow_private {
        for addr in &addrs {
            if is_forbidden_peer_ip(addr.ip()) {
                return Err(BlobStoreError::Conflict(
                    "S3 endpoint resolved to forbidden IP address".into(),
                ));
            }
        }
    }
    Ok(addrs[0])
}

/// Output headers produced by AWS SigV4 request signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigV4Headers {
    /// `Authorization: AWS4-HMAC-SHA256 ...` header value.
    pub authorization: String,
    /// `x-amz-date` timestamp (`YYYYMMDDTHHMMSSZ`).
    pub x_amz_date: String,
    /// `x-amz-content-sha256` lowercase hex payload digest.
    pub x_amz_content_sha256: String,
    /// Semicolon-separated lowercase signed header list.
    pub signed_headers: String,
}

/// Format Unix seconds as `("YYYYMMDDTHHMMSSZ", "YYYYMMDD")`.
#[must_use]
pub fn format_amz_date(unix_secs: u64) -> (String, String) {
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant civil_from_days algorithm (proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    let date = format!("{y:04}{m:02}{d:02}");
    let datetime = format!("{date}T{hour:02}{minute:02}{second:02}Z");
    (datetime, date)
}

/// RFC 3986 percent-encoding required for AWS SigV4 canonical URIs and query strings.
#[must_use]
pub fn sigv4_uri_encode(input: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        let keep = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~')
            || (!encode_slash && b == b'/');
        if keep {
            out.push(char::from(b));
        } else {
            out.push('%');
            let hi = b >> 4;
            let lo = b & 0x0f;
            out.push(hex_upper(hi));
            out.push(hex_upper(lo));
        }
    }
    out
}

fn hex_upper(nibble: u8) -> char {
    match nibble {
        0..=9 => char::from(b'0' + nibble),
        _ => char::from(b'A' + (nibble - 10)),
    }
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let Ok(mut mac) = HmacSha256::new_from_slice(key) else {
        return [0u8; 32];
    };
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

/// Derive the SigV4 signing key (`kDate -> kRegion -> kService -> kSigning`).
#[must_use]
pub fn derive_sigv4_signing_key(
    secret_key: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
) -> Zeroizing<[u8; 32]> {
    let seed = Zeroizing::new(format!("AWS4{secret_key}"));
    let k_date = Zeroizing::new(hmac_sha256(seed.as_bytes(), date_stamp.as_bytes()));
    let k_region = Zeroizing::new(hmac_sha256(k_date.as_slice(), region.as_bytes()));
    let k_service = Zeroizing::new(hmac_sha256(k_region.as_slice(), service.as_bytes()));
    Zeroizing::new(hmac_sha256(k_service.as_slice(), b"aws4_request"))
}

/// Compute AWS SigV4 request authentication headers using audited `HMAC-SHA256` and `SHA-256`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn sign_sigv4_request(
    method: &str,
    canonical_uri: &str,
    query_params: &[(&str, &str)],
    extra_headers: &[(&str, &str)],
    payload: &[u8],
    access_key: &str,
    secret_key: &str,
    region: &str,
    unix_secs: u64,
) -> SigV4Headers {
    let (amz_date, date_stamp) = format_amz_date(unix_secs);
    let payload_hash = if payload.is_empty() {
        EMPTY_SHA256_HEX.to_string()
    } else {
        hex::encode(Sha256::digest(payload))
    };

    let mut enc_query: Vec<(String, String)> = query_params
        .iter()
        .map(|(k, v)| (sigv4_uri_encode(k, true), sigv4_uri_encode(v, true)))
        .collect();
    enc_query.sort();
    let canonical_query = enc_query
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let mut hdrs: Vec<(String, String)> = extra_headers
        .iter()
        .map(|(k, v)| {
            let clean_val = v.split_whitespace().collect::<Vec<_>>().join(" ");
            (k.to_ascii_lowercase(), clean_val)
        })
        .collect();
    hdrs.push(("x-amz-content-sha256".to_string(), payload_hash.clone()));
    hdrs.push(("x-amz-date".to_string(), amz_date.clone()));
    hdrs.sort_by(|a, b| a.0.cmp(&b.0));

    let canonical_headers = hdrs
        .iter()
        .map(|(k, v)| format!("{k}:{v}\n"))
        .collect::<String>();
    let signed_headers = hdrs
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(";");

    let encoded_uri = sigv4_uri_encode(canonical_uri, false);
    let canonical_request = format!(
        "{method}\n{encoded_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let canonical_request_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let credential_scope = format!("{date_stamp}/{region}/{S3_SERVICE}/aws4_request");
    let string_to_sign =
        format!("{SIGV4_ALGORITHM}\n{amz_date}\n{credential_scope}\n{canonical_request_hash}");

    let signing_key = derive_sigv4_signing_key(secret_key, &date_stamp, region, S3_SERVICE);
    let signature = hex::encode(hmac_sha256(
        signing_key.as_slice(),
        string_to_sign.as_bytes(),
    ));

    let authorization = format!(
        "{SIGV4_ALGORITHM} Credential={access_key}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );
    SigV4Headers {
        authorization,
        x_amz_date: amz_date,
        x_amz_content_sha256: payload_hash,
        signed_headers,
    }
}

struct S3Response {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

/// Self-hosted S3-compatible [`BlobStore`] backed by `hyper` + `tokio-rustls` + AWS SigV4.
#[derive(Clone)]
pub struct S3ProtocolBlobStore {
    config: Arc<S3BlobConfig>,
    endpoint: Arc<ParsedEndpoint>,
    tls_connector: TlsConnector,
    clock: Arc<dyn Clock>,
    /// Sharded locks serializing staging read-modify-write `put_chunk` calls per blob ID.
    write_locks: Arc<[Mutex<()>; WRITE_LOCK_SHARDS]>,
}

impl S3ProtocolBlobStore {
    /// Construct a new [`S3ProtocolBlobStore`] from [`S3BlobConfig`].
    pub fn new(config: S3BlobConfig) -> Result<Self, BlobStoreError> {
        Self::with_clock(config, Arc::new(SystemClock))
    }

    /// Construct a new [`S3ProtocolBlobStore`] with an injectable [`Clock`].
    pub fn with_clock(config: S3BlobConfig, clock: Arc<dyn Clock>) -> Result<Self, BlobStoreError> {
        validate_bucket_name(&config.bucket)?;
        let endpoint = parse_endpoint(&config.endpoint, config.allow_private_endpoints)?;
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
        let write_locks = Arc::new(std::array::from_fn(|_| Mutex::new(())));
        Ok(Self {
            config: Arc::new(config),
            endpoint: Arc::new(endpoint),
            tls_connector: TlsConnector::from(Arc::new(tls_config)),
            clock,
            write_locks,
        })
    }

    /// Construct directly from the server's [`BlobsConfig`].
    pub fn from_blobs_config(cfg: &BlobsConfig) -> Result<Self, BlobStoreError> {
        Self::new(S3BlobConfig::from_blobs_config(cfg)?)
    }

    fn staging_key(blob_id: &str) -> Result<String, BlobStoreError> {
        let _ = validate_blob_id(blob_id)?;
        Ok(format!("staging/{blob_id}"))
    }

    fn finalized_key(blob_id: &str) -> Result<String, BlobStoreError> {
        let _ = validate_blob_id(blob_id)?;
        Ok(format!(
            "blobs/{}/{}/{}",
            &blob_id[0..2],
            &blob_id[2..4],
            blob_id
        ))
    }

    fn build_target(&self, key: &str) -> (String, String, String) {
        if self.config.path_style {
            let connect_host = self.endpoint.host.clone();
            let host_header = self.endpoint.host_header(None);
            let uri = if key.is_empty() {
                format!("{}/{}", self.endpoint.base_path, self.config.bucket)
            } else {
                format!("{}/{}/{}", self.endpoint.base_path, self.config.bucket, key)
            };
            (connect_host, host_header, uri)
        } else {
            let connect_host = format!("{}.{}", self.config.bucket, self.endpoint.host);
            let host_header = self.endpoint.host_header(Some(&self.config.bucket));
            let uri = if key.is_empty() {
                if self.endpoint.base_path.is_empty() {
                    "/".to_string()
                } else {
                    format!("{}/", self.endpoint.base_path)
                }
            } else {
                format!("{}/{}", self.endpoint.base_path, key)
            };
            (connect_host, host_header, uri)
        }
    }

    async fn send_signed(
        &self,
        method: Method,
        key: &str,
        query: &[(&str, &str)],
        extra_headers: &[(&str, &str)],
        body: Bytes,
    ) -> Result<S3Response, BlobStoreError> {
        let (connect_host, host_header, canonical_uri) = self.build_target(key);
        let addr = resolve_endpoint_addr(
            &self.endpoint,
            &connect_host,
            self.config.allow_private_endpoints,
        )
        .await?;

        let mut sign_headers = vec![("host", host_header.as_str())];
        sign_headers.extend_from_slice(extra_headers);

        let unix_secs = self.clock.now_ms() / 1_000;
        let sig = sign_sigv4_request(
            method.as_str(),
            &canonical_uri,
            query,
            &sign_headers,
            &body,
            self.config.access_key.as_str(),
            self.config.secret_key.as_str(),
            &self.config.region,
            unix_secs,
        );

        let mut req_target = sigv4_uri_encode(&canonical_uri, false);
        if !query.is_empty() {
            let mut enc_q: Vec<(String, String)> = query
                .iter()
                .map(|(k, v)| (sigv4_uri_encode(k, true), sigv4_uri_encode(v, true)))
                .collect();
            enc_q.sort();
            req_target.push('?');
            req_target.push_str(
                &enc_q
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join("&"),
            );
        }

        let mut builder = Request::builder()
            .method(method.clone())
            .uri(&req_target)
            .header(http::header::HOST, &host_header)
            .header(http::header::AUTHORIZATION, &sig.authorization)
            .header("x-amz-date", &sig.x_amz_date)
            .header("x-amz-content-sha256", &sig.x_amz_content_sha256)
            .header(http::header::CONNECTION, "close");

        if !body.is_empty() || method == Method::PUT {
            builder = builder.header(http::header::CONTENT_LENGTH, body.len().to_string());
        }
        for (k, v) in extra_headers {
            let name = http::header::HeaderName::from_bytes(k.as_bytes())
                .map_err(|e| BlobStoreError::Conflict(format!("invalid header name: {e}")))?;
            let val = HeaderValue::from_str(v)
                .map_err(|e| BlobStoreError::Conflict(format!("invalid header value: {e}")))?;
            builder = builder.header(name, val);
        }

        let request = builder
            .body(Full::new(body))
            .map_err(|e| BlobStoreError::Conflict(format!("failed to build S3 request: {e}")))?;

        let timeout = self.config.timeout;
        let is_head = method == Method::HEAD;
        tokio::time::timeout(timeout, async {
            let tcp = TcpStream::connect(addr).await?;
            let _ = tcp.set_nodelay(true);
            let resp = if self.endpoint.is_tls() {
                let server_name = ServerName::try_from(connect_host.clone())
                    .map_err(|_| BlobStoreError::Conflict("invalid TLS server name".into()))?;
                let tls = self
                    .tls_connector
                    .connect(server_name, tcp)
                    .await
                    .map_err(std::io::Error::other)?;
                drive_http1(TokioIo::new(tls), request).await?
            } else {
                drive_http1(TokioIo::new(tcp), request).await?
            };
            let status = resp.status();
            let headers = resp.headers().clone();
            let body = if is_head {
                Bytes::new()
            } else {
                Limited::new(resp.into_body(), MAX_RESPONSE_BODY_BYTES)
                    .collect()
                    .await
                    .map_err(|e| std::io::Error::other(e.to_string()))?
                    .to_bytes()
            };
            if status.is_redirection() {
                return Err(BlobStoreError::Conflict(format!(
                    "S3 redirect rejected ({status})"
                )));
            }
            Ok(S3Response {
                status,
                headers,
                body,
            })
        })
        .await
        .map_err(|_| {
            BlobStoreError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "S3 timeout",
            ))
        })?
    }

    async fn get_full_object(&self, key: &str) -> Result<Option<Bytes>, BlobStoreError> {
        let resp = self
            .send_signed(Method::GET, key, &[], &[], Bytes::new())
            .await?;
        match resp.status {
            s if s.is_success() => Ok(Some(resp.body)),
            StatusCode::NOT_FOUND => Ok(None),
            s => Err(BlobStoreError::Io(std::io::Error::other(format!(
                "S3 GET failed with HTTP {}",
                s.as_u16()
            )))),
        }
    }

    async fn put_object(&self, key: &str, data: Bytes) -> Result<(), BlobStoreError> {
        // Ciphertext-only invariant: strictly generic octet-stream, zero filename/MIME metadata.
        let resp = self
            .send_signed(
                Method::PUT,
                key,
                &[],
                &[("content-type", "application/octet-stream")],
                data,
            )
            .await?;
        if resp.status.is_success() {
            Ok(())
        } else {
            Err(BlobStoreError::Io(std::io::Error::other(format!(
                "S3 PUT failed with HTTP {}",
                resp.status.as_u16()
            ))))
        }
    }

    async fn delete_object(&self, key: &str) -> Result<bool, BlobStoreError> {
        let resp = self
            .send_signed(Method::DELETE, key, &[], &[], Bytes::new())
            .await?;
        match resp.status {
            s if s.is_success() => Ok(true),
            StatusCode::NOT_FOUND => Ok(false),
            s => Err(BlobStoreError::Io(std::io::Error::other(format!(
                "S3 DELETE failed with HTTP {}",
                s.as_u16()
            )))),
        }
    }

    async fn head_object_size(&self, key: &str) -> Result<Option<u64>, BlobStoreError> {
        let resp = self
            .send_signed(Method::HEAD, key, &[], &[], Bytes::new())
            .await?;
        match resp.status {
            s if s.is_success() => {
                let len = resp
                    .headers
                    .get(http::header::CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .unwrap_or(0);
                Ok(Some(len))
            }
            StatusCode::NOT_FOUND => Ok(None),
            s => Err(BlobStoreError::Io(std::io::Error::other(format!(
                "S3 HEAD failed with HTTP {}",
                s.as_u16()
            )))),
        }
    }
}

async fn drive_http1<IO>(
    io: IO,
    request: Request<Full<Bytes>>,
) -> Result<hyper::Response<hyper::body::Incoming>, BlobStoreError>
where
    IO: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (mut sender, conn) = http1::handshake(io)
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender
        .send_request(request)
        .await
        .map_err(|e| BlobStoreError::Io(std::io::Error::other(e.to_string())))
}

#[async_trait]
impl BlobStore for S3ProtocolBlobStore {
    async fn begin(&self, blob_id: &str) -> Result<(), BlobStoreError> {
        let key = Self::staging_key(blob_id)?;
        self.put_object(&key, Bytes::new()).await
    }

    async fn put_chunk(
        &self,
        blob_id: &str,
        offset: u64,
        data: &[u8],
    ) -> Result<u64, BlobStoreError> {
        let final_key = Self::finalized_key(blob_id)?;
        let stage_key = Self::staging_key(blob_id)?;
        let _guard = self.write_locks[write_lock_shard(blob_id)].lock().await;

        if self.head_object_size(&final_key).await?.is_some() {
            return Err(BlobStoreError::Conflict("blob is already finalized".into()));
        }
        let mut buf = self
            .get_full_object(&stage_key)
            .await?
            .map(|b| b.to_vec())
            .unwrap_or_default();

        let off_usize = usize::try_from(offset)
            .map_err(|_| BlobStoreError::Conflict("chunk offset exceeds memory".into()))?;
        if off_usize > buf.len() {
            return Err(BlobStoreError::Conflict(format!(
                "non-contiguous chunk offset {offset} > current staging size {}",
                buf.len()
            )));
        }
        let end_usize = off_usize
            .checked_add(data.len())
            .ok_or_else(|| BlobStoreError::Conflict("chunk offset overflow".into()))?;
        if end_usize > buf.len() {
            buf.resize(end_usize, 0);
        }
        buf[off_usize..end_usize].copy_from_slice(data);
        self.put_object(&stage_key, Bytes::from(buf)).await?;
        Ok(end_usize as u64)
    }

    async fn finalize(&self, blob_id: &str, expected_size: u64) -> Result<u64, BlobStoreError> {
        let final_key = Self::finalized_key(blob_id)?;
        let stage_key = Self::staging_key(blob_id)?;
        let _guard = self.write_locks[write_lock_shard(blob_id)].lock().await;

        if let Some(existing) = self.head_object_size(&final_key).await? {
            if existing == expected_size {
                return Ok(expected_size);
            }
            return Err(BlobStoreError::Conflict(format!(
                "finalized blob size ({existing}) != expected ({expected_size})"
            )));
        }
        let staged = self
            .get_full_object(&stage_key)
            .await?
            .ok_or(BlobStoreError::NotFound)?;
        let actual = staged.len() as u64;
        if actual != expected_size {
            return Err(BlobStoreError::Conflict(format!(
                "staging size ({actual}) != expected ({expected_size})"
            )));
        }
        self.put_object(&final_key, staged).await?;
        let _ = self.delete_object(&stage_key).await;
        Ok(actual)
    }

    async fn get_range(
        &self,
        blob_id: &str,
        start: u64,
        end_inclusive: u64,
    ) -> Result<Vec<u8>, BlobStoreError> {
        if start > end_inclusive {
            return Err(BlobStoreError::Conflict("invalid byte range".into()));
        }
        let key = Self::finalized_key(blob_id)?;
        let range_hdr = format!("bytes={start}-{end_inclusive}");
        let resp = self
            .send_signed(
                Method::GET,
                &key,
                &[],
                &[("range", range_hdr.as_str())],
                Bytes::new(),
            )
            .await?;
        match resp.status {
            StatusCode::PARTIAL_CONTENT => Ok(resp.body.to_vec()),
            StatusCode::OK => {
                if resp.body.is_empty() {
                    return Ok(Vec::new());
                }
                let s = usize::try_from(start)
                    .map_err(|_| BlobStoreError::Conflict("range exceeds memory".into()))?;
                let e = usize::try_from(end_inclusive)
                    .map_err(|_| BlobStoreError::Conflict("range exceeds memory".into()))?;
                if e >= resp.body.len() {
                    return Err(BlobStoreError::Conflict("range not satisfiable".into()));
                }
                Ok(resp.body[s..=e].to_vec())
            }
            StatusCode::NOT_FOUND => Err(BlobStoreError::NotFound),
            StatusCode::RANGE_NOT_SATISFIABLE => {
                Err(BlobStoreError::Conflict("range not satisfiable".into()))
            }
            s => Err(BlobStoreError::Io(std::io::Error::other(format!(
                "S3 range GET failed with HTTP {}",
                s.as_u16()
            )))),
        }
    }

    async fn delete(&self, blob_id: &str) -> Result<bool, BlobStoreError> {
        let final_key = Self::finalized_key(blob_id)?;
        let stage_key = Self::staging_key(blob_id)?;
        let r1 = self.delete_object(&final_key).await?;
        let r2 = self.delete_object(&stage_key).await?;
        Ok(r1 || r2)
    }

    async fn stat(&self, blob_id: &str) -> Result<Option<BlobStat>, BlobStoreError> {
        let final_key = Self::finalized_key(blob_id)?;
        if let Some(size_bytes) = self.head_object_size(&final_key).await? {
            return Ok(Some(BlobStat {
                size_bytes,
                finalized: true,
            }));
        }
        let stage_key = Self::staging_key(blob_id)?;
        if let Some(size_bytes) = self.head_object_size(&stage_key).await? {
            return Ok(Some(BlobStat {
                size_bytes,
                finalized: false,
            }));
        }
        Ok(None)
    }

    async fn iter_expired(
        &self,
        now_ms: u64,
        max_age_ms: u64,
    ) -> Result<Vec<String>, BlobStoreError> {
        let cutoff_ms = now_ms.saturating_sub(max_age_ms);
        let mut expired = Vec::new();
        let mut token: Option<String> = None;

        for _ in 0..MAX_LIST_PAGES {
            let mut query = vec![("list-type", "2")];
            if let Some(ref t) = token {
                query.push(("continuation-token", t.as_str()));
            }
            let resp = self
                .send_signed(Method::GET, "", &query, &[], Bytes::new())
                .await?;
            if !resp.status.is_success() {
                return Err(BlobStoreError::Io(std::io::Error::other(format!(
                    "S3 ListObjectsV2 failed with HTTP {}",
                    resp.status.as_u16()
                ))));
            }
            let xml = std::str::from_utf8(&resp.body)
                .map_err(|e| BlobStoreError::Io(std::io::Error::other(e.to_string())))?;
            let (entries, next_token) = parse_list_objects_v2_xml(xml);
            for (key, mtime_ms) in entries {
                if mtime_ms > cutoff_ms {
                    continue;
                }
                if let Some(id) = extract_blob_id_from_key(&key) {
                    expired.push(id.to_string());
                }
            }
            match next_token {
                Some(t) if !t.is_empty() => token = Some(t),
                _ => break,
            }
        }
        expired.sort();
        expired.dedup();
        Ok(expired)
    }
}

fn extract_blob_id_from_key(key: &str) -> Option<&str> {
    let candidate = key.rsplit('/').next()?;
    if validate_blob_id(candidate).is_ok() {
        Some(candidate)
    } else {
        None
    }
}

/// Minimal bounded parser for S3 `ListObjectsV2` XML responses.
///
/// Returns `(Vec<(key, last_modified_ms)>, next_continuation_token)`.
pub fn parse_list_objects_v2_xml(xml: &str) -> (Vec<(String, u64)>, Option<String>) {
    let mut items = Vec::new();
    let mut cursor = xml;
    while let Some(start) = cursor.find("<Contents>") {
        let after = &cursor[start + "<Contents>".len()..];
        let Some(end) = after.find("</Contents>") else {
            break;
        };
        let block = &after[..end];
        if let Some(key) = extract_xml_tag(block, "Key") {
            let mtime_ms = extract_xml_tag(block, "LastModified")
                .and_then(|s| parse_iso8601_to_ms(&s))
                .unwrap_or(0);
            items.push((unescape_xml(&key), mtime_ms));
        }
        cursor = &after[end + "</Contents>".len()..];
    }
    let truncated =
        extract_xml_tag(xml, "IsTruncated").is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let next_token = if truncated {
        extract_xml_tag(xml, "NextContinuationToken").map(|v| unescape_xml(&v))
    } else {
        None
    };
    (items, next_token)
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let rest = &xml[start..];
    let end = rest.find(&close)?;
    Some(rest[..end].trim().to_string())
}

fn unescape_xml(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn parse_iso8601_to_ms(s: &str) -> Option<u64> {
    // Expected format: "YYYY-MM-DDTHH:MM:SS[.fff]Z" (or "+00:00").
    let trimmed = s.trim();
    let s = trimmed
        .strip_suffix('Z')
        .or_else(|| trimmed.strip_suffix("+00:00"))?;
    let (date, time) = s.split_once('T')?;
    let mut d_parts = date.split('-');
    let year: i64 = d_parts.next()?.parse().ok()?;
    let month: u32 = d_parts.next()?.parse().ok()?;
    let day: u32 = d_parts.next()?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let time_main = time.split('.').next()?;
    let mut t_parts = time_main.split(':');
    let hour: u64 = t_parts.next()?.parse().ok()?;
    let minute: u64 = t_parts.next()?.parse().ok()?;
    let second: u64 = t_parts.next()?.parse().ok()?;
    if hour >= 24 || minute >= 60 || second > 60 {
        return None;
    }

    // Howard Hinnant days_from_civil.
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    if days < 0 {
        return Some(0);
    }
    let secs = (days as u64)
        .checked_mul(86_400)?
        .checked_add(hour * 3_600 + minute * 60 + second)?;
    secs.checked_mul(1_000)
}
