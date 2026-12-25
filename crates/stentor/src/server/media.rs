//! Phase 5 encrypted blob store, short-lived capability tokens, GC, and HTTP media API.
//!
//! **Blind server invariant:** no filename, MIME type, thumbnail, or plaintext media
//! content is ever accepted, logged, or persisted by this module. The server stores only
//! opaque ciphertext streams addressed by random 128-bit lowercase hex blob IDs.

use async_trait::async_trait;
use axum::{
    Json,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::UNIX_EPOCH;
use stentor_core::{AccountId, ConversationId, Redacted, RngSource};
use stentor_crypto::{generate_opaque_token, hash_opaque_token};
use stentor_storage::{BlobRecord, BlobRefRecord, Storage, StorageError};
use tracing::info;

use crate::server::{AppState, auth::require_auth};

const HEADER_UPLOAD_OFFSET: &str = "upload-offset";
const HEADER_UPLOAD_LENGTH: &str = "upload-length";
const HEADER_CAP: &str = "x-stentor-cap";
const MAX_REF_ID_LEN: usize = 128;
const MAX_CAP_ENTRIES: usize = 65_536;
const GC_BATCH_LIMIT: u32 = 500;

/// Errors returned by [`BlobStore`] operations.
#[derive(Debug, thiserror::Error)]
pub enum BlobStoreError {
    /// Blob identifier failed strict 32-char lowercase hex validation.
    #[error("invalid blob id: {0}")]
    InvalidId(String),
    /// Requested blob does not exist.
    #[error("blob not found")]
    NotFound,
    /// Size mismatch during finalization or invalid chunk offset/range.
    #[error("blob conflict: {0}")]
    Conflict(String),
    /// Filesystem or backend I/O error.
    #[error("blob io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Lightweight stat metadata for a stored blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlobStat {
    /// Current size in bytes on disk (staging or finalized).
    pub size_bytes: u64,
    /// True once atomically moved into finalized storage.
    pub finalized: bool,
}

/// Pluggable encrypted blob storage port.
#[async_trait]
pub trait BlobStore: Send + Sync {
    /// Allocate a staging slot for `blob_id`.
    async fn begin(&self, blob_id: &str) -> Result<(), BlobStoreError>;

    /// Write `data` at `offset` inside the staging object and return the new end offset.
    async fn put_chunk(
        &self,
        blob_id: &str,
        offset: u64,
        data: &[u8],
    ) -> Result<u64, BlobStoreError>;

    /// Verify `expected_size` and atomically promote the staging object to finalized storage.
    async fn finalize(&self, blob_id: &str, expected_size: u64) -> Result<u64, BlobStoreError>;

    /// Read inclusive byte range `[start..=end_inclusive]` from a finalized blob.
    async fn get_range(
        &self,
        blob_id: &str,
        start: u64,
        end_inclusive: u64,
    ) -> Result<Vec<u8>, BlobStoreError>;

    /// Delete finalized and/or staging files for `blob_id`. Returns `true` if anything was deleted.
    async fn delete(&self, blob_id: &str) -> Result<bool, BlobStoreError>;

    /// Inspect current size and finalization state on the backing store.
    async fn stat(&self, blob_id: &str) -> Result<Option<BlobStat>, BlobStoreError>;

    /// Return blob IDs whose modification time is older than `now_ms - max_age_ms`.
    async fn iter_expired(
        &self,
        now_ms: u64,
        max_age_ms: u64,
    ) -> Result<Vec<String>, BlobStoreError>;
}

/// Strictly validate that `blob_id` is 32 lowercase ASCII hex chars (prevents path traversal).
pub fn validate_blob_id(blob_id: &str) -> Result<[u8; 16], BlobStoreError> {
    if blob_id.len() != 32
        || !blob_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(BlobStoreError::InvalidId(
            "must be exactly 32 lowercase hex characters".into(),
        ));
    }
    let mut out = [0u8; 16];
    let bytes = blob_id.as_bytes();
    for i in 0..16 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, BlobStoreError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(BlobStoreError::InvalidId("invalid hex character".into())),
    }
}

/// 2-level sharded filesystem implementation of [`BlobStore`] (`<root>/<aa>/<bb>/<hex>`).
#[derive(Debug, Clone)]
pub struct DiskBlobStore {
    root: PathBuf,
    fsync: bool,
    fsync_per_chunk: bool,
}

impl DiskBlobStore {
    /// Create a new sharded disk blob store rooted at `root`.
    ///
    /// When `fsync` is `true`, `finalize()` calls `sync_all()` before atomic rename.
    /// Per-chunk `sync_all()` defaults to `false`; enable it via [`Self::with_fsync_per_chunk`].
    #[must_use]
    pub fn new(root: impl Into<PathBuf>, fsync: bool) -> Self {
        Self {
            root: root.into(),
            fsync,
            fsync_per_chunk: false,
        }
    }

    /// Enable or disable strict per-chunk `sync_all()` on `begin()` and `put_chunk()`.
    #[must_use]
    pub fn with_fsync_per_chunk(mut self, fsync_per_chunk: bool) -> Self {
        self.fsync_per_chunk = fsync_per_chunk;
        self
    }

    fn shard_dir(&self, blob_id: &str) -> Result<PathBuf, BlobStoreError> {
        let _ = validate_blob_id(blob_id)?;
        Ok(self.root.join(&blob_id[0..2]).join(&blob_id[2..4]))
    }

    fn final_path(&self, blob_id: &str) -> Result<PathBuf, BlobStoreError> {
        Ok(self.shard_dir(blob_id)?.join(blob_id))
    }

    fn part_path(&self, blob_id: &str) -> Result<PathBuf, BlobStoreError> {
        Ok(self.shard_dir(blob_id)?.join(format!("{blob_id}.part")))
    }
}

#[async_trait]
impl BlobStore for DiskBlobStore {
    async fn begin(&self, blob_id: &str) -> Result<(), BlobStoreError> {
        let dir = self.shard_dir(blob_id)?;
        let part = self.part_path(blob_id)?;
        let fsync_chunk = self.fsync && self.fsync_per_chunk;
        tokio::task::spawn_blocking(move || {
            fs::create_dir_all(&dir)?;
            let file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(&part)?;
            if fsync_chunk {
                file.sync_all()?;
            }
            Ok(())
        })
        .await
        .map_err(|e| BlobStoreError::Io(std::io::Error::other(e)))?
    }

    async fn put_chunk(
        &self,
        blob_id: &str,
        offset: u64,
        data: &[u8],
    ) -> Result<u64, BlobStoreError> {
        let dir = self.shard_dir(blob_id)?;
        let part = self.part_path(blob_id)?;
        let final_p = self.final_path(blob_id)?;
        let chunk = data.to_vec();
        let fsync_chunk = self.fsync && self.fsync_per_chunk;
        tokio::task::spawn_blocking(move || {
            if final_p.exists() {
                return Err(BlobStoreError::Conflict("blob is already finalized".into()));
            }
            fs::create_dir_all(&dir)?;
            let mut file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&part)?;
            file.seek(SeekFrom::Start(offset))?;
            file.write_all(&chunk)?;
            if fsync_chunk {
                file.sync_all()?;
            }
            let end_offset = offset
                .checked_add(chunk.len() as u64)
                .ok_or_else(|| BlobStoreError::Conflict("chunk offset overflow".into()))?;
            Ok(end_offset)
        })
        .await
        .map_err(|e| BlobStoreError::Io(std::io::Error::other(e)))?
    }

    async fn finalize(&self, blob_id: &str, expected_size: u64) -> Result<u64, BlobStoreError> {
        let part = self.part_path(blob_id)?;
        let final_p = self.final_path(blob_id)?;
        let fsync = self.fsync;
        tokio::task::spawn_blocking(move || {
            if final_p.exists() {
                let meta = fs::metadata(&final_p)?;
                if meta.len() == expected_size {
                    return Ok(expected_size);
                }
                return Err(BlobStoreError::Conflict(format!(
                    "finalized blob size ({}) != expected ({expected_size})",
                    meta.len()
                )));
            }
            if !part.exists() {
                return Err(BlobStoreError::NotFound);
            }
            let file = OpenOptions::new().read(true).write(true).open(&part)?;
            let actual = file.metadata()?.len();
            if actual != expected_size {
                return Err(BlobStoreError::Conflict(format!(
                    "staging size ({actual}) != expected ({expected_size})"
                )));
            }
            if fsync {
                file.sync_all()?;
            }
            drop(file);
            fs::rename(&part, &final_p)?;
            Ok(actual)
        })
        .await
        .map_err(|e| BlobStoreError::Io(std::io::Error::other(e)))?
    }

    async fn get_range(
        &self,
        blob_id: &str,
        start: u64,
        end_inclusive: u64,
    ) -> Result<Vec<u8>, BlobStoreError> {
        let final_p = self.final_path(blob_id)?;
        tokio::task::spawn_blocking(move || {
            let mut file = File::open(&final_p).map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    BlobStoreError::NotFound
                } else {
                    BlobStoreError::Io(e)
                }
            })?;
            let total = file.metadata()?.len();
            if total == 0 {
                return Ok(Vec::new());
            }
            if start > end_inclusive || end_inclusive >= total {
                return Err(BlobStoreError::Conflict("range not satisfiable".into()));
            }
            let len = end_inclusive
                .checked_sub(start)
                .and_then(|d| d.checked_add(1))
                .ok_or_else(|| BlobStoreError::Conflict("invalid range".into()))?;
            let len_usize = usize::try_from(len)
                .map_err(|_| BlobStoreError::Conflict("range exceeds memory limit".into()))?;
            file.seek(SeekFrom::Start(start))?;
            let mut buf = vec![0u8; len_usize];
            file.read_exact(&mut buf)?;
            Ok(buf)
        })
        .await
        .map_err(|e| BlobStoreError::Io(std::io::Error::other(e)))?
    }

    async fn delete(&self, blob_id: &str) -> Result<bool, BlobStoreError> {
        let part = self.part_path(blob_id)?;
        let final_p = self.final_path(blob_id)?;
        tokio::task::spawn_blocking(move || {
            let mut removed = false;
            for path in [final_p, part] {
                match fs::remove_file(&path) {
                    Ok(()) => removed = true,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(BlobStoreError::Io(e)),
                }
            }
            Ok(removed)
        })
        .await
        .map_err(|e| BlobStoreError::Io(std::io::Error::other(e)))?
    }

    async fn stat(&self, blob_id: &str) -> Result<Option<BlobStat>, BlobStoreError> {
        let part = self.part_path(blob_id)?;
        let final_p = self.final_path(blob_id)?;
        tokio::task::spawn_blocking(move || {
            if let Ok(meta) = fs::metadata(&final_p) {
                return Ok(Some(BlobStat {
                    size_bytes: meta.len(),
                    finalized: true,
                }));
            }
            if let Ok(meta) = fs::metadata(&part) {
                return Ok(Some(BlobStat {
                    size_bytes: meta.len(),
                    finalized: false,
                }));
            }
            Ok(None)
        })
        .await
        .map_err(|e| BlobStoreError::Io(std::io::Error::other(e)))?
    }

    async fn iter_expired(
        &self,
        now_ms: u64,
        max_age_ms: u64,
    ) -> Result<Vec<String>, BlobStoreError> {
        let root = self.root.clone();
        let cutoff_ms = now_ms.saturating_sub(max_age_ms);
        tokio::task::spawn_blocking(move || {
            let mut expired = Vec::new();
            if !root.exists() {
                return Ok(expired);
            }
            for l1 in fs::read_dir(&root)? {
                let l1 = l1?;
                if !l1.file_type()?.is_dir() {
                    continue;
                }
                for l2 in fs::read_dir(l1.path())? {
                    let l2 = l2?;
                    if !l2.file_type()?.is_dir() {
                        continue;
                    }
                    for entry in fs::read_dir(l2.path())? {
                        let entry = entry?;
                        let meta = entry.metadata()?;
                        if !meta.is_file() {
                            continue;
                        }
                        let mtime_ms = meta
                            .modified()
                            .ok()
                            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
                        if mtime_ms > cutoff_ms {
                            continue;
                        }
                        let name = entry.file_name().to_string_lossy().into_owned();
                        let candidate = name.strip_suffix(".part").unwrap_or(&name);
                        if validate_blob_id(candidate).is_ok() {
                            expired.push(candidate.to_string());
                        }
                    }
                }
            }
            // Ensure deterministic ordering and deduplicate if both .part and final exist.
            expired.sort();
            expired.dedup();
            Ok(expired)
        })
        .await
        .map_err(|e| BlobStoreError::Io(std::io::Error::other(e)))?
    }
}

/// Capability permission scope for short-lived blob tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlobCapScope {
    /// Allows `HEAD` and `GET` range downloads.
    Read,
    /// Allows `HEAD`, `PATCH`, and `POST /finalize`.
    Write,
    /// Allows both read and write operations.
    ReadWrite,
}

impl BlobCapScope {
    fn allows_read(self) -> bool {
        matches!(self, Self::Read | Self::ReadWrite)
    }

    fn allows_write(self) -> bool {
        matches!(self, Self::Write | Self::ReadWrite)
    }
}

#[derive(Debug, Clone)]
struct StoredBlobCap {
    blob_id: [u8; 16],
    account_id: AccountId,
    scope: BlobCapScope,
    expires_at_ms: u64,
    token_hash: String,
}

/// Bounded in-memory store for short-lived opaque blob capability tokens.
///
/// Uses Stentor's audited opaque token generator + SHA-256 hash + constant-time check.
#[derive(Clone, Default)]
pub struct BlobCapStore {
    caps: Arc<DashMap<String, StoredBlobCap>>,
}

impl BlobCapStore {
    /// Create an empty capability store.
    #[must_use]
    pub fn new() -> Self {
        Self {
            caps: Arc::new(DashMap::new()),
        }
    }

    /// Mint a short-lived capability token scoped to a single blob ID.
    pub fn mint(
        &self,
        rng: &dyn RngSource,
        blob_id: [u8; 16],
        account_id: AccountId,
        scope: BlobCapScope,
        now_ms: u64,
        ttl_secs: u64,
    ) -> Result<(String, u64), BlobStoreError> {
        if self.caps.len() >= MAX_CAP_ENTRIES {
            self.caps.retain(|_, v| v.expires_at_ms > now_ms);
            if self.caps.len() >= MAX_CAP_ENTRIES {
                return Err(BlobStoreError::Conflict(
                    "capability store capacity exceeded".into(),
                ));
            }
        }
        let token = generate_opaque_token(rng, "blb")
            .map_err(|e| BlobStoreError::Conflict(e.to_string()))?;
        let token_hash = hash_opaque_token(token.expose());
        let expires_at_ms = now_ms.saturating_add(ttl_secs.saturating_mul(1000));
        self.caps.insert(
            token_hash.clone(),
            StoredBlobCap {
                blob_id,
                account_id,
                scope,
                expires_at_ms,
                token_hash,
            },
        );
        Ok((token.expose().to_string(), expires_at_ms))
    }

    /// Verify a presented capability token against `blob_id`, expiry, and required permission.
    #[must_use]
    pub fn verify(
        &self,
        raw_token: &str,
        blob_id: &[u8; 16],
        now_ms: u64,
        need_write: bool,
    ) -> Option<AccountId> {
        use subtle::ConstantTimeEq;
        let lookup_hash = hash_opaque_token(raw_token);
        let entry = self.caps.get(&lookup_hash)?;
        if !bool::from(lookup_hash.as_bytes().ct_eq(entry.token_hash.as_bytes())) {
            return None;
        }
        let account_id = entry.account_id;
        let expired = entry.expires_at_ms <= now_ms;
        let scope_ok = if need_write {
            entry.scope.allows_write()
        } else {
            entry.scope.allows_read()
        };
        let blob_ok = &entry.blob_id == blob_id;
        drop(entry);
        if expired {
            self.caps.remove(&lookup_hash);
            return None;
        }
        if blob_ok && scope_ok {
            Some(account_id)
        } else {
            None
        }
    }

    /// Immediately revoke a capability token.
    pub fn revoke(&self, raw_token: &str) -> bool {
        let hash = hash_opaque_token(raw_token);
        self.caps.remove(&hash).is_some()
    }
}

/// Summary report returned by [`run_blob_gc`].
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct GcReport {
    /// Number of GC-eligible blob records inspected.
    pub candidates: usize,
    /// Number of blobs actually deleted (always 0 when `dry_run = true`).
    pub deleted: usize,
    /// Total bytes reclaimed (or reclaimable when `dry_run = true`).
    pub reclaimed_bytes: u64,
    /// Whether this run skipped destructive deletes.
    pub dry_run: bool,
}

/// Sweep GC-eligible blobs (expired uploads/TTL or soft-deleted past `grace_ms`).
pub async fn run_blob_gc(
    storage: &dyn Storage,
    blob_store: &dyn BlobStore,
    now_ms: u64,
    grace_ms: u64,
    dry_run: bool,
) -> Result<GcReport, StorageError> {
    let candidates = storage
        .list_gc_eligible_blobs(now_ms, grace_ms, GC_BATCH_LIMIT)
        .await?;
    let mut report = GcReport {
        candidates: candidates.len(),
        deleted: 0,
        reclaimed_bytes: 0,
        dry_run,
    };

    for rec in candidates {
        let hex_id = hex::encode(rec.id);
        let size = if let Ok(Some(stat)) = blob_store.stat(&hex_id).await {
            stat.size_bytes
        } else {
            rec.uploaded_size
        };
        if dry_run {
            report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(size);
            continue;
        }
        if let Err(e) = blob_store.delete(&hex_id).await {
            return Err(StorageError::Database(format!(
                "blob delete failed during GC: {e}"
            )));
        }
        if storage.delete_blob_record(&rec.id).await? {
            report.deleted += 1;
            report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(size);
            metrics::counter!("stentor_blobs_gc_deleted_total").increment(1);
        }
    }

    Ok(report)
}

#[derive(Debug, Serialize)]
struct ErrJson {
    error: String,
}

fn err_resp(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ErrJson { error: msg.into() })).into_response()
}

/// Query string supporting `?cap=` for browser `<img src>` / `<video src>` / Range requests.
#[derive(Debug, Deserialize, Default)]
pub struct CapQuery {
    /// Optional short-lived capability token.
    pub cap: Option<String>,
}

fn extract_cap(headers: &HeaderMap, query: &CapQuery) -> Option<String> {
    headers
        .get(HEADER_CAP)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            query
                .cap
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
}

async fn authorize_blob_access(
    state: &AppState,
    headers: &HeaderMap,
    query: &CapQuery,
    blob_id: &[u8; 16],
    need_write: bool,
) -> Result<(AccountId, bool), Response> {
    if let Some(cap) = extract_cap(headers, query) {
        return state
            .blob_caps
            .verify(&cap, blob_id, state.clock.now_ms(), need_write)
            .map(|acc| (acc, true))
            .ok_or_else(|| err_resp(StatusCode::UNAUTHORIZED, "invalid or expired capability"));
    }
    let ctx = require_auth(state, headers).await?;
    Ok((ctx.account_id, false))
}

fn parse_range_header(range_val: &str, total_len: u64) -> Option<(u64, u64)> {
    let spec = range_val.trim().strip_prefix("bytes=")?;
    // Reject multi-range requests for simplicity and safety.
    if spec.contains(',') {
        return None;
    }
    let (start_s, end_s) = spec.split_once('-')?;
    if total_len == 0 {
        return None;
    }
    if start_s.is_empty() {
        let suffix: u64 = end_s.trim().parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = total_len.saturating_sub(suffix);
        return Some((start, total_len - 1));
    }
    let start: u64 = start_s.trim().parse().ok()?;
    if start >= total_len {
        return None;
    }
    let end = if end_s.trim().is_empty() {
        total_len - 1
    } else {
        end_s.trim().parse::<u64>().ok()?.min(total_len - 1)
    };
    if start > end {
        return None;
    }
    Some((start, end))
}

fn parse_optional_hex_32(s: &str) -> Option<Vec<u8>> {
    let trimmed = s.trim();
    if trimmed.len() != 64 {
        return None;
    }
    hex::decode(trimmed).ok()
}

/// Request body for `POST /v1/blobs`.
#[derive(Debug, Deserialize)]
pub struct CreateBlobRequest {
    /// Declared total ciphertext length in bytes.
    pub expected_size: u64,
    /// Optional SHA-256 root hash of the encrypted stream (64 hex chars).
    pub sha256_root_hex: Option<String>,
}

/// Request body for `POST /v1/blobs/{id}/finalize`.
#[derive(Debug, Deserialize, Default)]
pub struct FinalizeBlobRequest {
    /// Optional initial reference ID (defaults to a generated random ID).
    pub ref_id: Option<String>,
    /// Optional opaque conversation UUID string.
    pub conversation_id: Option<String>,
    /// Optional SHA-256 root hash of the encrypted stream (64 hex chars).
    pub sha256_root_hex: Option<String>,
}

/// Request body for `POST /v1/blobs/{id}/refs`.
#[derive(Debug, Deserialize)]
pub struct AddBlobRefRequest {
    /// Opaque reference ID (e.g., message ID).
    pub ref_id: String,
    /// Optional opaque conversation UUID string.
    pub conversation_id: Option<String>,
}

/// Request body for `POST /v1/blobs/{id}/cap`.
#[derive(Debug, Deserialize, Default)]
pub struct MintBlobCapRequest {
    /// Requested scope (`read`, `write`, `read_write`; defaults to `read`).
    pub scope: Option<BlobCapScope>,
    /// Optional TTL override in seconds (capped at `blobs.capability_ttl_secs`).
    pub ttl_secs: Option<u64>,
}

/// `POST /v1/blobs` — initialize a resumable encrypted blob upload.
pub async fn create_blob_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateBlobRequest>,
) -> Response {
    let ctx = match require_auth(&state, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let max_blob_bytes = state.config.blobs.max_blob_mb.saturating_mul(1024 * 1024);
    if req.expected_size == 0 || req.expected_size > max_blob_bytes {
        return err_resp(
            StatusCode::PAYLOAD_TOO_LARGE,
            "expected_size exceeds max_blob_mb or is zero",
        );
    }
    let sha256_root = match req.sha256_root_hex.as_deref() {
        Some(h) => match parse_optional_hex_32(h) {
            Some(bytes) => Some(bytes),
            None => return err_resp(StatusCode::BAD_REQUEST, "invalid sha256_root_hex"),
        },
        None => None,
    };

    let quota_bytes = state
        .config
        .blobs
        .account_quota_mb
        .saturating_mul(1024 * 1024);
    let current_usage = match state.storage.account_blob_usage_bytes(ctx.account_id).await {
        Ok(u) => u,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if current_usage.saturating_add(req.expected_size) > quota_bytes {
        return err_resp(
            StatusCode::INSUFFICIENT_STORAGE,
            "account blob quota exceeded",
        );
    }

    let mut blob_id = [0u8; 16];
    if let Err(e) = state.rng.fill_bytes(&mut blob_id) {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }
    let blob_id_hex = hex::encode(blob_id);

    if let Err(e) = state.blob_store.begin(&blob_id_hex).await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }

    let now_ms = state.clock.now_ms();
    let ttl_ms = u64::from(state.config.blobs.ttl_days).saturating_mul(24 * 60 * 60 * 1000);
    let expires_at_ms = now_ms.saturating_add(ttl_ms);

    let rec = BlobRecord {
        id: blob_id,
        owner_account: ctx.account_id,
        expected_size: req.expected_size,
        uploaded_size: 0,
        finalized: false,
        sha256_root,
        ref_count: 0,
        soft_deleted_at_ms: None,
        expires_at_ms,
        created_at_ms: now_ms,
        updated_at_ms: now_ms,
    };
    if let Err(e) = state.storage.create_blob(&rec).await {
        let _ = state.blob_store.delete(&blob_id_hex).await;
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }

    let (upload_token, cap_expires_at_ms) = match state.blob_caps.mint(
        state.rng.as_ref(),
        blob_id,
        ctx.account_id,
        BlobCapScope::Write,
        now_ms,
        state.config.blobs.capability_ttl_secs,
    ) {
        Ok(v) => v,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    info!(blob = %Redacted(&blob_id), expected_size = req.expected_size, "blob upload initialized");
    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "blob_id": blob_id_hex,
            "upload_offset": 0,
            "max_chunk_bytes": state.config.blobs.chunk_max_bytes,
            "upload_token": upload_token,
            "upload_token_expires_at_ms": cap_expires_at_ms,
            "expires_at_ms": expires_at_ms,
        })),
    )
        .into_response()
}

/// `HEAD /v1/blobs/{id}` — inspect upload progress or finalized blob size.
pub async fn head_blob_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
    Query(query): Query<CapQuery>,
) -> Response {
    let blob_id = match validate_blob_id(&id_str) {
        Ok(id) => id,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let (account_id, via_cap) =
        match authorize_blob_access(&state, &headers, &query, &blob_id, false).await {
            Ok(v) => v,
            Err(_) if extract_cap(&headers, &query).is_some() => {
                // Also allow write-scoped upload tokens to poll HEAD for resume offset.
                match authorize_blob_access(&state, &headers, &query, &blob_id, true).await {
                    Ok(v) => v,
                    Err(r) => return r,
                }
            }
            Err(r) => return r,
        };

    let blob = match state.storage.get_blob(&blob_id).await {
        Ok(Some(b)) => b,
        Ok(None) => return err_resp(StatusCode::NOT_FOUND, "blob not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if !blob.finalized && !via_cap && blob.owner_account != account_id {
        return err_resp(StatusCode::FORBIDDEN, "not blob owner");
    }

    let mut resp = StatusCode::OK.into_response();
    let h = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&blob.uploaded_size.to_string()) {
        h.insert(HEADER_UPLOAD_OFFSET, v);
    }
    if let Ok(v) = HeaderValue::from_str(&blob.expected_size.to_string()) {
        h.insert(HEADER_UPLOAD_LENGTH, v);
    }
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if blob.finalized
        && let Ok(v) = HeaderValue::from_str(&blob.expected_size.to_string())
    {
        h.insert(header::CONTENT_LENGTH, v);
    }
    resp
}

/// `PATCH /v1/blobs/{id}` — write a chunk at `Upload-Offset`.
pub async fn patch_blob_chunk_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
    Query(query): Query<CapQuery>,
    body: Bytes,
) -> Response {
    let blob_id = match validate_blob_id(&id_str) {
        Ok(id) => id,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let (account_id, _via_cap) =
        match authorize_blob_access(&state, &headers, &query, &blob_id, true).await {
            Ok(v) => v,
            Err(r) => return r,
        };

    let blob = match state.storage.get_blob(&blob_id).await {
        Ok(Some(b)) => b,
        Ok(None) => return err_resp(StatusCode::NOT_FOUND, "blob not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if blob.owner_account != account_id {
        return err_resp(StatusCode::FORBIDDEN, "not blob owner");
    }
    if blob.finalized {
        return err_resp(StatusCode::CONFLICT, "blob is already finalized");
    }

    let Some(offset_hdr) = headers
        .get(HEADER_UPLOAD_OFFSET)
        .and_then(|v| v.to_str().ok())
    else {
        return err_resp(StatusCode::BAD_REQUEST, "missing Upload-Offset header");
    };
    let Ok(offset) = offset_hdr.trim().parse::<u64>() else {
        return err_resp(StatusCode::BAD_REQUEST, "invalid Upload-Offset header");
    };

    if offset != blob.uploaded_size {
        let mut resp = (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": "upload offset mismatch",
                "upload_offset": blob.uploaded_size,
            })),
        )
            .into_response();
        if let Ok(v) = HeaderValue::from_str(&blob.uploaded_size.to_string()) {
            resp.headers_mut().insert(HEADER_UPLOAD_OFFSET, v);
        }
        return resp;
    }

    if body.len() > state.config.blobs.chunk_max_bytes {
        return err_resp(
            StatusCode::PAYLOAD_TOO_LARGE,
            "chunk exceeds blobs.chunk_max_bytes",
        );
    }
    let Some(new_end) = offset.checked_add(body.len() as u64) else {
        return err_resp(StatusCode::BAD_REQUEST, "offset overflow");
    };
    if new_end > blob.expected_size {
        return err_resp(StatusCode::BAD_REQUEST, "chunk exceeds expected_size");
    }

    let new_offset = match state.blob_store.put_chunk(&id_str, offset, &body).await {
        Ok(n) => n,
        Err(BlobStoreError::Conflict(m)) => return err_resp(StatusCode::CONFLICT, m),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if let Err(e) = state
        .storage
        .set_blob_uploaded_size(&blob_id, new_offset, state.clock.now_ms())
        .await
    {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }

    metrics::counter!("stentor_blobs_bytes_written_total").increment(body.len() as u64);

    let mut resp = (
        StatusCode::OK,
        Json(serde_json::json!({
            "blob_id": id_str,
            "upload_offset": new_offset,
            "expected_size": blob.expected_size,
        })),
    )
        .into_response();
    if let Ok(v) = HeaderValue::from_str(&new_offset.to_string()) {
        resp.headers_mut().insert(HEADER_UPLOAD_OFFSET, v);
    }
    resp
}

/// `POST /v1/blobs/{id}/finalize` — atomically finalize upload and attach initial reference.
pub async fn finalize_blob_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
    Query(query): Query<CapQuery>,
    body: Option<Json<FinalizeBlobRequest>>,
) -> Response {
    let blob_id = match validate_blob_id(&id_str) {
        Ok(id) => id,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let (account_id, _via_cap) =
        match authorize_blob_access(&state, &headers, &query, &blob_id, true).await {
            Ok(v) => v,
            Err(r) => return r,
        };

    let blob = match state.storage.get_blob(&blob_id).await {
        Ok(Some(b)) => b,
        Ok(None) => return err_resp(StatusCode::NOT_FOUND, "blob not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    if blob.owner_account != account_id {
        return err_resp(StatusCode::FORBIDDEN, "not blob owner");
    }
    if blob.uploaded_size != blob.expected_size {
        return err_resp(
            StatusCode::CONFLICT,
            format!(
                "incomplete upload: {} of {} bytes",
                blob.uploaded_size, blob.expected_size
            ),
        );
    }

    let req = body.map(|Json(r)| r).unwrap_or_default();
    let sha256_root = match req.sha256_root_hex.as_deref() {
        Some(h) => match parse_optional_hex_32(h) {
            Some(bytes) => Some(bytes),
            None => return err_resp(StatusCode::BAD_REQUEST, "invalid sha256_root_hex"),
        },
        None => None,
    };
    let conversation_id = match req.conversation_id.as_deref() {
        Some(c) => match ConversationId::parse_str(c) {
            Ok(id) => Some(id),
            Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
        },
        None => None,
    };
    let ref_id_str = match req.ref_id {
        Some(r) if !r.trim().is_empty() => {
            if r.len() > MAX_REF_ID_LEN {
                return err_resp(StatusCode::BAD_REQUEST, "ref_id too long");
            }
            r
        }
        _ => {
            let mut raw = [0u8; 16];
            if let Err(e) = state.rng.fill_bytes(&mut raw) {
                return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
            }
            hex::encode(raw)
        }
    };

    let size_bytes = match state.blob_store.finalize(&id_str, blob.expected_size).await {
        Ok(s) => s,
        Err(BlobStoreError::Conflict(m)) => return err_resp(StatusCode::CONFLICT, m),
        Err(BlobStoreError::NotFound) => {
            return err_resp(StatusCode::NOT_FOUND, "staging not found");
        }
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let now_ms = state.clock.now_ms();
    let finalized = match state
        .storage
        .finalize_blob(&blob_id, sha256_root.as_deref(), now_ms)
        .await
    {
        Ok(b) => b,
        Err(StorageError::Conflict(m)) => return err_resp(StatusCode::CONFLICT, m),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let initial_ref = BlobRefRecord {
        blob_id,
        ref_id: ref_id_str.as_bytes().to_vec(),
        conversation_id,
        account_id,
        created_at_ms: now_ms,
    };
    if let Err(e) = state.storage.add_blob_ref(&initial_ref, now_ms).await {
        return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    }

    let (download_token, cap_expires_at_ms) = match state.blob_caps.mint(
        state.rng.as_ref(),
        blob_id,
        account_id,
        BlobCapScope::Read,
        now_ms,
        state.config.blobs.capability_ttl_secs,
    ) {
        Ok(v) => v,
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    metrics::counter!("stentor_blobs_uploaded_total").increment(1);
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "blob_id": id_str,
            "size_bytes": size_bytes,
            "ref_id": ref_id_str,
            "download_token": download_token,
            "download_token_expires_at_ms": cap_expires_at_ms,
            "expires_at_ms": finalized.expires_at_ms,
        })),
    )
        .into_response()
}

/// `GET /v1/blobs/{id}` — download full blob or byte range (`206 Partial Content`).
pub async fn get_blob_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
    Query(query): Query<CapQuery>,
) -> Response {
    let blob_id = match validate_blob_id(&id_str) {
        Ok(id) => id,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    if let Err(r) = authorize_blob_access(&state, &headers, &query, &blob_id, false).await {
        return r;
    }

    let blob = match state.storage.get_blob(&blob_id).await {
        Ok(Some(b)) if b.finalized => b,
        Ok(_) => return err_resp(StatusCode::NOT_FOUND, "blob not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    let total = blob.expected_size;
    let range_hdr = headers.get(header::RANGE).and_then(|v| v.to_str().ok());
    let (status, start, end_inclusive) = if let Some(raw_range) = range_hdr {
        match parse_range_header(raw_range, total) {
            Some((s, e)) => (StatusCode::PARTIAL_CONTENT, s, e),
            None => {
                let mut resp = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
                if let Ok(v) = HeaderValue::from_str(&format!("bytes */{total}")) {
                    resp.headers_mut().insert(header::CONTENT_RANGE, v);
                }
                return resp;
            }
        }
    } else if total == 0 {
        (StatusCode::OK, 0, 0)
    } else {
        (StatusCode::OK, 0, total - 1)
    };

    let bytes = match state
        .blob_store
        .get_range(&id_str, start, end_inclusive)
        .await
    {
        Ok(b) => b,
        Err(BlobStoreError::NotFound) => return err_resp(StatusCode::NOT_FOUND, "blob missing"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };

    if status == StatusCode::PARTIAL_CONTENT {
        metrics::counter!("stentor_blobs_range_reads_total").increment(1);
    }

    let mut resp = (status, bytes).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, immutable"),
    );
    if status == StatusCode::PARTIAL_CONTENT
        && let Ok(v) = HeaderValue::from_str(&format!("bytes {start}-{end_inclusive}/{total}"))
    {
        h.insert(header::CONTENT_RANGE, v);
    }
    resp
}

/// `POST /v1/blobs/{id}/refs` — forward-by-reference (atomic refcount bump & resurrection).
pub async fn add_blob_ref_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
    Json(req): Json<AddBlobRefRequest>,
) -> Response {
    let ctx = match require_auth(&state, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let blob_id = match validate_blob_id(&id_str) {
        Ok(id) => id,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    if req.ref_id.trim().is_empty() || req.ref_id.len() > MAX_REF_ID_LEN {
        return err_resp(StatusCode::BAD_REQUEST, "invalid ref_id");
    }
    let conversation_id = match req.conversation_id.as_deref() {
        Some(c) => match ConversationId::parse_str(c) {
            Ok(id) => Some(id),
            Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
        },
        None => None,
    };
    let now_ms = state.clock.now_ms();
    let before = match state.storage.get_blob(&blob_id).await {
        Ok(Some(b)) => b,
        Ok(None) => return err_resp(StatusCode::NOT_FOUND, "blob not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let was_soft_deleted = before.soft_deleted_at_ms.is_some();

    let rec = BlobRefRecord {
        blob_id,
        ref_id: req.ref_id.as_bytes().to_vec(),
        conversation_id,
        account_id: ctx.account_id,
        created_at_ms: now_ms,
    };
    match state.storage.add_blob_ref(&rec, now_ms).await {
        Ok((updated, inserted)) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "blob_id": id_str,
                "ref_id": req.ref_id,
                "ref_count": updated.ref_count,
                "inserted": inserted,
                "resurrected": inserted && was_soft_deleted,
            })),
        )
            .into_response(),
        Err(StorageError::NotFound(_)) => err_resp(StatusCode::NOT_FOUND, "blob not found"),
        Err(StorageError::Conflict(m)) => err_resp(StatusCode::CONFLICT, m),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// `DELETE /v1/blobs/{id}/refs/{ref_id}` — drop reference (soft-deletes when `ref_count == 0`).
pub async fn remove_blob_ref_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((id_str, ref_id)): Path<(String, String)>,
) -> Response {
    if let Err(r) = require_auth(&state, &headers).await {
        return r;
    }
    let blob_id = match validate_blob_id(&id_str) {
        Ok(id) => id,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    if ref_id.trim().is_empty() || ref_id.len() > MAX_REF_ID_LEN {
        return err_resp(StatusCode::BAD_REQUEST, "invalid ref_id");
    }
    let now_ms = state.clock.now_ms();
    let grace_ms = u64::from(state.config.blobs.gc_grace_hours).saturating_mul(60 * 60 * 1000);
    match state
        .storage
        .remove_blob_ref(&blob_id, ref_id.as_bytes(), now_ms, grace_ms)
        .await
    {
        Ok((updated, removed)) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "blob_id": id_str,
                "ref_id": ref_id,
                "ref_count": updated.ref_count,
                "removed": removed,
                "soft_deleted_at_ms": updated.soft_deleted_at_ms,
                "expires_at_ms": updated.expires_at_ms,
            })),
        )
            .into_response(),
        Err(StorageError::NotFound(_)) => err_resp(StatusCode::NOT_FOUND, "blob not found"),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// `POST /v1/blobs/{id}/cap` — mint a short-lived read/write capability token.
pub async fn mint_blob_cap_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
    body: Option<Json<MintBlobCapRequest>>,
) -> Response {
    let ctx = match require_auth(&state, &headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let blob_id = match validate_blob_id(&id_str) {
        Ok(id) => id,
        Err(e) => return err_resp(StatusCode::BAD_REQUEST, e.to_string()),
    };
    let blob = match state.storage.get_blob(&blob_id).await {
        Ok(Some(b)) => b,
        Ok(None) => return err_resp(StatusCode::NOT_FOUND, "blob not found"),
        Err(e) => return err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let req = body.map(|Json(r)| r).unwrap_or_default();
    let scope = req.scope.unwrap_or(BlobCapScope::Read);
    if scope.allows_write() && blob.owner_account != ctx.account_id {
        return err_resp(
            StatusCode::FORBIDDEN,
            "only owner can mint write capabilities",
        );
    }
    let ttl_secs = req
        .ttl_secs
        .unwrap_or(state.config.blobs.capability_ttl_secs)
        .clamp(1, state.config.blobs.capability_ttl_secs);
    match state.blob_caps.mint(
        state.rng.as_ref(),
        blob_id,
        ctx.account_id,
        scope,
        state.clock.now_ms(),
        ttl_secs,
    ) {
        Ok((token, expires_at_ms)) => (
            StatusCode::CREATED,
            Json(serde_json::json!({
                "blob_id": id_str,
                "token": token,
                "scope": scope,
                "expires_at_ms": expires_at_ms,
            })),
        )
            .into_response(),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stentor_core::OsRngSource;
    use stentor_storage::SqliteStorage;

    #[test]
    fn blob_id_validation_rejects_traversal_and_uppercase() {
        assert!(validate_blob_id("0123456789abcdef0123456789abcdef").is_ok());
        assert!(validate_blob_id("../etc/passwd0000000000000000000").is_err());
        assert!(validate_blob_id("0123456789ABCDEF0123456789ABCDEF").is_err());
        assert!(validate_blob_id("abcd").is_err());
        assert!(validate_blob_id("0123456789abcdef0123456789abcdeg").is_err());
    }

    #[test]
    fn range_header_parser_handles_bounds_and_suffix() {
        assert_eq!(parse_range_header("bytes=0-9", 100), Some((0, 9)));
        assert_eq!(parse_range_header("bytes=50-", 100), Some((50, 99)));
        assert_eq!(parse_range_header("bytes=-10", 100), Some((90, 99)));
        assert_eq!(parse_range_header("bytes=90-500", 100), Some((90, 99)));
        assert_eq!(parse_range_header("bytes=100-110", 100), None);
        assert_eq!(parse_range_header("bytes=0-1,2-3", 100), None);
        assert_eq!(parse_range_header("bytes=0-0", 0), None);
    }

    #[tokio::test]
    async fn disk_blob_store_chunk_finalize_range_and_delete() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = DiskBlobStore::new(dir.path(), true);
        let id = "aabbccdd00112233445566778899eeff";
        store.begin(id).await.expect("begin");
        assert_eq!(store.put_chunk(id, 0, b"hello ").await.expect("c1"), 6);
        assert_eq!(store.put_chunk(id, 6, b"world!").await.expect("c2"), 12);
        assert!(store.finalize(id, 10).await.is_err());
        assert_eq!(store.finalize(id, 12).await.expect("finalize"), 12);

        let expected_path = dir.path().join("aa").join("bb").join(id);
        assert!(expected_path.exists());
        assert_eq!(
            store.get_range(id, 6, 10).await.expect("range"),
            b"world".to_vec()
        );
        assert!(store.delete(id).await.expect("delete"));
        assert!(store.stat(id).await.expect("stat").is_none());

        // Strict per-chunk fsync mode also completes cleanly.
        let strict = DiskBlobStore::new(dir.path(), true).with_fsync_per_chunk(true);
        let id2 = "11223344556677889900aabbccddeeff";
        strict.begin(id2).await.expect("begin2");
        assert_eq!(strict.put_chunk(id2, 0, b"abc").await.expect("c3"), 3);
        assert_eq!(strict.finalize(id2, 3).await.expect("fin2"), 3);
        assert!(strict.delete(id2).await.expect("del2"));
    }

    #[test]
    fn capability_tokens_enforce_scope_blob_and_expiry() {
        let caps = BlobCapStore::new();
        let rng = OsRngSource;
        let id1 = [1u8; 16];
        let id2 = [2u8; 16];
        let acc = AccountId::new_v7();
        let (tok, exp) = caps
            .mint(&rng, id1, acc, BlobCapScope::Read, 1_000, 10)
            .expect("mint");
        assert_eq!(exp, 11_000);
        assert_eq!(caps.verify(&tok, &id1, 5_000, false), Some(acc));
        assert_eq!(caps.verify(&tok, &id1, 5_000, true), None);
        assert_eq!(caps.verify(&tok, &id2, 5_000, false), None);
        assert_eq!(caps.verify(&tok, &id1, 11_000, false), None);
    }

    #[tokio::test]
    async fn blob_gc_dry_run_and_delete_reclaims_bytes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let blob_store = DiskBlobStore::new(dir.path(), false);
        let storage = SqliteStorage::in_memory().await.expect("sqlite");

        let now = 1_700_000_000_000u64;
        let grace = 60_000u64;
        let acc = stentor_storage::AccountRecord {
            id: AccountId::new_v7(),
            username: "gcuser".into(),
            password_hash: "h".into(),
            totp_secret: None,
            disabled: false,
            created_at_ms: now,
        };
        stentor_storage::AuthStore::create_account(&storage, &acc)
            .await
            .expect("acc");

        let id = [0xCDu8; 16];
        let id_hex = hex::encode(id);
        blob_store.begin(&id_hex).await.expect("begin");
        blob_store
            .put_chunk(&id_hex, 0, &[9u8; 128])
            .await
            .expect("put");
        blob_store.finalize(&id_hex, 128).await.expect("fin");

        stentor_storage::BlobMetaStore::create_blob(
            &storage,
            &BlobRecord {
                id,
                owner_account: acc.id,
                expected_size: 128,
                uploaded_size: 128,
                finalized: true,
                sha256_root: None,
                ref_count: 0,
                soft_deleted_at_ms: Some(now - grace - 1),
                expires_at_ms: now - 1,
                created_at_ms: now - grace - 10,
                updated_at_ms: now - grace - 1,
            },
        )
        .await
        .expect("create blob");

        let dry = run_blob_gc(&storage, &blob_store, now, grace, true)
            .await
            .expect("dry run");
        assert_eq!(dry.candidates, 1);
        assert_eq!(dry.deleted, 0);
        assert_eq!(dry.reclaimed_bytes, 128);
        assert!(blob_store.stat(&id_hex).await.expect("stat").is_some());

        let live = run_blob_gc(&storage, &blob_store, now, grace, false)
            .await
            .expect("live run");
        assert_eq!(live.candidates, 1);
        assert_eq!(live.deleted, 1);
        assert_eq!(live.reclaimed_bytes, 128);
        assert!(blob_store.stat(&id_hex).await.expect("stat").is_none());
        assert!(
            stentor_storage::BlobMetaStore::get_blob(&storage, &id)
                .await
                .expect("get")
                .is_none()
        );
    }
}
