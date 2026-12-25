//! Resumable multi-device encrypted history sync state machine.
//!
//! Splits an encrypted history archive into bounded chunks with per-chunk and
//! whole-archive SHA-256 integrity verification, out-of-order reassembly,
//! cursor-based resume, TTL expiry, size/chunk caps, and clean cancellation.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use stentor_crypto::constant_time_eq;
use thiserror::Error;

/// Default history-sync chunk size (64 KiB).
pub const DEFAULT_SYNC_CHUNK_BYTES: usize = 64 * 1024;

/// Default maximum total archive size allowed in a single sync session (64 MiB).
pub const DEFAULT_MAX_SYNC_TOTAL_BYTES: u64 = 64 * 1024 * 1024;

/// Default sync session lifetime in milliseconds (15 minutes).
pub const DEFAULT_SYNC_SESSION_TTL_MS: u64 = 15 * 60 * 1000;

/// Hard upper bound on chunk count per sync session.
pub const MAX_SYNC_CHUNKS: u32 = 4096;

/// Errors returned by history-sync chunking or receiving operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HistorySyncError {
    /// Archive size exceeded the configured limit.
    #[error("history sync payload size {actual} exceeds cap {max}")]
    PayloadTooLarge {
        /// Actual byte length.
        actual: u64,
        /// Configured cap in bytes.
        max: u64,
    },
    /// Chunk size or total chunk count is invalid.
    #[error("invalid chunk configuration: {0}")]
    InvalidChunking(String),
    /// Incoming chunk belongs to a different session ID.
    #[error("session ID mismatch")]
    SessionMismatch,
    /// Receiver session has already been cancelled.
    #[error("history sync session cancelled")]
    Cancelled,
    /// Receiver session has expired past its TTL.
    #[error("history sync session expired")]
    Expired,
    /// Receiver session has already completed or failed.
    #[error("history sync session is no longer active")]
    NotActive,
    /// Chunk index is out of range for `total_chunks`.
    #[error("chunk index {index} out of range for {total} chunks")]
    ChunkOutOfRange {
        /// Received index.
        index: u32,
        /// Expected total chunks.
        total: u32,
    },
    /// Chunk metadata (`total_chunks`, `total_bytes`, or `total_sha256_hex`) disagreed with earlier chunks.
    #[error("chunk metadata mismatch: {0}")]
    MetadataMismatch(&'static str),
    /// Per-chunk SHA-256 checksum failed verification.
    #[error("chunk {index} checksum mismatch")]
    ChunkChecksumMismatch {
        /// Failing chunk index.
        index: u32,
    },
    /// Reassembled archive byte length or SHA-256 root hash failed verification.
    #[error("final archive integrity check failed")]
    ArchiveIntegrityFailed,
    /// Caller attempted to read the assembled payload before completion.
    #[error("history sync archive not complete")]
    NotComplete,
}

/// Lifecycle state of a [`HistorySyncReceiver`] session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistorySyncState {
    /// Initialized and awaiting the first chunk.
    Idle,
    /// Actively receiving chunks.
    Receiving,
    /// All chunks received and full archive checksum verified.
    Complete,
    /// Cancelled by the user or transport; buffered bytes dropped.
    Cancelled,
    /// Session TTL elapsed before completion; buffered bytes dropped.
    Expired,
    /// Integrity failure halted assembly; buffered bytes dropped.
    Failed,
}

/// Single chunk of an encrypted history archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncChunk {
    /// Sync session identifier.
    pub session_id: String,
    /// Zero-based chunk index.
    pub chunk_index: u32,
    /// Total number of chunks in the archive (at least 1).
    pub total_chunks: u32,
    /// Encrypted archive chunk bytes.
    pub payload: Vec<u8>,
    /// Lowercase hex SHA-256 digest of `payload`.
    pub chunk_sha256_hex: String,
    /// Lowercase hex SHA-256 digest of the complete archive.
    pub total_sha256_hex: String,
    /// Total byte length of the complete archive.
    pub total_bytes: u64,
}

/// Progress snapshot emitted after ingesting a chunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncProgress {
    /// Current session state.
    pub state: HistorySyncState,
    /// Number of unique valid chunks received so far.
    pub received_chunks: u32,
    /// Total expected chunks.
    pub total_chunks: u32,
    /// Number of valid payload bytes received so far.
    pub received_bytes: u64,
    /// Total expected archive bytes.
    pub total_bytes: u64,
}

/// Cursor snapshot enabling seamless resume after reconnect or restart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncCursor {
    /// Sync session identifier.
    pub session_id: String,
    /// Lowest missing chunk index (contiguous prefix cursor).
    pub next_contiguous_chunk: u32,
    /// Explicit list of missing chunk indices.
    pub missing_chunks: Vec<u32>,
    /// Number of unique chunks received.
    pub received_chunks: u32,
    /// Total expected chunks (`0` if no chunk seen yet).
    pub total_chunks: u32,
    /// Valid bytes received so far.
    pub received_bytes: u64,
    /// Total expected bytes (`0` if no chunk seen yet).
    pub total_bytes: u64,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn ct_eq_hex(a: &str, b: &str) -> bool {
    constant_time_eq(a.as_bytes(), b.as_bytes())
}

/// Stateless helper that splits an encrypted history archive into verified [`SyncChunk`]s.
pub struct HistorySyncExporter;

impl HistorySyncExporter {
    /// Split `payload` into chunks of up to `chunk_size` bytes with SHA-256 digests.
    pub fn chunk_payload(
        session_id: impl Into<String>,
        payload: &[u8],
        chunk_size: usize,
        max_total_bytes: u64,
    ) -> Result<Vec<SyncChunk>, HistorySyncError> {
        let total_bytes = payload.len() as u64;
        if total_bytes > max_total_bytes {
            return Err(HistorySyncError::PayloadTooLarge {
                actual: total_bytes,
                max: max_total_bytes,
            });
        }
        if chunk_size == 0 {
            return Err(HistorySyncError::InvalidChunking(
                "chunk_size must be > 0".into(),
            ));
        }

        let session_id = session_id.into();
        let total_sha256_hex = sha256_hex(payload);

        // Always emit at least one chunk so empty archives complete deterministically.
        let slices: Vec<&[u8]> = if payload.is_empty() {
            vec![&[]]
        } else {
            payload.chunks(chunk_size).collect()
        };

        if slices.len() > MAX_SYNC_CHUNKS as usize {
            return Err(HistorySyncError::InvalidChunking(format!(
                "chunk count {} exceeds max {MAX_SYNC_CHUNKS}",
                slices.len()
            )));
        }

        let total_chunks = slices.len() as u32;
        let mut out = Vec::with_capacity(slices.len());
        for (idx, slice) in slices.into_iter().enumerate() {
            out.push(SyncChunk {
                session_id: session_id.clone(),
                chunk_index: idx as u32,
                total_chunks,
                payload: slice.to_vec(),
                chunk_sha256_hex: sha256_hex(slice),
                total_sha256_hex: total_sha256_hex.clone(),
                total_bytes,
            });
        }
        Ok(out)
    }
}

/// Stateful, resumable history-sync receiver supporting out-of-order assembly.
#[derive(Debug, Clone)]
pub struct HistorySyncReceiver {
    session_id: String,
    started_at_ms: u64,
    ttl_ms: u64,
    max_total_bytes: u64,
    state: HistorySyncState,
    total_chunks: Option<u32>,
    total_bytes: Option<u64>,
    total_sha256_hex: Option<String>,
    chunks: BTreeMap<u32, Vec<u8>>,
    received_bytes: u64,
    assembled: Option<Vec<u8>>,
}

impl HistorySyncReceiver {
    /// Construct a new receiver session with explicit TTL and size cap.
    #[must_use]
    pub fn new(
        session_id: impl Into<String>,
        started_at_ms: u64,
        ttl_ms: u64,
        max_total_bytes: u64,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            started_at_ms,
            ttl_ms,
            max_total_bytes,
            state: HistorySyncState::Idle,
            total_chunks: None,
            total_bytes: None,
            total_sha256_hex: None,
            chunks: BTreeMap::new(),
            received_bytes: 0,
            assembled: None,
        }
    }

    /// Return the current lifecycle state.
    #[must_use]
    pub fn state(&self) -> HistorySyncState {
        self.state
    }

    /// Check whether the session TTL has expired at `now_ms`. Drops buffered chunks on expiry.
    pub fn check_expiry(&mut self, now_ms: u64) -> bool {
        if matches!(
            self.state,
            HistorySyncState::Idle | HistorySyncState::Receiving
        ) && now_ms.saturating_sub(self.started_at_ms) > self.ttl_ms
        {
            self.chunks.clear();
            self.assembled = None;
            self.received_bytes = 0;
            self.state = HistorySyncState::Expired;
            true
        } else {
            false
        }
    }

    /// Cancel the sync session immediately and drop all buffered chunks.
    pub fn cancel(&mut self) {
        self.chunks.clear();
        self.assembled = None;
        self.received_bytes = 0;
        self.state = HistorySyncState::Cancelled;
    }

    /// Validate and store an incoming [`SyncChunk`] (handles duplicates and out-of-order arrival).
    pub fn ingest_chunk(
        &mut self,
        chunk: SyncChunk,
        now_ms: u64,
    ) -> Result<SyncProgress, HistorySyncError> {
        if self.state == HistorySyncState::Cancelled {
            return Err(HistorySyncError::Cancelled);
        }
        if self.check_expiry(now_ms) || self.state == HistorySyncState::Expired {
            return Err(HistorySyncError::Expired);
        }
        if !matches!(
            self.state,
            HistorySyncState::Idle | HistorySyncState::Receiving
        ) {
            return Err(HistorySyncError::NotActive);
        }
        if chunk.session_id != self.session_id {
            return Err(HistorySyncError::SessionMismatch);
        }
        if chunk.total_chunks == 0 || chunk.total_chunks > MAX_SYNC_CHUNKS {
            return Err(HistorySyncError::InvalidChunking(
                "total_chunks out of allowed bounds".into(),
            ));
        }
        if chunk.total_bytes > self.max_total_bytes {
            return Err(HistorySyncError::PayloadTooLarge {
                actual: chunk.total_bytes,
                max: self.max_total_bytes,
            });
        }
        if chunk.chunk_index >= chunk.total_chunks {
            return Err(HistorySyncError::ChunkOutOfRange {
                index: chunk.chunk_index,
                total: chunk.total_chunks,
            });
        }

        // Verify metadata consistency across chunks.
        match (self.total_chunks, self.total_bytes, &self.total_sha256_hex) {
            (Some(tc), Some(tb), Some(th)) => {
                if chunk.total_chunks != tc {
                    return Err(HistorySyncError::MetadataMismatch("total_chunks"));
                }
                if chunk.total_bytes != tb {
                    return Err(HistorySyncError::MetadataMismatch("total_bytes"));
                }
                if !ct_eq_hex(&chunk.total_sha256_hex.to_ascii_lowercase(), th) {
                    return Err(HistorySyncError::MetadataMismatch("total_sha256_hex"));
                }
            }
            _ => {
                self.total_chunks = Some(chunk.total_chunks);
                self.total_bytes = Some(chunk.total_bytes);
                self.total_sha256_hex = Some(chunk.total_sha256_hex.to_ascii_lowercase());
            }
        }

        // Verify per-chunk SHA-256 digest before accepting bytes.
        let computed = sha256_hex(&chunk.payload);
        if !ct_eq_hex(&computed, &chunk.chunk_sha256_hex.to_ascii_lowercase()) {
            return Err(HistorySyncError::ChunkChecksumMismatch {
                index: chunk.chunk_index,
            });
        }

        self.state = HistorySyncState::Receiving;

        // Idempotent duplicate handling.
        if !self.chunks.contains_key(&chunk.chunk_index) {
            let new_total = self
                .received_bytes
                .saturating_add(chunk.payload.len() as u64);
            if new_total > self.total_bytes.unwrap_or(self.max_total_bytes) {
                self.chunks.clear();
                self.state = HistorySyncState::Failed;
                return Err(HistorySyncError::ArchiveIntegrityFailed);
            }
            self.received_bytes = new_total;
            self.chunks.insert(chunk.chunk_index, chunk.payload);
        }

        let expected_chunks = self.total_chunks.unwrap_or(0);
        let expected_bytes = self.total_bytes.unwrap_or(0);

        if self.chunks.len() as u32 == expected_chunks {
            let capacity =
                usize::try_from(expected_bytes).map_err(|_| HistorySyncError::PayloadTooLarge {
                    actual: expected_bytes,
                    max: usize::MAX as u64,
                })?;
            let mut buffer = Vec::with_capacity(capacity);
            for idx in 0..expected_chunks {
                let Some(part) = self.chunks.get(&idx) else {
                    self.chunks.clear();
                    self.state = HistorySyncState::Failed;
                    return Err(HistorySyncError::ArchiveIntegrityFailed);
                };
                buffer.extend_from_slice(part);
            }
            let expected_hash = self.total_sha256_hex.as_deref().unwrap_or("");
            if buffer.len() as u64 != expected_bytes
                || !ct_eq_hex(&sha256_hex(&buffer), expected_hash)
            {
                self.chunks.clear();
                self.state = HistorySyncState::Failed;
                return Err(HistorySyncError::ArchiveIntegrityFailed);
            }
            self.chunks.clear();
            self.assembled = Some(buffer);
            self.state = HistorySyncState::Complete;
        }

        Ok(SyncProgress {
            state: self.state,
            received_chunks: if self.state == HistorySyncState::Complete {
                expected_chunks
            } else {
                self.chunks.len() as u32
            },
            total_chunks: expected_chunks,
            received_bytes: self.received_bytes,
            total_bytes: expected_bytes,
        })
    }

    /// Return missing chunk indices for cursor resume / selective retransmission.
    #[must_use]
    pub fn missing_chunk_indices(&self) -> Vec<u32> {
        if self.state == HistorySyncState::Complete {
            return Vec::new();
        }
        let Some(total) = self.total_chunks else {
            return Vec::new();
        };
        (0..total)
            .filter(|i| !self.chunks.contains_key(i))
            .collect()
    }

    /// Return the current resumable cursor snapshot.
    #[must_use]
    pub fn resume_cursor(&self) -> SyncCursor {
        let missing_chunks = self.missing_chunk_indices();
        let total_chunks = self.total_chunks.unwrap_or(0);
        let next_contiguous_chunk = if self.state == HistorySyncState::Complete {
            total_chunks
        } else {
            missing_chunks.first().copied().unwrap_or(0)
        };
        let received_chunks = if self.state == HistorySyncState::Complete {
            total_chunks
        } else {
            self.chunks.len() as u32
        };
        SyncCursor {
            session_id: self.session_id.clone(),
            next_contiguous_chunk,
            missing_chunks,
            received_chunks,
            total_chunks,
            received_bytes: self.received_bytes,
            total_bytes: self.total_bytes.unwrap_or(0),
        }
    }

    /// Consume and return the verified reassembled archive once [`HistorySyncState::Complete`].
    pub fn take_assembled(&mut self) -> Result<Vec<u8>, HistorySyncError> {
        if self.state != HistorySyncState::Complete {
            return Err(HistorySyncError::NotComplete);
        }
        self.assembled.take().ok_or(HistorySyncError::NotComplete)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn out_of_order_resume_and_checksum_verification() {
        let payload: Vec<u8> = (0u32..5000).map(|i| (i % 251) as u8).collect();
        let chunks = HistorySyncExporter::chunk_payload(
            "sess-1",
            &payload,
            1024,
            DEFAULT_MAX_SYNC_TOTAL_BYTES,
        )
        .unwrap();
        assert_eq!(chunks.len(), 5);

        let mut rx =
            HistorySyncReceiver::new("sess-1", 1000, DEFAULT_SYNC_SESSION_TTL_MS, 1024 * 1024);
        // Arrive out of order: 4, 0, 2
        rx.ingest_chunk(chunks[4].clone(), 1010).unwrap();
        rx.ingest_chunk(chunks[0].clone(), 1020).unwrap();
        rx.ingest_chunk(chunks[2].clone(), 1030).unwrap();
        // Duplicate chunk 2 is idempotent.
        rx.ingest_chunk(chunks[2].clone(), 1035).unwrap();

        let cursor = rx.resume_cursor();
        assert_eq!(cursor.next_contiguous_chunk, 1);
        assert_eq!(cursor.missing_chunks, vec![1, 3]);

        // Corrupted chunk rejected without poisoning state.
        let mut bad = chunks[1].clone();
        bad.payload[0] ^= 0xff;
        assert!(matches!(
            rx.ingest_chunk(bad, 1040),
            Err(HistorySyncError::ChunkChecksumMismatch { index: 1 })
        ));

        // Finish remaining chunks.
        rx.ingest_chunk(chunks[1].clone(), 1050).unwrap();
        let done = rx.ingest_chunk(chunks[3].clone(), 1060).unwrap();
        assert_eq!(done.state, HistorySyncState::Complete);
        assert_eq!(rx.take_assembled().unwrap(), payload);
    }

    #[test]
    fn total_sha256_hex_consistency_is_case_insensitive() {
        let payload = b"history-sync-case-test";
        let mut chunks =
            HistorySyncExporter::chunk_payload("sess-case", payload, 10, 1024).unwrap();
        assert!(chunks.len() >= 2);
        chunks[1].total_sha256_hex = chunks[1].total_sha256_hex.to_ascii_uppercase();
        let mut rx = HistorySyncReceiver::new("sess-case", 0, DEFAULT_SYNC_SESSION_TTL_MS, 1024);
        for chunk in chunks {
            rx.ingest_chunk(chunk, 10).unwrap();
        }
        assert_eq!(rx.take_assembled().unwrap(), payload);
    }

    #[test]
    fn size_cap_ttl_expiry_and_cancel() {
        let big = vec![7u8; 2048];
        assert!(matches!(
            HistorySyncExporter::chunk_payload("s", &big, 512, 1024),
            Err(HistorySyncError::PayloadTooLarge { .. })
        ));

        let chunks = HistorySyncExporter::chunk_payload("sess-exp", &big, 512, 4096).unwrap();
        let mut rx_exp = HistorySyncReceiver::new("sess-exp", 100, 500, 4096);
        rx_exp.ingest_chunk(chunks[0].clone(), 200).unwrap();
        assert!(matches!(
            rx_exp.ingest_chunk(chunks[1].clone(), 700),
            Err(HistorySyncError::Expired)
        ));
        assert_eq!(rx_exp.state(), HistorySyncState::Expired);

        let mut rx_cancel = HistorySyncReceiver::new("sess-exp", 100, 5000, 4096);
        rx_cancel.ingest_chunk(chunks[0].clone(), 200).unwrap();
        rx_cancel.cancel();
        assert_eq!(rx_cancel.state(), HistorySyncState::Cancelled);
        assert!(matches!(
            rx_cancel.ingest_chunk(chunks[1].clone(), 300),
            Err(HistorySyncError::Cancelled)
        ));
    }
}
