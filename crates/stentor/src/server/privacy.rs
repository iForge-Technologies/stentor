//! Phase 10 privacy hardening: tamper-evident audit logging, sealed-sender
//! stripping, and opt-in HMAC-commitment message franking.
//!
//! **Blind server invariant:** audit entries and routing helpers NEVER log,
//! persist, or expose plaintext message content, passwords, bearer tokens, or
//! E2EE private keys.
//!
//! **Honest cryptographic trade-offs:**
//! - *Sealed sender* strips sender identifiers from delivered envelopes and
//!   routing logs (`PrivacyConfig.sealed_sender_enabled`), reducing metadata
//!   visibility on the server. Traffic timing and network-level metadata remain
//!   visible unless paired with external anonymizing transport.
//! - *Message franking* is strictly **opt-in** (`PrivacyConfig.franking_enabled = false`
//!   by default) because it carries inherent cryptographic tensions with:
//!   1. **Deniability**: a valid server-signed franking tag proves a message
//!      transited the server with a given commitment at `server_ts_ms`.
//!   2. **Disappearing messages**: a recipient can retain a franked plaintext
//!      and opening nonce after local expiry.
//!   3. **Sealed sender**: attributing an abuse report to a sender requires
//!      correlating identity that sealed sender intentionally omits.

use hmac::{Hmac, KeyInit, Mac};
use serde_json::Value;
use sha2::{Digest, Sha256};
use stentor_core::{AccountId, Clock, MessageId, Redacted, RngSource};
use stentor_proto::Deliver;
use stentor_storage::{AuditLogRecord, Storage, StorageError};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

type HmacSha256 = Hmac<Sha256>;

/// Sentinel `prev_hash` value for the first entry in a tamper-evident audit chain.
pub const GENESIS_AUDIT_HASH: &str = "genesis";

/// Length in bytes of a [`FrankingKey`], commitment, opening nonce, and tag.
pub const FRANKING_BYTES_LEN: usize = 32;

const FRANKING_COMMIT_DOMAIN: &[u8] = b"stentor:franking-commit:v1";
const FRANKING_TAG_DOMAIN: &[u8] = b"stentor:franking-tag:v1";
const FORBIDDEN_DETAIL_SUBSTRINGS: &[&str] = &[
    "password",
    "token",
    "plaintext",
    "private_key",
    "secret",
    "totp",
];

/// Errors returned by privacy and audit-logging operations.
#[derive(Debug, Error)]
pub enum PrivacyError {
    /// Audit `detail_json` was not valid JSON.
    #[error("invalid audit detail json: {0}")]
    InvalidDetailJson(String),
    /// Audit `detail_json` contained a secret-looking key name.
    #[error("forbidden secret-looking key in audit detail_json: {0}")]
    ForbiddenDetailKey(String),
    /// An audit metadata field contained the canonical delimiter `|`.
    #[error("audit field '{0}' must not contain '|'")]
    InvalidDelimiter(&'static str),
    /// Underlying storage error.
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// Invalid franking key encoding or length.
    #[error("invalid franking key: {0}")]
    InvalidFrankingKey(String),
    /// CSPRNG failure while generating key material.
    #[error("rng error: {0}")]
    Rng(String),
}

/// Validate that `detail_json` parses as JSON and contains no secret-looking keys.
pub fn validate_audit_detail_json(detail_json: &str) -> Result<(), PrivacyError> {
    let parsed: Value = serde_json::from_str(detail_json)
        .map_err(|e| PrivacyError::InvalidDetailJson(e.to_string()))?;
    scan_json_for_forbidden_keys(&parsed)
}

fn scan_json_for_forbidden_keys(value: &Value) -> Result<(), PrivacyError> {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if FORBIDDEN_DETAIL_SUBSTRINGS
                    .iter()
                    .any(|needle| lower.contains(needle))
                {
                    return Err(PrivacyError::ForbiddenDetailKey(k.clone()));
                }
                scan_json_for_forbidden_keys(v)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                scan_json_for_forbidden_keys(item)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Compute the canonical SHA-256 hex hash for a single tamper-evident audit entry.
///
/// Format: `SHA-256(prev_hash || "|" || id || "|" || actor_kind || "|" || actor_id || "|" || action || "|" || target_kind || "|" || target_id || "|" || created_at_ms || "|" || detail_json)`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn compute_audit_entry_hash(
    prev_hash: &str,
    id: &MessageId,
    actor_kind: &str,
    actor_id: &str,
    action: &str,
    target_kind: &str,
    target_id: &str,
    detail_json: &str,
    created_at_ms: u64,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prev_hash.as_bytes());
    hasher.update(b"|");
    hasher.update(id.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(actor_kind.as_bytes());
    hasher.update(b"|");
    hasher.update(actor_id.as_bytes());
    hasher.update(b"|");
    hasher.update(action.as_bytes());
    hasher.update(b"|");
    hasher.update(target_kind.as_bytes());
    hasher.update(b"|");
    hasher.update(target_id.as_bytes());
    hasher.update(b"|");
    hasher.update(created_at_ms.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(detail_json.as_bytes());
    hex::encode(hasher.finalize())
}

/// Compute the canonical SHA-256 chain hash for an [`AuditLogRecord`].
///
/// Single shared helper used across `privacy`, `admin`, `account_lifecycle`,
/// `plugins`, and `webhooks` so cross-source audit chain verification stays
/// 100% consistent.
#[must_use]
pub fn hash_audit_record(entry: &AuditLogRecord) -> String {
    compute_audit_entry_hash(
        &entry.prev_hash,
        &entry.id,
        &entry.actor_kind,
        &entry.actor_id,
        &entry.action,
        &entry.target_kind,
        &entry.target_id,
        &entry.detail_json,
        entry.created_at_ms,
    )
}

fn ensure_no_pipe(field: &'static str, value: &str) -> Result<(), PrivacyError> {
    if value.contains('|') {
        return Err(PrivacyError::InvalidDelimiter(field));
    }
    Ok(())
}

/// Validate metadata, chain onto the latest audit hash, and append to storage.
#[allow(clippy::too_many_arguments)]
pub async fn append_audit_event(
    storage: &dyn Storage,
    actor_kind: &str,
    actor_id: &str,
    action: &str,
    target_kind: &str,
    target_id: &str,
    detail_json: &str,
    clock: &dyn Clock,
) -> Result<AuditLogRecord, PrivacyError> {
    ensure_no_pipe("actor_kind", actor_kind)?;
    ensure_no_pipe("actor_id", actor_id)?;
    ensure_no_pipe("action", action)?;
    ensure_no_pipe("target_kind", target_kind)?;
    ensure_no_pipe("target_id", target_id)?;
    validate_audit_detail_json(detail_json)?;

    let prev_hash = storage
        .latest_audit_hash()
        .await?
        .unwrap_or_else(|| GENESIS_AUDIT_HASH.to_string());
    let id = MessageId::new_v7();
    let created_at_ms = clock.now_ms();
    let entry_hash = compute_audit_entry_hash(
        &prev_hash,
        &id,
        actor_kind,
        actor_id,
        action,
        target_kind,
        target_id,
        detail_json,
        created_at_ms,
    );

    let record = AuditLogRecord {
        id,
        actor_kind: actor_kind.to_string(),
        actor_id: actor_id.to_string(),
        action: action.to_string(),
        target_kind: target_kind.to_string(),
        target_id: target_id.to_string(),
        detail_json: detail_json.to_string(),
        prev_hash,
        entry_hash,
        created_at_ms,
    };
    storage.append_audit_entry(&record).await?;
    Ok(record)
}

/// Verify a chronologically ordered (oldest-first) slice of audit log entries.
///
/// Returns `Ok(())` if every `prev_hash` links cleanly starting from
/// [`GENESIS_AUDIT_HASH`] and every `entry_hash` recomputes identically in
/// constant time. On failure, returns `Err(index)` for the first broken entry.
pub fn verify_audit_chain(entries: &[AuditLogRecord]) -> Result<(), usize> {
    let mut expected_prev = GENESIS_AUDIT_HASH;
    for (idx, entry) in entries.iter().enumerate() {
        let prev_ok: bool = entry
            .prev_hash
            .as_bytes()
            .ct_eq(expected_prev.as_bytes())
            .into();
        if !prev_ok {
            return Err(idx);
        }
        let recomputed = compute_audit_entry_hash(
            &entry.prev_hash,
            &entry.id,
            &entry.actor_kind,
            &entry.actor_id,
            &entry.action,
            &entry.target_kind,
            &entry.target_id,
            &entry.detail_json,
            entry.created_at_ms,
        );
        let hash_ok: bool = entry
            .entry_hash
            .as_bytes()
            .ct_eq(recomputed.as_bytes())
            .into();
        if !hash_ok {
            return Err(idx);
        }
        expected_prev = &entry.entry_hash;
    }
    Ok(())
}

/// Verify a newest-first slice (as returned by `AuditStore::list_audit_entries`).
///
/// Returns `Err(index)` referring to the index inside the provided newest-first slice.
pub fn verify_audit_chain_newest_first(entries: &[AuditLogRecord]) -> Result<(), usize> {
    let reversed: Vec<AuditLogRecord> = entries.iter().rev().cloned().collect();
    verify_audit_chain(&reversed).map_err(|chron_idx| entries.len() - 1 - chron_idx)
}

/// Apply sealed-sender stripping to an outbound [`Deliver`] frame when enabled.
///
/// Always strips `sender_device` when `enabled` is `true`, and optionally clears
/// `sender_account` as well when `strip_sender_account` is `true`.
pub fn apply_sealed_sender(deliver: &mut Deliver, enabled: bool, strip_sender_account: bool) {
    if !enabled {
        return;
    }
    deliver.sender_device.clear();
    if strip_sender_account {
        deliver.sender_account.clear();
    }
}

/// Format a sender account identifier for routing logs while honoring sealed sender.
#[must_use]
pub fn redacted_routing_sender(sender_account: &AccountId, sealed: bool) -> String {
    if sealed {
        "[sealed]".to_string()
    } else {
        Redacted(sender_account.as_bytes()).to_string()
    }
}

/// Zeroized 256-bit HMAC-SHA256 key used for opt-in message franking.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct FrankingKey([u8; FRANKING_BYTES_LEN]);

impl std::fmt::Debug for FrankingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FrankingKey([REDACTED])")
    }
}

impl FrankingKey {
    /// Wrap a raw 32-byte key.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; FRANKING_BYTES_LEN]) -> Self {
        Self(bytes)
    }

    /// Decode a 64-character hex string into a [`FrankingKey`].
    pub fn from_hex(raw_hex: &str) -> Result<Self, PrivacyError> {
        let mut decoded = hex::decode(raw_hex.trim())
            .map_err(|e| PrivacyError::InvalidFrankingKey(e.to_string()))?;
        let arr: [u8; FRANKING_BYTES_LEN] = decoded.as_slice().try_into().map_err(|_| {
            decoded.zeroize();
            PrivacyError::InvalidFrankingKey("expected exactly 32 bytes (64 hex chars)".into())
        })?;
        decoded.zeroize();
        Ok(Self(arr))
    }

    /// Generate a fresh random 32-byte franking key using the provided CSPRNG.
    pub fn generate(rng: &dyn RngSource) -> Result<Self, PrivacyError> {
        let mut bytes = [0u8; FRANKING_BYTES_LEN];
        rng.fill_bytes(&mut bytes)
            .map_err(|e| PrivacyError::Rng(e.to_string()))?;
        Ok(Self(bytes))
    }

    /// Borrow the raw key bytes (never log or transmit).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; FRANKING_BYTES_LEN] {
        &self.0
    }
}

/// Compute the client-side hiding commitment over `(opening_nonce, plaintext)`.
#[must_use]
pub fn compute_franking_commitment(
    plaintext: &[u8],
    opening_nonce: &[u8; FRANKING_BYTES_LEN],
) -> [u8; FRANKING_BYTES_LEN] {
    let mut hasher = Sha256::new();
    hasher.update(FRANKING_COMMIT_DOMAIN);
    hasher.update(opening_nonce);
    hasher.update(plaintext);
    hasher.finalize().into()
}

/// Compute the server-side `HMAC-SHA256` franking tag binding `(commitment, conversation_id, server_ts_ms)`.
#[must_use]
pub fn compute_franking_tag(
    key: &FrankingKey,
    commitment: &[u8; FRANKING_BYTES_LEN],
    conversation_id: &[u8],
    server_ts_ms: u64,
) -> [u8; FRANKING_BYTES_LEN] {
    // HMAC accepts any key length; fall back safely if the trait ever rejected a key.
    let Ok(mut mac) = HmacSha256::new_from_slice(key.as_bytes()) else {
        return [0u8; FRANKING_BYTES_LEN];
    };
    mac.update(FRANKING_TAG_DOMAIN);
    mac.update(commitment);
    let conv_len = u32::try_from(conversation_id.len()).unwrap_or(u32::MAX);
    mac.update(&conv_len.to_be_bytes());
    mac.update(conversation_id);
    mac.update(&server_ts_ms.to_be_bytes());
    mac.finalize().into_bytes().into()
}

/// Verify a server franking tag in constant time.
#[must_use]
pub fn verify_franking_tag(
    key: &FrankingKey,
    commitment: &[u8; FRANKING_BYTES_LEN],
    conversation_id: &[u8],
    server_ts_ms: u64,
    tag: &[u8],
) -> bool {
    let expected = compute_franking_tag(key, commitment, conversation_id, server_ts_ms);
    if tag.len() != expected.len() {
        return false;
    }
    expected.ct_eq(tag).into()
}

/// Verify an abuse report by checking both the client commitment and server HMAC tag in constant time.
///
/// Both checks always execute without short-circuiting.
#[must_use]
pub fn verify_abuse_report(
    key: &FrankingKey,
    plaintext: &[u8],
    opening_nonce: &[u8; FRANKING_BYTES_LEN],
    commitment: &[u8; FRANKING_BYTES_LEN],
    tag: &[u8],
    conversation_id: &[u8],
    server_ts_ms: u64,
) -> bool {
    let expected_commit = compute_franking_commitment(plaintext, opening_nonce);
    let commit_ok = expected_commit.ct_eq(commitment);
    let expected_tag = compute_franking_tag(key, commitment, conversation_id, server_ts_ms);
    let tag_ok = if tag.len() == expected_tag.len() {
        expected_tag.ct_eq(tag)
    } else {
        subtle::Choice::from(0u8)
    };
    (commit_ok & tag_ok).into()
}
