//! Data records passed across storage repository trait boundaries.

use serde::{Deserialize, Serialize};
use stentor_core::{AccountId, ConversationId, DeviceId, InviteId, MessageId};

/// Persisted account record.
#[derive(Clone, Serialize, Deserialize)]
pub struct AccountRecord {
    /// Unique account identifier.
    pub id: AccountId,
    /// Normalized lowercase handle.
    pub username: String,
    /// Argon2id PHC hash string (never plaintext password).
    pub password_hash: String,
    /// Optional TOTP shared secret (base32).
    pub totp_secret: Option<String>,
    /// Whether the account is disabled by an admin.
    pub disabled: bool,
    /// Creation timestamp (ms since Unix epoch).
    pub created_at_ms: u64,
}

impl std::fmt::Debug for AccountRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountRecord")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("password_hash", &"[REDACTED]")
            .field(
                "totp_secret",
                &self.totp_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("disabled", &self.disabled)
            .field("created_at_ms", &self.created_at_ms)
            .finish()
    }
}

/// Persisted device record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRecord {
    /// Unique device identifier.
    pub id: DeviceId,
    /// Owning account identifier.
    pub account_id: AccountId,
    /// User-facing device label (e.g. "Web Chrome").
    pub label: String,
    /// Whether the device has been revoked.
    pub revoked: bool,
    /// Last authenticated activity timestamp (ms).
    pub last_seen_ms: u64,
    /// Creation timestamp (ms).
    pub created_at_ms: u64,
}

/// Persisted opaque bearer token metadata (only the SHA-256 hash is stored).
#[derive(Debug, Clone)]
pub struct TokenRecord {
    /// SHA-256 hex digest of the bearer token.
    pub token_hash: String,
    /// Owning account identifier.
    pub account_id: AccountId,
    /// Owning device identifier.
    pub device_id: DeviceId,
    /// Expiry timestamp (ms).
    pub expires_at_ms: u64,
    /// Revocation flag.
    pub revoked: bool,
    /// Creation timestamp (ms).
    pub created_at_ms: u64,
}

/// Persisted registration invite code record (only the hash is stored).
#[derive(Debug, Clone)]
pub struct InviteRecord {
    /// Unique invite record identifier.
    pub id: InviteId,
    /// SHA-256 hex digest of the invite code.
    pub code_hash: String,
    /// Maximum allowed redemptions.
    pub max_uses: u32,
    /// Redemptions performed so far.
    pub uses: u32,
    /// Expiry timestamp (ms).
    pub expires_at_ms: u64,
    /// Creation timestamp (ms).
    pub created_at_ms: u64,
}

/// Retention class separating application messages from MLS handshake records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(i64)]
pub enum RetentionKind {
    /// Standard chat/media message ciphertext (default 30-day TTL).
    Application = 0,
    /// MLS Commit/Proposal/Welcome (longer independent TTL).
    Handshake = 1,
}

impl RetentionKind {
    /// Convert from integer database representation.
    #[must_use]
    pub fn from_i64(val: i64) -> Self {
        match val {
            1 => Self::Handshake,
            _ => Self::Application,
        }
    }

    /// Convert to integer database representation.
    #[must_use]
    pub const fn as_i64(self) -> i64 {
        self as i64
    }
}

/// Request to durably enqueue an opaque message into target device mailboxes.
#[derive(Debug, Clone)]
pub struct EnqueueMessage {
    /// Client-generated idempotency identifier.
    pub client_msg_id: MessageId,
    /// Logical conversation/group identifier.
    pub conversation_id: ConversationId,
    /// Sender account identifier.
    pub sender_account: AccountId,
    /// Sender device identifier.
    pub sender_device: DeviceId,
    /// Explicit recipient devices (empty when using conversation fan-out).
    pub target_devices: Vec<DeviceId>,
    /// Opaque ciphertext payload.
    pub ciphertext: Vec<u8>,
    /// Retention class.
    pub retention: RetentionKind,
    /// Server advisory timestamp (ms).
    pub server_ts_ms: u64,
    /// Expiration timestamp (ms).
    pub expires_at_ms: u64,
}

/// Stored per-device mailbox entry returned by sync.
#[derive(Debug, Clone)]
pub struct MailboxItem {
    /// Recipient device identifier.
    pub device_id: DeviceId,
    /// Monotonically increasing per-device cursor.
    pub mailbox_seq: u64,
    /// Client idempotency key.
    pub client_msg_id: MessageId,
    /// Logical conversation identifier.
    pub conversation_id: ConversationId,
    /// Sender account identifier.
    pub sender_account: AccountId,
    /// Sender device identifier.
    pub sender_device: DeviceId,
    /// Opaque ciphertext payload.
    pub ciphertext: Vec<u8>,
    /// Retention class.
    pub retention: RetentionKind,
    /// Server advisory timestamp (ms).
    pub server_ts_ms: u64,
    /// Expiry timestamp (ms).
    pub expires_at_ms: u64,
}

/// Result of an atomic mailbox enqueue operation.
#[derive(Debug, Clone)]
pub struct EnqueueOutcome {
    /// True if `(sender_account, sender_device, client_msg_id)` was already processed.
    pub deduplicated: bool,
    /// Per-device assigned `(device_id, mailbox_seq)` entries (empty if deduplicated).
    pub delivered_to: Vec<(DeviceId, u64)>,
}

/// Public MLS KeyPackage stored in the Delivery Service directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyPackageRecord {
    /// Random identifier for this KeyPackage row.
    pub id: MessageId,
    /// Owning account ID.
    pub account_id: AccountId,
    /// Owning device ID.
    pub device_id: DeviceId,
    /// TLS-serialized MLS `KeyPackage`.
    pub key_package_bytes: Vec<u8>,
    /// True if this is a reusable `last_resort` fallback package.
    pub is_last_resort: bool,
    /// Upload timestamp (ms).
    pub created_at_ms: u64,
}

/// Result of claiming a KeyPackage for a device.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimedKeyPackage {
    /// Owning account ID.
    pub account_id: AccountId,
    /// Owning device ID.
    pub device_id: DeviceId,
    /// TLS-serialized MLS `KeyPackage`.
    pub key_package_bytes: Vec<u8>,
    /// True if the server fell back to a `last_resort` KeyPackage (client must rotate on wake).
    pub last_resort_used: bool,
}

/// Stored signed device certificate record relayed by the server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceCertRecord {
    /// Certified device ID.
    pub device_id: DeviceId,
    /// Owning account ID.
    pub account_id: AccountId,
    /// Root account Ed25519 identity public key bytes (32 bytes).
    pub identity_pk: Vec<u8>,
    /// Device Ed25519 signing public key bytes (32 bytes).
    pub device_signing_pk: Vec<u8>,
    /// JSON-serialized `DeviceCertificate` envelope.
    pub certificate_json: String,
    /// Certificate expiration timestamp (ms).
    pub expires_at_ms: u64,
    /// Upload timestamp (ms).
    pub created_at_ms: u64,
}

/// Stored MLS group commit entry ordered by epoch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupCommitRecord {
    /// Group / conversation ID.
    pub group_id: ConversationId,
    /// Authoritative epoch produced by applying this commit.
    pub epoch: u64,
    /// Committing account ID.
    pub sender_account: AccountId,
    /// Committing device ID.
    pub sender_device: DeviceId,
    /// TLS-serialized MLS commit message bytes.
    pub commit_bytes: Vec<u8>,
    /// Optional TLS-serialized Welcome bytes.
    pub welcome_bytes: Option<Vec<u8>>,
    /// Optional TLS-serialized `GroupInfo` bytes (for External Commit recovery).
    pub group_info_bytes: Option<Vec<u8>>,
    /// Server advisory timestamp (ms).
    pub server_ts_ms: u64,
    /// Independent handshake retention expiry timestamp (ms).
    pub expires_at_ms: u64,
}

/// Result of querying missed MLS group commits after `after_epoch`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupCommitSync {
    /// Authoritative current epoch stored by the DS.
    pub current_epoch: u64,
    /// Commits strictly after `after_epoch` in ascending epoch order.
    pub commits: Vec<GroupCommitRecord>,
    /// True if `after_epoch + 1` was purged — caller MUST recover via External Commit.
    pub truncated_gap: bool,
    /// Latest available `GroupInfo` bytes for External Commit recovery.
    pub latest_group_info: Option<Vec<u8>>,
}

/// Out-of-band MLS `RatchetTree` snapshot stored for large-group Welcome delivery.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RatchetTreeRecord {
    /// Group / conversation ID.
    pub group_id: ConversationId,
    /// MLS epoch this tree snapshot corresponds to.
    pub epoch: u64,
    /// Serialized public `RatchetTree` bytes.
    pub tree_bytes: Vec<u8>,
    /// SHA-256 hash of `tree_bytes` so clients can verify integrity against Welcome.
    pub tree_hash: Vec<u8>,
    /// Upload timestamp (ms).
    pub created_at_ms: u64,
}

/// Server-side group invite link record (only the SHA-256 token hash is stored).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupInviteLinkRecord {
    /// Unique invite link identifier.
    pub id: InviteId,
    /// Target group / conversation ID.
    pub group_id: ConversationId,
    /// SHA-256 hex digest of the opaque invite token.
    pub token_hash: String,
    /// Account ID of the admin who created this invite link.
    pub created_by_account: AccountId,
    /// When true, joining via this link creates a pending join request for admin approval.
    pub requires_approval: bool,
    /// Expiration timestamp (ms).
    pub expires_at_ms: u64,
    /// Maximum allowed redemptions.
    pub max_uses: u32,
    /// Redemptions performed so far.
    pub uses: u32,
    /// Revocation flag.
    pub revoked: bool,
    /// Creation timestamp (ms).
    pub created_at_ms: u64,
}

/// Resolution status of a group join request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinRequestStatus {
    /// Awaiting admin approval.
    Pending,
    /// Approved by a group admin.
    Approved,
    /// Rejected by a group admin.
    Rejected,
}

impl JoinRequestStatus {
    /// Convert to database string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
        }
    }

    /// Parse from database string representation.
    #[must_use]
    pub fn from_db_str(s: &str) -> Self {
        match s {
            "approved" => Self::Approved,
            "rejected" => Self::Rejected,
            _ => Self::Pending,
        }
    }
}

/// Pending, approved, or rejected join request submitted via an invite link.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupJoinRequestRecord {
    /// Unique join request identifier.
    pub id: MessageId,
    /// Target group / conversation ID.
    pub group_id: ConversationId,
    /// Invite link identifier used to submit this request.
    pub invite_id: InviteId,
    /// Applicant account identifier.
    pub applicant_account: AccountId,
    /// Applicant device identifier.
    pub applicant_device: DeviceId,
    /// Public TLS-serialized MLS `KeyPackage` bytes for adding the applicant.
    pub key_package_bytes: Vec<u8>,
    /// Current request status.
    pub status: JoinRequestStatus,
    /// Creation timestamp (ms).
    pub created_at_ms: u64,
}

/// Opaque server-side metadata record for an encrypted blob (no plaintext metadata).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobRecord {
    /// Random 128-bit blob identifier.
    pub id: [u8; 16],
    /// Account that initiated the upload.
    pub owner_account: AccountId,
    /// Declared total ciphertext size in bytes.
    pub expected_size: u64,
    /// Bytes written to staging storage so far.
    pub uploaded_size: u64,
    /// Whether the blob has been finalized and moved to permanent sharded storage.
    pub finalized: bool,
    /// Optional SHA-256 root hash of the ciphertext stream.
    pub sha256_root: Option<Vec<u8>>,
    /// Number of active message/forward references pointing at this blob.
    pub ref_count: u64,
    /// Timestamp (ms) when `ref_count` dropped to 0 and the GC grace window began.
    pub soft_deleted_at_ms: Option<u64>,
    /// Expiration timestamp (ms) for TTL or grace-window cleanup.
    pub expires_at_ms: u64,
    /// Creation timestamp (ms).
    pub created_at_ms: u64,
    /// Last modification timestamp (ms).
    pub updated_at_ms: u64,
}

/// Reference linking a message or forward to a stored encrypted blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobRefRecord {
    /// Target 128-bit blob identifier.
    pub blob_id: [u8; 16],
    /// Opaque reference identifier (e.g., message ID bytes).
    pub ref_id: Vec<u8>,
    /// Optional opaque conversation identifier.
    pub conversation_id: Option<ConversationId>,
    /// Account holding this reference.
    pub account_id: AccountId,
    /// Creation timestamp (ms).
    pub created_at_ms: u64,
}

/// Persisted content-free push notification registration for a single client device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushRegistrationRecord {
    /// Target device identifier (primary key — one active registration per device).
    pub device_id: DeviceId,
    /// Owning account identifier.
    pub account_id: AccountId,
    /// Push provider identifier (`"webpush"`, `"unifiedpush"`, `"fcm"`, `"apns"`).
    pub provider: String,
    /// Opaque provider-specific endpoint JSON or device token bytes.
    pub endpoint_payload: Vec<u8>,
    /// Last update timestamp (ms since Unix epoch).
    pub updated_at_ms: u64,
    /// Initial registration timestamp (ms since Unix epoch).
    pub created_at_ms: u64,
}

/// Tamper-evident, metadata-only audit log record (Phase 10).
///
/// Blind server invariant: NEVER store plaintext content, passwords, bearer tokens,
/// or E2EE keys in `detail_json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogRecord {
    /// Unique audit entry ID (UUIDv7).
    pub id: MessageId,
    /// Actor category (`"admin"`, `"operator"`, `"account"`, `"system"`).
    pub actor_kind: String,
    /// Redacted or hashed actor identifier.
    pub actor_id: String,
    /// Machine-readable action name (e.g. `"invite.create"`, `"account.suspend"`).
    pub action: String,
    /// Target entity kind (e.g. `"account"`, `"invite"`, `"backup"`).
    pub target_kind: String,
    /// Target entity identifier (UUID or hashed prefix).
    pub target_id: String,
    /// Non-sensitive structured metadata JSON.
    pub detail_json: String,
    /// SHA-256 hex hash of the preceding audit entry (`"genesis"` for the first row).
    pub prev_hash: String,
    /// SHA-256 hex hash over this row's canonical fields + `prev_hash`.
    pub entry_hash: String,
    /// Creation timestamp (ms since Unix epoch).
    pub created_at_ms: u64,
}

/// Summary returned when cryptographically deleting an account and cascading its data.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountDeletionSummary {
    /// Whether the account row existed and was deleted.
    pub account_deleted: bool,
    /// Number of device rows removed.
    pub devices_deleted: u64,
    /// Number of mailbox rows purged.
    pub mailbox_rows_deleted: u64,
    /// Number of push registrations removed.
    pub push_tokens_deleted: u64,
    /// Number of blob references removed.
    pub blob_refs_deleted: u64,
    /// 128-bit blob IDs owned by the deleted account (candidates for physical cleanup).
    pub owned_blob_ids: Vec<[u8; 16]>,
}

/// Non-secret metadata export for GDPR-style self-service account export (Phase 10).
///
/// Explicitly excludes passwords, token hashes, private keys, and plaintext messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountExportRecord {
    /// Account UUID string.
    pub account_id: String,
    /// Normalized username handle.
    pub username: String,
    /// Whether the account is disabled/suspended.
    pub disabled: bool,
    /// Account creation timestamp (ms).
    pub created_at_ms: u64,
    /// Registered device summaries (labels, timestamps, revoked status).
    pub devices: Vec<DeviceRecord>,
    /// Conversation UUID strings the account belongs to.
    pub conversation_ids: Vec<String>,
    /// Registered push provider identifiers (no raw tokens/endpoints).
    pub push_providers: Vec<String>,
    /// Owned encrypted blob counts and total ciphertext size in bytes.
    pub blob_count: u64,
    /// Total ciphertext bytes owned by this account.
    pub blob_bytes: u64,
    /// Export generation timestamp (ms).
    pub exported_at_ms: u64,
}

/// Aggregate operational storage counts exposed to the Admin API (zero plaintext).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageStats {
    /// Total registered accounts.
    pub accounts_total: u64,
    /// Disabled/suspended accounts.
    pub accounts_disabled: u64,
    /// Active (non-revoked) devices.
    pub devices_active: u64,
    /// Pending unacked mailbox ciphertext rows.
    pub mailbox_pending: u64,
    /// Finalized encrypted blobs.
    pub blobs_finalized: u64,
    /// Total finalized encrypted blob bytes.
    pub blob_bytes_total: u64,
    /// Registered push tokens.
    pub push_registrations: u64,
    /// Active unrevoked audit log entries.
    pub audit_entries: u64,
}
