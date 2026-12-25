//! Storage repository traits encoding cross-backend atomicity and CAS contracts.

use async_trait::async_trait;
use std::collections::HashMap;
use stentor_core::{AccountId, ConversationId, DeviceId, InviteId, MessageId};

use crate::error::Result;
use crate::models::{
    AccountDeletionSummary, AccountExportRecord, AccountRecord, AuditLogRecord, BlobRecord,
    BlobRefRecord, ClaimedKeyPackage, DeviceCertRecord, DeviceRecord, EnqueueMessage,
    EnqueueOutcome, GroupCommitRecord, GroupCommitSync, GroupInviteLinkRecord,
    GroupJoinRequestRecord, InviteRecord, JoinRequestStatus, KeyPackageRecord, MailboxItem,
    PushRegistrationRecord, RatchetTreeRecord, StorageStats, TokenRecord,
};

/// Account, device, token, and invite persistence operations.
#[async_trait]
pub trait AuthStore: Send + Sync {
    /// Insert a new account (returns [`crate::StorageError::Conflict`] on duplicate username).
    async fn create_account(&self, account: &AccountRecord) -> Result<()>;

    /// Look up an account by normalized username.
    async fn get_account_by_username(&self, username: &str) -> Result<Option<AccountRecord>>;

    /// Look up an account by ID.
    async fn get_account_by_id(&self, id: AccountId) -> Result<Option<AccountRecord>>;

    /// List all accounts (ordered by creation time).
    async fn list_accounts(&self) -> Result<Vec<AccountRecord>>;

    /// Enable or disable an account.
    async fn set_account_disabled(&self, id: AccountId, disabled: bool) -> Result<()>;

    /// Persist a TOTP secret for an account.
    async fn set_account_totp(&self, id: AccountId, secret: Option<&str>) -> Result<()>;

    /// Register a new device for an account.
    async fn create_device(&self, device: &DeviceRecord) -> Result<()>;

    /// Fetch a device record.
    async fn get_device(&self, id: DeviceId) -> Result<Option<DeviceRecord>>;

    /// List all devices belonging to an account.
    async fn list_devices(&self, account_id: AccountId) -> Result<Vec<DeviceRecord>>;

    /// List all devices grouped by account for a batch of accounts (avoids N+1 queries).
    async fn list_devices_for_accounts(
        &self,
        account_ids: &[AccountId],
    ) -> Result<HashMap<AccountId, Vec<DeviceRecord>>> {
        let mut out = HashMap::with_capacity(account_ids.len());
        for &account_id in account_ids {
            out.insert(account_id, self.list_devices(account_id).await?);
        }
        Ok(out)
    }

    /// List all active (non-revoked) devices for an account.
    async fn list_active_devices(&self, account_id: AccountId) -> Result<Vec<DeviceId>>;

    /// List all active (non-revoked) devices across a batch of accounts (avoids N+1 queries).
    async fn list_active_devices_for_accounts(
        &self,
        account_ids: &[AccountId],
    ) -> Result<Vec<DeviceId>> {
        let mut out = Vec::with_capacity(account_ids.len());
        for &account_id in account_ids {
            out.extend(self.list_active_devices(account_id).await?);
        }
        Ok(out)
    }

    /// Revoke a device and all tokens issued to it atomically.
    async fn revoke_device(&self, account_id: AccountId, device_id: DeviceId) -> Result<()>;

    /// Update a device's `last_seen_ms`.
    async fn touch_device(&self, device_id: DeviceId, now_ms: u64) -> Result<()>;

    /// Store a hashed opaque bearer token.
    async fn create_token(&self, token: &TokenRecord) -> Result<()>;

    /// Fetch a token record by SHA-256 hash.
    async fn get_token(&self, token_hash: &str) -> Result<Option<TokenRecord>>;

    /// Revoke a single token hash.
    async fn revoke_token(&self, token_hash: &str) -> Result<()>;

    /// Atomically revoke `old_hash` and insert `new_token`.
    async fn rotate_token(&self, old_hash: &str, new_token: &TokenRecord) -> Result<()>;

    /// Create a registration invite code record.
    async fn create_invite(&self, invite: &InviteRecord) -> Result<()>;

    /// Atomically validate and consume one use of an invite code.
    async fn consume_invite(&self, code_hash: &str, now_ms: u64) -> Result<()>;
}

/// Mailbox persistence, idempotency, conversation routing, and epoch CAS operations.
#[async_trait]
pub trait MailboxStore: Send + Sync {
    /// Ensure an account is listed as a member of a conversation (for DS fan-out).
    async fn add_conversation_member(
        &self,
        conversation_id: ConversationId,
        account_id: AccountId,
        now_ms: u64,
    ) -> Result<()>;

    /// List all account IDs participating in a conversation.
    async fn list_conversation_members(
        &self,
        conversation_id: ConversationId,
    ) -> Result<Vec<AccountId>>;

    /// Remove an account from a conversation's routing membership list.
    async fn remove_conversation_member(
        &self,
        conversation_id: ConversationId,
        account_id: AccountId,
    ) -> Result<bool>;

    /// Atomically record idempotency key, allocate per-device monotonic `mailbox_seq`,
    /// and insert opaque payloads into each target device mailbox.
    async fn enqueue_message(&self, msg: &EnqueueMessage) -> Result<EnqueueOutcome>;

    /// Fetch mailbox items for `device_id` strictly after `after_seq`, bounded by both
    /// `max_items` and `max_bytes`. Returns `(items, has_more)`.
    async fn fetch_mailbox(
        &self,
        device_id: DeviceId,
        after_seq: u64,
        max_items: u32,
        max_bytes: u32,
    ) -> Result<(Vec<MailboxItem>, bool)>;

    /// Return the highest `mailbox_seq` ever allocated for `device_id`.
    async fn highest_mailbox_seq(&self, device_id: DeviceId) -> Result<u64>;

    /// Delete acknowledged mailbox rows up to and including `up_to_seq` for `device_id`.
    async fn ack_mailbox(&self, device_id: DeviceId, up_to_seq: u64) -> Result<u64>;

    /// Delete expired unacknowledged mailbox rows (`expires_at_ms <= now_ms`).
    async fn purge_expired(&self, now_ms: u64) -> Result<u64>;

    /// Compare-and-swap MLS group epoch advance (`current_epoch == expected_epoch`).
    async fn cas_advance_group_epoch(
        &self,
        group_id: ConversationId,
        expected_epoch: u64,
        now_ms: u64,
    ) -> Result<u64>;
}

/// Phase 3 E2EE Delivery Service storage operations (ZERO private keys or plaintext).
#[async_trait]
pub trait E2eeStore: Send + Sync {
    /// Upload one or more public MLS KeyPackages for a device.
    async fn upload_key_packages(&self, packages: &[KeyPackageRecord]) -> Result<()>;

    /// Count unconsumed single-use KeyPackages remaining for `device_id`.
    async fn count_single_use_key_packages(&self, device_id: DeviceId) -> Result<u64>;

    /// Atomically claim one KeyPackage per active device of `account_id`, falling back
    /// to a device's `last_resort` package when single-use packages are exhausted.
    async fn claim_account_key_packages(
        &self,
        account_id: AccountId,
    ) -> Result<Vec<ClaimedKeyPackage>>;

    /// Upsert a signed device certificate for relay to peers.
    async fn put_device_certificate(&self, cert: &DeviceCertRecord) -> Result<()>;

    /// List signed device certificates for all active devices of `account_id`.
    async fn list_device_certificates(
        &self,
        account_id: AccountId,
    ) -> Result<Vec<DeviceCertRecord>>;

    /// Atomically validate `expected_epoch`, advance `group_epochs`, and persist the commit.
    ///
    /// Returns the new authoritative epoch (`expected_epoch + 1`) or
    /// [`crate::StorageError::EpochConflict`].
    async fn commit_group_epoch(
        &self,
        expected_epoch: u64,
        commit: &GroupCommitRecord,
    ) -> Result<u64>;

    /// Fetch missed commits strictly after `after_epoch`, flagging `truncated_gap` when
    /// older handshake commits have expired past retention.
    async fn fetch_group_commits(
        &self,
        group_id: ConversationId,
        after_epoch: u64,
    ) -> Result<GroupCommitSync>;

    /// Fetch the latest stored `GroupInfo` bytes for External Commit recovery.
    async fn get_latest_group_info(&self, group_id: ConversationId) -> Result<Option<Vec<u8>>>;

    /// Purge expired handshake commits (`expires_at_ms <= now_ms`).
    async fn purge_expired_group_commits(&self, now_ms: u64) -> Result<u64>;

    /// Store an opaque client-encrypted recovery backup blob.
    async fn put_recovery_blob(
        &self,
        account_id: AccountId,
        encrypted_blob: &[u8],
        now_ms: u64,
    ) -> Result<()>;

    /// Fetch an opaque client-encrypted recovery backup blob.
    async fn get_recovery_blob(&self, account_id: AccountId) -> Result<Option<Vec<u8>>>;
}

/// Phase 4 Groups Delivery Service storage operations (blind server: no plaintext metadata).
#[async_trait]
pub trait GroupStore: Send + Sync {
    /// Upsert an out-of-band `RatchetTree` snapshot for `(group_id, epoch)`.
    async fn put_ratchet_tree(&self, record: &RatchetTreeRecord) -> Result<()>;

    /// Fetch a `RatchetTree` snapshot for a specific epoch, or the latest if `epoch` is `None`.
    async fn get_ratchet_tree(
        &self,
        group_id: ConversationId,
        epoch: Option<u64>,
    ) -> Result<Option<RatchetTreeRecord>>;

    /// Create a new group invite link (stores only the SHA-256 hash of the token).
    async fn create_group_invite_link(&self, link: &GroupInviteLinkRecord) -> Result<()>;

    /// Look up a group invite link by its SHA-256 token hash.
    async fn get_group_invite_link_by_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<GroupInviteLinkRecord>>;

    /// Atomically validate and increment `uses` for a non-revoked, unexpired invite link.
    async fn consume_group_invite_link(
        &self,
        token_hash: &str,
        now_ms: u64,
    ) -> Result<GroupInviteLinkRecord>;

    /// Revoke a group invite link.
    async fn revoke_group_invite_link(
        &self,
        group_id: ConversationId,
        invite_id: InviteId,
    ) -> Result<()>;

    /// Persist a new pending join request submitted via an approval-required invite link.
    async fn create_join_request(&self, req: &GroupJoinRequestRecord) -> Result<()>;

    /// List all pending join requests for `group_id` ordered by creation time.
    async fn list_pending_join_requests(
        &self,
        group_id: ConversationId,
    ) -> Result<Vec<GroupJoinRequestRecord>>;

    /// Transition a pending join request to `Approved` or `Rejected`.
    async fn resolve_join_request(
        &self,
        group_id: ConversationId,
        req_id: MessageId,
        status: JoinRequestStatus,
    ) -> Result<Option<GroupJoinRequestRecord>>;
}

/// Phase 5 encrypted blob metadata, quota, reference-counting, and GC operations.
///
/// Blind server invariant: implementations MUST NOT store filenames, MIME types,
/// thumbnails, or any plaintext media metadata.
#[async_trait]
pub trait BlobMetaStore: Send + Sync {
    /// Insert a new unfinalized blob metadata record.
    async fn create_blob(&self, blob: &BlobRecord) -> Result<()>;

    /// Fetch blob metadata by 128-bit ID.
    async fn get_blob(&self, blob_id: &[u8; 16]) -> Result<Option<BlobRecord>>;

    /// Update the staging `uploaded_size` and `updated_at_ms` for an unfinalized blob.
    async fn set_blob_uploaded_size(
        &self,
        blob_id: &[u8; 16],
        uploaded_size: u64,
        updated_at_ms: u64,
    ) -> Result<()>;

    /// Mark a blob finalized with optional ciphertext `sha256_root` hash.
    async fn finalize_blob(
        &self,
        blob_id: &[u8; 16],
        sha256_root: Option<&[u8]>,
        now_ms: u64,
    ) -> Result<BlobRecord>;

    /// Return total ciphertext bytes attributed to `account_id` (finalized size or expected size
    /// for in-flight unfinalized uploads).
    async fn account_blob_usage_bytes(&self, account_id: AccountId) -> Result<u64>;

    /// Atomically insert a reference if absent, increment `ref_count`, and resurrect a
    /// soft-deleted blob (clearing `soft_deleted_at_ms`) if still inside its grace window.
    ///
    /// Returns `(updated_blob, inserted_new_ref)`.
    async fn add_blob_ref(
        &self,
        blob_ref: &BlobRefRecord,
        now_ms: u64,
    ) -> Result<(BlobRecord, bool)>;

    /// Atomically delete a reference, decrement `ref_count`, and when `ref_count` hits 0,
    /// mark `soft_deleted_at_ms = Some(now_ms)` and `expires_at_ms = now_ms + grace_ms`.
    ///
    /// Returns `(updated_blob, removed)`.
    async fn remove_blob_ref(
        &self,
        blob_id: &[u8; 16],
        ref_id: &[u8],
        now_ms: u64,
        grace_ms: u64,
    ) -> Result<(BlobRecord, bool)>;

    /// List blobs eligible for physical GC deletion:
    /// - finalized blobs with `ref_count == 0 AND soft_deleted_at_ms IS NOT NULL AND soft_deleted_at_ms + grace_ms <= now_ms`, OR
    /// - expired unfinalized or TTL-expired blobs (`expires_at_ms <= now_ms`).
    async fn list_gc_eligible_blobs(
        &self,
        now_ms: u64,
        grace_ms: u64,
        limit: u32,
    ) -> Result<Vec<BlobRecord>>;

    /// Delete a blob metadata row (cascades to `blob_refs`). Returns `true` if a row was removed.
    async fn delete_blob_record(&self, blob_id: &[u8; 16]) -> Result<bool>;
}

/// Phase 9 content-free push notification device registration store.
///
/// Stores ONLY opaque provider identifiers and endpoint/token payloads;
/// never message plaintext, sender names, or conversation metadata.
#[async_trait]
pub trait PushStore: Send + Sync {
    /// Insert or replace the push registration for `reg.device_id`.
    async fn upsert_push_registration(&self, reg: &PushRegistrationRecord) -> Result<()>;

    /// Fetch the push registration for a single device, if any.
    async fn get_push_registration(
        &self,
        device_id: DeviceId,
    ) -> Result<Option<PushRegistrationRecord>>;

    /// List all push registrations belonging to `account_id`.
    async fn list_push_registrations_for_account(
        &self,
        account_id: AccountId,
    ) -> Result<Vec<PushRegistrationRecord>>;

    /// List push registrations for a specific set of target devices.
    async fn list_push_registrations_for_devices(
        &self,
        device_ids: &[DeviceId],
    ) -> Result<Vec<PushRegistrationRecord>>;

    /// Remove the push registration for `device_id` (e.g., on HTTP 404/410 from provider).
    /// Returns `true` if a row was deleted.
    async fn delete_push_registration(&self, device_id: DeviceId) -> Result<bool>;

    /// Remove the push registration owned by `account_id` and `device_id`.
    /// Returns `true` if a row was deleted.
    async fn delete_push_registration_for_account(
        &self,
        account_id: AccountId,
        device_id: DeviceId,
    ) -> Result<bool>;
}

/// Phase 10 tamper-evident audit logging, account lifecycle, and admin metadata queries.
///
/// Blind server invariant: zero message plaintext, passwords, tokens, or E2EE keys.
#[async_trait]
pub trait AuditStore: Send + Sync {
    /// Append a hash-chained metadata-only audit log entry.
    async fn append_audit_entry(&self, entry: &AuditLogRecord) -> Result<()>;

    /// List audit entries ordered newest-first, optionally older than `before_ms`.
    async fn list_audit_entries(
        &self,
        limit: u32,
        before_ms: Option<u64>,
    ) -> Result<Vec<AuditLogRecord>>;

    /// Return the `entry_hash` of the most recent audit log entry, if any.
    async fn latest_audit_hash(&self) -> Result<Option<String>>;

    /// Purge audit entries older than `cutoff_ms` (`created_at_ms < cutoff_ms`).
    async fn purge_expired_audit_entries(&self, cutoff_ms: u64) -> Result<u64>;

    /// Cascade-delete an account, its devices, tokens, push registrations, mailboxes,
    /// memberships, key packages, certificates, recovery blob, and blob references.
    async fn delete_account_cascade(&self, account_id: AccountId)
    -> Result<AccountDeletionSummary>;

    /// Export non-secret metadata for an account (zero plaintext, passwords, or keys).
    async fn export_account_metadata(
        &self,
        account_id: AccountId,
        now_ms: u64,
    ) -> Result<Option<AccountExportRecord>>;

    /// List all registration invite codes (metadata only — only hashes are stored).
    async fn list_invites(&self) -> Result<Vec<InviteRecord>>;

    /// Delete a registration invite code by ID. Returns `true` if removed.
    async fn delete_invite(&self, invite_id: InviteId) -> Result<bool>;

    /// Return aggregate operational storage statistics (zero plaintext or PII).
    async fn storage_stats(&self) -> Result<StorageStats>;
}

/// Combined storage facade implemented by SQLite and PostgreSQL backends.
#[async_trait]
pub trait Storage:
    AuthStore
    + MailboxStore
    + E2eeStore
    + GroupStore
    + BlobMetaStore
    + PushStore
    + AuditStore
    + Send
    + Sync
{
    /// Backend identifier string (`"sqlite"`, `"postgres"`, etc.).
    fn backend_name(&self) -> &'static str;

    /// Lightweight readiness probe (e.g., `SELECT 1`) avoiding full table scans.
    async fn ping(&self) -> Result<()> {
        let _ = self.storage_stats().await?;
        Ok(())
    }
}
