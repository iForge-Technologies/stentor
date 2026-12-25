//! SQLite storage backend built on `sqlx` with WAL mode and forward-only migrations.

use async_trait::async_trait;
use sqlx::{
    Row, SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
};
use std::str::FromStr;
use std::time::Duration;
use stentor_core::{AccountId, ConversationId, DeviceId, InviteId, MessageId};

use crate::error::{Result, StorageError};
use crate::models::{
    AccountDeletionSummary, AccountExportRecord, AccountRecord, AuditLogRecord, BlobRecord,
    BlobRefRecord, ClaimedKeyPackage, DeviceCertRecord, DeviceRecord, EnqueueMessage,
    EnqueueOutcome, GroupCommitRecord, GroupCommitSync, GroupInviteLinkRecord,
    GroupJoinRequestRecord, InviteRecord, JoinRequestStatus, KeyPackageRecord, MailboxItem,
    PushRegistrationRecord, RatchetTreeRecord, RetentionKind, StorageStats, TokenRecord,
};
use crate::traits::{
    AuditStore, AuthStore, BlobMetaStore, E2eeStore, GroupStore, MailboxStore, PushStore, Storage,
};

const MIGRATION_0001: &str = include_str!("../migrations/0001_init.sql");
const MIGRATION_0002: &str = include_str!("../migrations/0002_e2ee.sql");
const MIGRATION_0003: &str = include_str!("../migrations/0003_groups.sql");
const MIGRATION_0004: &str = include_str!("../migrations/0004_media.sql");
const MIGRATION_0005: &str = include_str!("../migrations/0005_push.sql");
const MIGRATION_0006: &str = include_str!("../migrations/0006_audit.sql");
const MIGRATION_0007: &str = include_str!("../migrations/0007_perf_indexes.sql");
const DEFAULT_RESURRECT_TTL_MS: u64 = 30 * 24 * 60 * 60 * 1000;
const SQLITE_IN_CHUNK_SIZE: usize = 900;
const SQLITE_MAILBOX_BATCH_SIZE: usize = 90;

/// SQLite implementation of [`Storage`].
#[derive(Clone, Debug)]
pub struct SqliteStorage {
    pool: SqlitePool,
}

impl SqliteStorage {
    /// Open or create a SQLite database at `url`, configure WAL, and run migrations.
    pub async fn connect(url: &str, max_connections: u32) -> Result<Self> {
        // Ensure parent directory exists for file-backed SQLite URLs.
        if let Some(path_part) = url
            .strip_prefix("sqlite://")
            .or_else(|| url.strip_prefix("sqlite:"))
        {
            let file_path = path_part.split('?').next().unwrap_or(path_part);
            if file_path != ":memory:"
                && !file_path.is_empty()
                && let Some(parent) = std::path::Path::new(file_path).parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)
                    .map_err(|e| StorageError::Database(format!("mkdir failed: {e}")))?;
            }
        }

        let opts = SqliteConnectOptions::from_str(url)
            .map_err(|e| StorageError::Database(e.to_string()))?
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(5))
            .pragma("cache_size", "-64000")
            .pragma("mmap_size", "268435456")
            .pragma("temp_store", "MEMORY")
            .pragma("wal_autocheckpoint", "1000");

        let pool = SqlitePoolOptions::new()
            .max_connections(max_connections.max(1))
            .connect_with(opts)
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;

        let store = Self { pool };
        store.migrate().await?;
        Ok(store)
    }

    /// Open an isolated in-memory SQLite database (useful for tests).
    pub async fn in_memory() -> Result<Self> {
        Self::connect("sqlite::memory:", 1).await
    }

    /// Run forward-only SQL migrations.
    pub async fn migrate(&self) -> Result<()> {
        sqlx::raw_sql(MIGRATION_0001)
            .execute(&self.pool)
            .await
            .map_err(|e| StorageError::Database(format!("migration 0001 failed: {e}")))?;
        sqlx::raw_sql(MIGRATION_0002)
            .execute(&self.pool)
            .await
            .map_err(|e| StorageError::Database(format!("migration 0002 failed: {e}")))?;
        sqlx::raw_sql(MIGRATION_0003)
            .execute(&self.pool)
            .await
            .map_err(|e| StorageError::Database(format!("migration 0003 failed: {e}")))?;
        sqlx::raw_sql(MIGRATION_0004)
            .execute(&self.pool)
            .await
            .map_err(|e| StorageError::Database(format!("migration 0004 failed: {e}")))?;
        sqlx::raw_sql(MIGRATION_0005)
            .execute(&self.pool)
            .await
            .map_err(|e| StorageError::Database(format!("migration 0005 failed: {e}")))?;
        sqlx::raw_sql(MIGRATION_0006)
            .execute(&self.pool)
            .await
            .map_err(|e| StorageError::Database(format!("migration 0006 failed: {e}")))?;
        sqlx::raw_sql(MIGRATION_0007)
            .execute(&self.pool)
            .await
            .map_err(|e| StorageError::Database(format!("migration 0007 failed: {e}")))?;
        Ok(())
    }

    /// Execute a lightweight `SELECT 1` readiness probe.
    pub async fn ping(&self) -> Result<()> {
        sqlx::query("SELECT 1")
            .execute(&self.pool)
            .await
            .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(())
    }

    /// Expose a raw SQLite pool reference for blind-server test scans.
    #[must_use]
    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// Execute `PRAGMA wal_checkpoint(PASSIVE)` and return `(busy, log_pages, checkpointed_pages)`.
    pub async fn checkpoint_wal_passive(&self) -> Result<(i64, i64, i64)> {
        let row = sqlx::query("PRAGMA wal_checkpoint(PASSIVE);")
            .fetch_one(&self.pool)
            .await
            .map_err(|e| StorageError::Database(format!("wal_checkpoint failed: {e}")))?;
        let busy: i64 = row.try_get(0).map_err(map_db_err)?;
        let log_pages: i64 = row.try_get(1).map_err(map_db_err)?;
        let checkpointed_pages: i64 = row.try_get(2).map_err(map_db_err)?;
        Ok((busy, log_pages, checkpointed_pages))
    }

    /// Spawn a background task running passive WAL checkpoints every `interval_secs` seconds
    /// until `stop_rx` observes `true` or is dropped. Returns `None` when `interval_secs == 0`.
    #[must_use]
    pub fn spawn_wal_checkpoint_loop(
        self,
        interval_secs: u64,
        mut stop_rx: tokio::sync::watch::Receiver<bool>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        if interval_secs == 0 {
            return None;
        }
        let period = Duration::from_secs(interval_secs);
        Some(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(period);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            // Skip immediate first tick so startup does not contend with initial migrations.
            ticker.tick().await;
            loop {
                tokio::select! {
                    biased;
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        match self.checkpoint_wal_passive().await {
                            Ok((busy, log_pages, checkpointed_pages)) => {
                                tracing::debug!(
                                    busy,
                                    log_pages,
                                    checkpointed_pages,
                                    "sqlite passive WAL checkpoint complete"
                                );
                            }
                            Err(err) => {
                                tracing::warn!(error = %err, "sqlite passive WAL checkpoint failed");
                            }
                        }
                    }
                }
            }
        }))
    }
}

fn to_i64(val: u64) -> i64 {
    i64::try_from(val).unwrap_or(i64::MAX)
}

fn to_u64(val: i64) -> u64 {
    u64::try_from(val).unwrap_or(0)
}

fn parse_account_id(bytes: &[u8]) -> Result<AccountId> {
    AccountId::try_from_slice(bytes).map_err(|e| StorageError::InvalidData(e.to_string()))
}

fn parse_device_id(bytes: &[u8]) -> Result<DeviceId> {
    DeviceId::try_from_slice(bytes).map_err(|e| StorageError::InvalidData(e.to_string()))
}

fn parse_conv_id(bytes: &[u8]) -> Result<ConversationId> {
    ConversationId::try_from_slice(bytes).map_err(|e| StorageError::InvalidData(e.to_string()))
}

fn parse_msg_id(bytes: &[u8]) -> Result<MessageId> {
    MessageId::try_from_slice(bytes).map_err(|e| StorageError::InvalidData(e.to_string()))
}

fn map_db_err(err: sqlx::Error) -> StorageError {
    if let sqlx::Error::Database(ref db_err) = err {
        let msg = db_err.message();
        if msg.contains("UNIQUE constraint") {
            return StorageError::Conflict(msg.to_string());
        }
    }
    StorageError::Database(err.to_string())
}

fn row_to_account(row: &sqlx::sqlite::SqliteRow) -> Result<AccountRecord> {
    let id: Vec<u8> = row.try_get("id").map_err(map_db_err)?;
    Ok(AccountRecord {
        id: parse_account_id(&id)?,
        username: row.try_get("username").map_err(map_db_err)?,
        password_hash: row.try_get("password_hash").map_err(map_db_err)?,
        totp_secret: row.try_get("totp_secret").map_err(map_db_err)?,
        disabled: row.try_get::<i64, _>("disabled").map_err(map_db_err)? != 0,
        created_at_ms: to_u64(row.try_get("created_at_ms").map_err(map_db_err)?),
    })
}

fn row_to_device(row: &sqlx::sqlite::SqliteRow) -> Result<DeviceRecord> {
    let id: Vec<u8> = row.try_get("id").map_err(map_db_err)?;
    let account_id: Vec<u8> = row.try_get("account_id").map_err(map_db_err)?;
    Ok(DeviceRecord {
        id: parse_device_id(&id)?,
        account_id: parse_account_id(&account_id)?,
        label: row.try_get("label").map_err(map_db_err)?,
        revoked: row.try_get::<i64, _>("revoked").map_err(map_db_err)? != 0,
        last_seen_ms: to_u64(row.try_get("last_seen_ms").map_err(map_db_err)?),
        created_at_ms: to_u64(row.try_get("created_at_ms").map_err(map_db_err)?),
    })
}

#[async_trait]
impl AuthStore for SqliteStorage {
    async fn create_account(&self, account: &AccountRecord) -> Result<()> {
        sqlx::query(
            "INSERT INTO accounts (id, username, password_hash, totp_secret, disabled, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(account.id.as_bytes().as_slice())
        .bind(&account.username)
        .bind(&account.password_hash)
        .bind(&account.totp_secret)
        .bind(i64::from(account.disabled))
        .bind(to_i64(account.created_at_ms))
        .execute(&self.pool)
        .await
        .map_err(map_db_err)?;
        Ok(())
    }

    async fn get_account_by_username(&self, username: &str) -> Result<Option<AccountRecord>> {
        let row = sqlx::query("SELECT * FROM accounts WHERE username = ?1")
            .bind(username)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_db_err)?;
        row.as_ref().map(row_to_account).transpose()
    }

    async fn get_account_by_id(&self, id: AccountId) -> Result<Option<AccountRecord>> {
        let row = sqlx::query("SELECT * FROM accounts WHERE id = ?1")
            .bind(id.as_bytes().as_slice())
            .fetch_optional(&self.pool)
            .await
            .map_err(map_db_err)?;
        row.as_ref().map(row_to_account).transpose()
    }

    async fn list_accounts(&self) -> Result<Vec<AccountRecord>> {
        let rows = sqlx::query("SELECT * FROM accounts ORDER BY created_at_ms ASC")
            .fetch_all(&self.pool)
            .await
            .map_err(map_db_err)?;
        rows.iter().map(row_to_account).collect()
    }

    async fn set_account_disabled(&self, id: AccountId, disabled: bool) -> Result<()> {
        let res = sqlx::query("UPDATE accounts SET disabled = ?1 WHERE id = ?2")
            .bind(i64::from(disabled))
            .bind(id.as_bytes().as_slice())
            .execute(&self.pool)
            .await
            .map_err(map_db_err)?;
        if res.rows_affected() == 0 {
            return Err(StorageError::NotFound("account"));
        }
        Ok(())
    }

    async fn set_account_totp(&self, id: AccountId, secret: Option<&str>) -> Result<()> {
        let res = sqlx::query("UPDATE accounts SET totp_secret = ?1 WHERE id = ?2")
            .bind(secret)
            .bind(id.as_bytes().as_slice())
            .execute(&self.pool)
            .await
            .map_err(map_db_err)?;
        if res.rows_affected() == 0 {
            return Err(StorageError::NotFound("account"));
        }
        Ok(())
    }

    async fn create_device(&self, device: &DeviceRecord) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(map_db_err)?;
        sqlx::query(
            "INSERT INTO devices (id, account_id, label, revoked, last_seen_ms, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(device.id.as_bytes().as_slice())
        .bind(device.account_id.as_bytes().as_slice())
        .bind(&device.label)
        .bind(i64::from(device.revoked))
        .bind(to_i64(device.last_seen_ms))
        .bind(to_i64(device.created_at_ms))
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;

        sqlx::query(
            "INSERT INTO mailbox_seq_counters (device_id, last_seq) VALUES (?1, 0)
             ON CONFLICT(device_id) DO NOTHING",
        )
        .bind(device.id.as_bytes().as_slice())
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;

        tx.commit().await.map_err(map_db_err)?;
        Ok(())
    }

    async fn get_device(&self, id: DeviceId) -> Result<Option<DeviceRecord>> {
        let row = sqlx::query("SELECT * FROM devices WHERE id = ?1")
            .bind(id.as_bytes().as_slice())
            .fetch_optional(&self.pool)
            .await
            .map_err(map_db_err)?;
        row.as_ref().map(row_to_device).transpose()
    }

    async fn list_devices(&self, account_id: AccountId) -> Result<Vec<DeviceRecord>> {
        let rows =
            sqlx::query("SELECT * FROM devices WHERE account_id = ?1 ORDER BY created_at_ms ASC")
                .bind(account_id.as_bytes().as_slice())
                .fetch_all(&self.pool)
                .await
                .map_err(map_db_err)?;
        rows.iter().map(row_to_device).collect()
    }

    async fn list_devices_for_accounts(
        &self,
        account_ids: &[AccountId],
    ) -> Result<std::collections::HashMap<AccountId, Vec<DeviceRecord>>> {
        let mut out: std::collections::HashMap<AccountId, Vec<DeviceRecord>> =
            std::collections::HashMap::with_capacity(account_ids.len());
        if account_ids.is_empty() {
            return Ok(out);
        }
        for &account_id in account_ids {
            out.entry(account_id).or_default();
        }
        for chunk in account_ids.chunks(SQLITE_IN_CHUNK_SIZE) {
            let mut qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
                "SELECT * FROM devices WHERE account_id IN (",
            );
            let mut separated = qb.separated(", ");
            for account_id in chunk {
                separated.push_bind(account_id.as_bytes().as_slice());
            }
            separated.push_unseparated(") ORDER BY created_at_ms ASC");
            let rows = qb.build().fetch_all(&self.pool).await.map_err(map_db_err)?;
            for row in &rows {
                let dev = row_to_device(row)?;
                out.entry(dev.account_id).or_default().push(dev);
            }
        }
        Ok(out)
    }

    async fn list_active_devices(&self, account_id: AccountId) -> Result<Vec<DeviceId>> {
        let rows = sqlx::query(
            "SELECT id FROM devices WHERE account_id = ?1 AND revoked = 0 ORDER BY created_at_ms ASC",
        )
        .bind(account_id.as_bytes().as_slice())
        .fetch_all(&self.pool)
        .await
        .map_err(map_db_err)?;
        rows.iter()
            .map(|r| {
                let raw: Vec<u8> = r.try_get("id").map_err(map_db_err)?;
                parse_device_id(&raw)
            })
            .collect()
    }

    async fn list_active_devices_for_accounts(
        &self,
        account_ids: &[AccountId],
    ) -> Result<Vec<DeviceId>> {
        if account_ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(account_ids.len());
        for chunk in account_ids.chunks(SQLITE_IN_CHUNK_SIZE) {
            let mut qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
                "SELECT id FROM devices WHERE revoked = 0 AND account_id IN (",
            );
            let mut separated = qb.separated(", ");
            for account_id in chunk {
                separated.push_bind(account_id.as_bytes().as_slice());
            }
            separated.push_unseparated(") ORDER BY created_at_ms ASC");
            let rows = qb.build().fetch_all(&self.pool).await.map_err(map_db_err)?;
            for r in &rows {
                let raw: Vec<u8> = r.try_get("id").map_err(map_db_err)?;
                out.push(parse_device_id(&raw)?);
            }
        }
        Ok(out)
    }

    async fn revoke_device(&self, account_id: AccountId, device_id: DeviceId) -> Result<()> {
        let mut tx = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(map_db_err)?;
        let res = sqlx::query("UPDATE devices SET revoked = 1 WHERE id = ?1 AND account_id = ?2")
            .bind(device_id.as_bytes().as_slice())
            .bind(account_id.as_bytes().as_slice())
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;
        if res.rows_affected() == 0 {
            return Err(StorageError::NotFound("device"));
        }
        sqlx::query("UPDATE tokens SET revoked = 1 WHERE device_id = ?1")
            .bind(device_id.as_bytes().as_slice())
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(())
    }

    async fn touch_device(&self, device_id: DeviceId, now_ms: u64) -> Result<()> {
        sqlx::query("UPDATE devices SET last_seen_ms = ?1 WHERE id = ?2")
            .bind(to_i64(now_ms))
            .bind(device_id.as_bytes().as_slice())
            .execute(&self.pool)
            .await
            .map_err(map_db_err)?;
        Ok(())
    }

    async fn create_token(&self, token: &TokenRecord) -> Result<()> {
        sqlx::query(
            "INSERT INTO tokens (token_hash, account_id, device_id, expires_at_ms, revoked, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(&token.token_hash)
        .bind(token.account_id.as_bytes().as_slice())
        .bind(token.device_id.as_bytes().as_slice())
        .bind(to_i64(token.expires_at_ms))
        .bind(i64::from(token.revoked))
        .bind(to_i64(token.created_at_ms))
        .execute(&self.pool)
        .await
        .map_err(map_db_err)?;
        Ok(())
    }

    async fn get_token(&self, token_hash: &str) -> Result<Option<TokenRecord>> {
        let row = sqlx::query("SELECT * FROM tokens WHERE token_hash = ?1")
            .bind(token_hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_db_err)?;
        match row {
            None => Ok(None),
            Some(r) => {
                let acc: Vec<u8> = r.try_get("account_id").map_err(map_db_err)?;
                let dev: Vec<u8> = r.try_get("device_id").map_err(map_db_err)?;
                Ok(Some(TokenRecord {
                    token_hash: r.try_get("token_hash").map_err(map_db_err)?,
                    account_id: parse_account_id(&acc)?,
                    device_id: parse_device_id(&dev)?,
                    expires_at_ms: to_u64(r.try_get("expires_at_ms").map_err(map_db_err)?),
                    revoked: r.try_get::<i64, _>("revoked").map_err(map_db_err)? != 0,
                    created_at_ms: to_u64(r.try_get("created_at_ms").map_err(map_db_err)?),
                }))
            }
        }
    }

    async fn revoke_token(&self, token_hash: &str) -> Result<()> {
        sqlx::query("UPDATE tokens SET revoked = 1 WHERE token_hash = ?1")
            .bind(token_hash)
            .execute(&self.pool)
            .await
            .map_err(map_db_err)?;
        Ok(())
    }

    async fn rotate_token(&self, old_hash: &str, new_token: &TokenRecord) -> Result<()> {
        let mut tx = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(map_db_err)?;
        let res =
            sqlx::query("UPDATE tokens SET revoked = 1 WHERE token_hash = ?1 AND revoked = 0")
                .bind(old_hash)
                .execute(&mut *tx)
                .await
                .map_err(map_db_err)?;
        if res.rows_affected() == 0 {
            return Err(StorageError::NotFound("active token"));
        }
        sqlx::query(
            "INSERT INTO tokens (token_hash, account_id, device_id, expires_at_ms, revoked, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(&new_token.token_hash)
        .bind(new_token.account_id.as_bytes().as_slice())
        .bind(new_token.device_id.as_bytes().as_slice())
        .bind(to_i64(new_token.expires_at_ms))
        .bind(i64::from(new_token.revoked))
        .bind(to_i64(new_token.created_at_ms))
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;
        Ok(())
    }

    async fn create_invite(&self, invite: &InviteRecord) -> Result<()> {
        let _ = InviteId::from_bytes(*invite.id.as_bytes());
        sqlx::query(
            "INSERT INTO invites (id, code_hash, max_uses, uses, expires_at_ms, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(invite.id.as_bytes().as_slice())
        .bind(&invite.code_hash)
        .bind(i64::from(invite.max_uses))
        .bind(i64::from(invite.uses))
        .bind(to_i64(invite.expires_at_ms))
        .bind(to_i64(invite.created_at_ms))
        .execute(&self.pool)
        .await
        .map_err(map_db_err)?;
        Ok(())
    }

    async fn consume_invite(&self, code_hash: &str, now_ms: u64) -> Result<()> {
        let res = sqlx::query(
            "UPDATE invites SET uses = uses + 1
             WHERE code_hash = ?1 AND uses < max_uses AND expires_at_ms > ?2",
        )
        .bind(code_hash)
        .bind(to_i64(now_ms))
        .execute(&self.pool)
        .await
        .map_err(map_db_err)?;
        if res.rows_affected() == 0 {
            return Err(StorageError::Conflict(
                "invalid, expired, or exhausted invite code".into(),
            ));
        }
        Ok(())
    }
}

#[async_trait]
impl MailboxStore for SqliteStorage {
    async fn add_conversation_member(
        &self,
        conversation_id: ConversationId,
        account_id: AccountId,
        now_ms: u64,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO conversation_members (conversation_id, account_id, joined_at_ms)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(conversation_id, account_id) DO NOTHING",
        )
        .bind(conversation_id.as_bytes().as_slice())
        .bind(account_id.as_bytes().as_slice())
        .bind(to_i64(now_ms))
        .execute(&self.pool)
        .await
        .map_err(map_db_err)?;
        Ok(())
    }

    async fn list_conversation_members(
        &self,
        conversation_id: ConversationId,
    ) -> Result<Vec<AccountId>> {
        let rows =
            sqlx::query("SELECT account_id FROM conversation_members WHERE conversation_id = ?1")
                .bind(conversation_id.as_bytes().as_slice())
                .fetch_all(&self.pool)
                .await
                .map_err(map_db_err)?;
        rows.iter()
            .map(|r| {
                let raw: Vec<u8> = r.try_get("account_id").map_err(map_db_err)?;
                parse_account_id(&raw)
            })
            .collect()
    }

    async fn remove_conversation_member(
        &self,
        conversation_id: ConversationId,
        account_id: AccountId,
    ) -> Result<bool> {
        let res = sqlx::query(
            "DELETE FROM conversation_members WHERE conversation_id = ?1 AND account_id = ?2",
        )
        .bind(conversation_id.as_bytes().as_slice())
        .bind(account_id.as_bytes().as_slice())
        .execute(&self.pool)
        .await
        .map_err(map_db_err)?;
        Ok(res.rows_affected() > 0)
    }

    async fn enqueue_message(&self, msg: &EnqueueMessage) -> Result<EnqueueOutcome> {
        let mut tx = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(map_db_err)?;

        let inserted = sqlx::query(
            "INSERT INTO idempotency_keys (sender_account, sender_device, client_msg_id, server_ts_ms)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(sender_account, sender_device, client_msg_id) DO NOTHING",
        )
        .bind(msg.sender_account.as_bytes().as_slice())
        .bind(msg.sender_device.as_bytes().as_slice())
        .bind(msg.client_msg_id.as_bytes().as_slice())
        .bind(to_i64(msg.server_ts_ms))
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;

        if inserted.rows_affected() == 0 {
            tx.commit().await.map_err(map_db_err)?;
            return Ok(EnqueueOutcome {
                deduplicated: true,
                delivered_to: Vec::new(),
            });
        }

        let mut delivered_to = Vec::with_capacity(msg.target_devices.len());
        if !msg.target_devices.is_empty() {
            let mut sorted_unique = msg.target_devices.clone();
            sorted_unique.sort_by_key(|d| *d.as_bytes());
            let all_unique = sorted_unique.windows(2).all(|w| w[0] != w[1]);

            if all_unique && msg.target_devices.len() > 1 {
                let mut seq_by_dev: std::collections::HashMap<DeviceId, u64> =
                    std::collections::HashMap::with_capacity(sorted_unique.len());
                for chunk in sorted_unique.chunks(SQLITE_IN_CHUNK_SIZE) {
                    let mut qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
                        "INSERT INTO mailbox_seq_counters (device_id, last_seq) VALUES ",
                    );
                    let mut separated = qb.separated(", ");
                    for device_id in chunk {
                        separated.push("(");
                        separated.push_bind_unseparated(device_id.as_bytes().as_slice());
                        separated.push_unseparated(", 1)");
                    }
                    separated.push_unseparated(
                        " ON CONFLICT(device_id) DO UPDATE SET last_seq = last_seq + 1 \
                         RETURNING device_id, last_seq",
                    );
                    let rows = qb.build().fetch_all(&mut *tx).await.map_err(map_db_err)?;
                    for row in rows {
                        let raw_dev: Vec<u8> = row.try_get("device_id").map_err(map_db_err)?;
                        let dev = parse_device_id(&raw_dev)?;
                        let seq = to_u64(row.try_get("last_seq").map_err(map_db_err)?);
                        seq_by_dev.insert(dev, seq);
                    }
                }

                for chunk in sorted_unique.chunks(SQLITE_MAILBOX_BATCH_SIZE) {
                    let mut qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
                        "INSERT INTO mailbox (
                            device_id, mailbox_seq, client_msg_id, conversation_id,
                            sender_account, sender_device, ciphertext, retention_class,
                            server_ts_ms, expires_at_ms
                         ) ",
                    );
                    qb.push_values(chunk, |mut b, device_id| {
                        let seq = seq_by_dev.get(device_id).copied().unwrap_or(0);
                        b.push_bind(device_id.as_bytes().as_slice())
                            .push_bind(to_i64(seq))
                            .push_bind(msg.client_msg_id.as_bytes().as_slice())
                            .push_bind(msg.conversation_id.as_bytes().as_slice())
                            .push_bind(msg.sender_account.as_bytes().as_slice())
                            .push_bind(msg.sender_device.as_bytes().as_slice())
                            .push_bind(msg.ciphertext.as_slice())
                            .push_bind(msg.retention.as_i64())
                            .push_bind(to_i64(msg.server_ts_ms))
                            .push_bind(to_i64(msg.expires_at_ms));
                    });
                    qb.build().execute(&mut *tx).await.map_err(map_db_err)?;
                }

                for device_id in &msg.target_devices {
                    if let Some(&seq) = seq_by_dev.get(device_id) {
                        delivered_to.push((*device_id, seq));
                    }
                }
            } else {
                for device_id in &msg.target_devices {
                    let seq_row = sqlx::query(
                        "INSERT INTO mailbox_seq_counters (device_id, last_seq) VALUES (?1, 1)
                         ON CONFLICT(device_id) DO UPDATE SET last_seq = last_seq + 1
                         RETURNING last_seq",
                    )
                    .bind(device_id.as_bytes().as_slice())
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(map_db_err)?;

                    let seq = to_u64(seq_row.try_get("last_seq").map_err(map_db_err)?);

                    sqlx::query(
                        "INSERT INTO mailbox (
                            device_id, mailbox_seq, client_msg_id, conversation_id,
                            sender_account, sender_device, ciphertext, retention_class,
                            server_ts_ms, expires_at_ms
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    )
                    .bind(device_id.as_bytes().as_slice())
                    .bind(to_i64(seq))
                    .bind(msg.client_msg_id.as_bytes().as_slice())
                    .bind(msg.conversation_id.as_bytes().as_slice())
                    .bind(msg.sender_account.as_bytes().as_slice())
                    .bind(msg.sender_device.as_bytes().as_slice())
                    .bind(msg.ciphertext.as_slice())
                    .bind(msg.retention.as_i64())
                    .bind(to_i64(msg.server_ts_ms))
                    .bind(to_i64(msg.expires_at_ms))
                    .execute(&mut *tx)
                    .await
                    .map_err(map_db_err)?;

                    delivered_to.push((*device_id, seq));
                }
            }
        }

        tx.commit().await.map_err(map_db_err)?;
        Ok(EnqueueOutcome {
            deduplicated: false,
            delivered_to,
        })
    }

    async fn fetch_mailbox(
        &self,
        device_id: DeviceId,
        after_seq: u64,
        max_items: u32,
        max_bytes: u32,
    ) -> Result<(Vec<MailboxItem>, bool)> {
        let limit = i64::from(max_items.max(1)) + 1;
        let rows = sqlx::query(
            "SELECT * FROM mailbox
             WHERE device_id = ?1 AND mailbox_seq > ?2
             ORDER BY mailbox_seq ASC
             LIMIT ?3",
        )
        .bind(device_id.as_bytes().as_slice())
        .bind(to_i64(after_seq))
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(map_db_err)?;

        let byte_budget = max_bytes as usize;
        let mut items = Vec::new();
        let mut used_bytes = 0usize;
        let mut has_more = false;

        for (idx, row) in rows.iter().enumerate() {
            if idx >= max_items.max(1) as usize {
                has_more = true;
                break;
            }
            let ct: Vec<u8> = row.try_get("ciphertext").map_err(map_db_err)?;
            if !items.is_empty() && used_bytes.saturating_add(ct.len()) > byte_budget {
                has_more = true;
                break;
            }
            used_bytes = used_bytes.saturating_add(ct.len());

            let dev: Vec<u8> = row.try_get("device_id").map_err(map_db_err)?;
            let msg: Vec<u8> = row.try_get("client_msg_id").map_err(map_db_err)?;
            let conv: Vec<u8> = row.try_get("conversation_id").map_err(map_db_err)?;
            let s_acc: Vec<u8> = row.try_get("sender_account").map_err(map_db_err)?;
            let s_dev: Vec<u8> = row.try_get("sender_device").map_err(map_db_err)?;
            let ret: i64 = row.try_get("retention_class").map_err(map_db_err)?;

            items.push(MailboxItem {
                device_id: parse_device_id(&dev)?,
                mailbox_seq: to_u64(row.try_get("mailbox_seq").map_err(map_db_err)?),
                client_msg_id: parse_msg_id(&msg)?,
                conversation_id: parse_conv_id(&conv)?,
                sender_account: parse_account_id(&s_acc)?,
                sender_device: parse_device_id(&s_dev)?,
                ciphertext: ct,
                retention: RetentionKind::from_i64(ret),
                server_ts_ms: to_u64(row.try_get("server_ts_ms").map_err(map_db_err)?),
                expires_at_ms: to_u64(row.try_get("expires_at_ms").map_err(map_db_err)?),
            });
        }

        Ok((items, has_more))
    }

    async fn highest_mailbox_seq(&self, device_id: DeviceId) -> Result<u64> {
        let row = sqlx::query("SELECT last_seq FROM mailbox_seq_counters WHERE device_id = ?1")
            .bind(device_id.as_bytes().as_slice())
            .fetch_optional(&self.pool)
            .await
            .map_err(map_db_err)?;
        match row {
            None => Ok(0),
            Some(r) => Ok(to_u64(r.try_get("last_seq").map_err(map_db_err)?)),
        }
    }

    async fn ack_mailbox(&self, device_id: DeviceId, up_to_seq: u64) -> Result<u64> {
        let res = sqlx::query("DELETE FROM mailbox WHERE device_id = ?1 AND mailbox_seq <= ?2")
            .bind(device_id.as_bytes().as_slice())
            .bind(to_i64(up_to_seq))
            .execute(&self.pool)
            .await
            .map_err(map_db_err)?;
        Ok(res.rows_affected())
    }

    async fn purge_expired(&self, now_ms: u64) -> Result<u64> {
        let res = sqlx::query("DELETE FROM mailbox WHERE expires_at_ms <= ?1")
            .bind(to_i64(now_ms))
            .execute(&self.pool)
            .await
            .map_err(map_db_err)?;
        Ok(res.rows_affected())
    }

    async fn cas_advance_group_epoch(
        &self,
        group_id: ConversationId,
        expected_epoch: u64,
        now_ms: u64,
    ) -> Result<u64> {
        let mut tx = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(map_db_err)?;
        sqlx::query(
            "INSERT INTO group_epochs (group_id, current_epoch, updated_at_ms)
             VALUES (?1, 0, ?2)
             ON CONFLICT(group_id) DO NOTHING",
        )
        .bind(group_id.as_bytes().as_slice())
        .bind(to_i64(now_ms))
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let updated = sqlx::query(
            "UPDATE group_epochs SET current_epoch = current_epoch + 1, updated_at_ms = ?1
             WHERE group_id = ?2 AND current_epoch = ?3
             RETURNING current_epoch",
        )
        .bind(to_i64(now_ms))
        .bind(group_id.as_bytes().as_slice())
        .bind(to_i64(expected_epoch))
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;

        if let Some(row) = updated {
            let next = to_u64(row.try_get("current_epoch").map_err(map_db_err)?);
            tx.commit().await.map_err(map_db_err)?;
            Ok(next)
        } else {
            let cur_row = sqlx::query("SELECT current_epoch FROM group_epochs WHERE group_id = ?1")
                .bind(group_id.as_bytes().as_slice())
                .fetch_one(&mut *tx)
                .await
                .map_err(map_db_err)?;
            let actual = to_u64(cur_row.try_get("current_epoch").map_err(map_db_err)?);
            tx.rollback().await.map_err(map_db_err)?;
            Err(StorageError::EpochConflict {
                expected: expected_epoch,
                actual,
            })
        }
    }
}

#[async_trait]
impl E2eeStore for SqliteStorage {
    async fn upload_key_packages(&self, packages: &[KeyPackageRecord]) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(map_db_err)?;
        for kp in packages {
            // Keep only one active last-resort package per device.
            if kp.is_last_resort {
                sqlx::query("DELETE FROM key_packages WHERE device_id = ?1 AND is_last_resort = 1")
                    .bind(kp.device_id.as_bytes().as_slice())
                    .execute(&mut *tx)
                    .await
                    .map_err(map_db_err)?;
            }
            sqlx::query(
                "INSERT INTO key_packages (
                    id, account_id, device_id, key_package_bytes,
                    is_last_resort, consumed, created_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
            )
            .bind(kp.id.as_bytes().as_slice())
            .bind(kp.account_id.as_bytes().as_slice())
            .bind(kp.device_id.as_bytes().as_slice())
            .bind(kp.key_package_bytes.as_slice())
            .bind(i64::from(kp.is_last_resort))
            .bind(to_i64(kp.created_at_ms))
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;
        }
        tx.commit().await.map_err(map_db_err)?;
        Ok(())
    }

    async fn count_single_use_key_packages(&self, device_id: DeviceId) -> Result<u64> {
        let row = sqlx::query(
            "SELECT COUNT(*) AS cnt FROM key_packages
             WHERE device_id = ?1 AND is_last_resort = 0 AND consumed = 0",
        )
        .bind(device_id.as_bytes().as_slice())
        .fetch_one(&self.pool)
        .await
        .map_err(map_db_err)?;
        Ok(to_u64(row.try_get("cnt").map_err(map_db_err)?))
    }

    async fn claim_account_key_packages(
        &self,
        account_id: AccountId,
    ) -> Result<Vec<ClaimedKeyPackage>> {
        let mut tx = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(map_db_err)?;
        let dev_rows = sqlx::query(
            "SELECT id FROM devices WHERE account_id = ?1 AND revoked = 0 ORDER BY created_at_ms ASC",
        )
        .bind(account_id.as_bytes().as_slice())
        .fetch_all(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let mut claimed = Vec::new();
        for dr in dev_rows {
            let raw_dev: Vec<u8> = dr.try_get("id").map_err(map_db_err)?;
            let device_id = parse_device_id(&raw_dev)?;

            // Prefer oldest unconsumed single-use KeyPackage.
            let single = sqlx::query(
                "SELECT id, key_package_bytes FROM key_packages
                 WHERE device_id = ?1 AND is_last_resort = 0 AND consumed = 0
                 ORDER BY created_at_ms ASC
                 LIMIT 1",
            )
            .bind(device_id.as_bytes().as_slice())
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_db_err)?;

            if let Some(row) = single {
                let kp_id: Vec<u8> = row.try_get("id").map_err(map_db_err)?;
                let kp_bytes: Vec<u8> = row.try_get("key_package_bytes").map_err(map_db_err)?;
                sqlx::query("UPDATE key_packages SET consumed = 1 WHERE id = ?1")
                    .bind(kp_id.as_slice())
                    .execute(&mut *tx)
                    .await
                    .map_err(map_db_err)?;
                claimed.push(ClaimedKeyPackage {
                    account_id,
                    device_id,
                    key_package_bytes: kp_bytes,
                    last_resort_used: false,
                });
                continue;
            }

            // Fallback to reusable last_resort KeyPackage when pool is exhausted.
            let fallback = sqlx::query(
                "SELECT key_package_bytes FROM key_packages
                 WHERE device_id = ?1 AND is_last_resort = 1
                 ORDER BY created_at_ms DESC
                 LIMIT 1",
            )
            .bind(device_id.as_bytes().as_slice())
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_db_err)?;

            if let Some(row) = fallback {
                let kp_bytes: Vec<u8> = row.try_get("key_package_bytes").map_err(map_db_err)?;
                claimed.push(ClaimedKeyPackage {
                    account_id,
                    device_id,
                    key_package_bytes: kp_bytes,
                    last_resort_used: true,
                });
            }
        }
        tx.commit().await.map_err(map_db_err)?;
        Ok(claimed)
    }

    async fn put_device_certificate(&self, cert: &DeviceCertRecord) -> Result<()> {
        sqlx::query(
            "INSERT INTO device_certificates (
                device_id, account_id, identity_pk, device_signing_pk,
                certificate_json, expires_at_ms, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(device_id) DO UPDATE SET
                identity_pk = excluded.identity_pk,
                device_signing_pk = excluded.device_signing_pk,
                certificate_json = excluded.certificate_json,
                expires_at_ms = excluded.expires_at_ms,
                created_at_ms = excluded.created_at_ms",
        )
        .bind(cert.device_id.as_bytes().as_slice())
        .bind(cert.account_id.as_bytes().as_slice())
        .bind(cert.identity_pk.as_slice())
        .bind(cert.device_signing_pk.as_slice())
        .bind(&cert.certificate_json)
        .bind(to_i64(cert.expires_at_ms))
        .bind(to_i64(cert.created_at_ms))
        .execute(&self.pool)
        .await
        .map_err(map_db_err)?;
        Ok(())
    }

    async fn list_device_certificates(
        &self,
        account_id: AccountId,
    ) -> Result<Vec<DeviceCertRecord>> {
        let rows = sqlx::query(
            "SELECT c.* FROM device_certificates c
             JOIN devices d ON d.id = c.device_id
             WHERE c.account_id = ?1 AND d.revoked = 0
             ORDER BY c.created_at_ms ASC",
        )
        .bind(account_id.as_bytes().as_slice())
        .fetch_all(&self.pool)
        .await
        .map_err(map_db_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let dev: Vec<u8> = r.try_get("device_id").map_err(map_db_err)?;
            let acc: Vec<u8> = r.try_get("account_id").map_err(map_db_err)?;
            out.push(DeviceCertRecord {
                device_id: parse_device_id(&dev)?,
                account_id: parse_account_id(&acc)?,
                identity_pk: r.try_get("identity_pk").map_err(map_db_err)?,
                device_signing_pk: r.try_get("device_signing_pk").map_err(map_db_err)?,
                certificate_json: r.try_get("certificate_json").map_err(map_db_err)?,
                expires_at_ms: to_u64(r.try_get("expires_at_ms").map_err(map_db_err)?),
                created_at_ms: to_u64(r.try_get("created_at_ms").map_err(map_db_err)?),
            });
        }
        Ok(out)
    }

    async fn commit_group_epoch(
        &self,
        expected_epoch: u64,
        commit: &GroupCommitRecord,
    ) -> Result<u64> {
        let mut tx = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(map_db_err)?;
        sqlx::query(
            "INSERT INTO group_epochs (group_id, current_epoch, updated_at_ms)
             VALUES (?1, 0, ?2)
             ON CONFLICT(group_id) DO NOTHING",
        )
        .bind(commit.group_id.as_bytes().as_slice())
        .bind(to_i64(commit.server_ts_ms))
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let updated = sqlx::query(
            "UPDATE group_epochs SET current_epoch = current_epoch + 1, updated_at_ms = ?1
             WHERE group_id = ?2 AND current_epoch = ?3
             RETURNING current_epoch",
        )
        .bind(to_i64(commit.server_ts_ms))
        .bind(commit.group_id.as_bytes().as_slice())
        .bind(to_i64(expected_epoch))
        .fetch_optional(&mut *tx)
        .await
        .map_err(map_db_err)?;

        let Some(row) = updated else {
            let cur_row = sqlx::query("SELECT current_epoch FROM group_epochs WHERE group_id = ?1")
                .bind(commit.group_id.as_bytes().as_slice())
                .fetch_one(&mut *tx)
                .await
                .map_err(map_db_err)?;
            let actual = to_u64(cur_row.try_get("current_epoch").map_err(map_db_err)?);
            tx.rollback().await.map_err(map_db_err)?;
            return Err(StorageError::EpochConflict {
                expected: expected_epoch,
                actual,
            });
        };

        let next_epoch = to_u64(row.try_get("current_epoch").map_err(map_db_err)?);
        sqlx::query(
            "INSERT INTO group_commits (
                group_id, epoch, sender_account, sender_device,
                commit_bytes, welcome_bytes, group_info_bytes,
                server_ts_ms, expires_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )
        .bind(commit.group_id.as_bytes().as_slice())
        .bind(to_i64(next_epoch))
        .bind(commit.sender_account.as_bytes().as_slice())
        .bind(commit.sender_device.as_bytes().as_slice())
        .bind(commit.commit_bytes.as_slice())
        .bind(commit.welcome_bytes.as_deref())
        .bind(commit.group_info_bytes.as_deref())
        .bind(to_i64(commit.server_ts_ms))
        .bind(to_i64(commit.expires_at_ms))
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;

        tx.commit().await.map_err(map_db_err)?;
        Ok(next_epoch)
    }

    async fn fetch_group_commits(
        &self,
        group_id: ConversationId,
        after_epoch: u64,
    ) -> Result<GroupCommitSync> {
        let ep_row = sqlx::query("SELECT current_epoch FROM group_epochs WHERE group_id = ?1")
            .bind(group_id.as_bytes().as_slice())
            .fetch_optional(&self.pool)
            .await
            .map_err(map_db_err)?;
        let current_epoch = match ep_row {
            Some(r) => to_u64(r.try_get("current_epoch").map_err(map_db_err)?),
            None => 0,
        };

        let rows = sqlx::query(
            "SELECT * FROM group_commits
             WHERE group_id = ?1 AND epoch > ?2
             ORDER BY epoch ASC",
        )
        .bind(group_id.as_bytes().as_slice())
        .bind(to_i64(after_epoch))
        .fetch_all(&self.pool)
        .await
        .map_err(map_db_err)?;

        let mut commits = Vec::with_capacity(rows.len());
        for r in rows {
            let gid: Vec<u8> = r.try_get("group_id").map_err(map_db_err)?;
            let sa: Vec<u8> = r.try_get("sender_account").map_err(map_db_err)?;
            let sd: Vec<u8> = r.try_get("sender_device").map_err(map_db_err)?;
            commits.push(GroupCommitRecord {
                group_id: parse_conv_id(&gid)?,
                epoch: to_u64(r.try_get("epoch").map_err(map_db_err)?),
                sender_account: parse_account_id(&sa)?,
                sender_device: parse_device_id(&sd)?,
                commit_bytes: r.try_get("commit_bytes").map_err(map_db_err)?,
                welcome_bytes: r.try_get("welcome_bytes").map_err(map_db_err)?,
                group_info_bytes: r.try_get("group_info_bytes").map_err(map_db_err)?,
                server_ts_ms: to_u64(r.try_get("server_ts_ms").map_err(map_db_err)?),
                expires_at_ms: to_u64(r.try_get("expires_at_ms").map_err(map_db_err)?),
            });
        }

        let truncated_gap = current_epoch > after_epoch
            && commits.first().is_none_or(|c| c.epoch > after_epoch + 1);
        let latest_group_info = self.get_latest_group_info(group_id).await?;

        Ok(GroupCommitSync {
            current_epoch,
            commits,
            truncated_gap,
            latest_group_info,
        })
    }

    async fn get_latest_group_info(&self, group_id: ConversationId) -> Result<Option<Vec<u8>>> {
        let row = sqlx::query(
            "SELECT group_info_bytes FROM group_commits
             WHERE group_id = ?1 AND group_info_bytes IS NOT NULL
             ORDER BY epoch DESC
             LIMIT 1",
        )
        .bind(group_id.as_bytes().as_slice())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_db_err)?;
        match row {
            Some(r) => r.try_get("group_info_bytes").map_err(map_db_err),
            None => Ok(None),
        }
    }

    async fn purge_expired_group_commits(&self, now_ms: u64) -> Result<u64> {
        let res = sqlx::query("DELETE FROM group_commits WHERE expires_at_ms <= ?1")
            .bind(to_i64(now_ms))
            .execute(&self.pool)
            .await
            .map_err(map_db_err)?;
        Ok(res.rows_affected())
    }

    async fn put_recovery_blob(
        &self,
        account_id: AccountId,
        encrypted_blob: &[u8],
        now_ms: u64,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO recovery_blobs (account_id, encrypted_blob, updated_at_ms)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(account_id) DO UPDATE SET
                encrypted_blob = excluded.encrypted_blob,
                updated_at_ms = excluded.updated_at_ms",
        )
        .bind(account_id.as_bytes().as_slice())
        .bind(encrypted_blob)
        .bind(to_i64(now_ms))
        .execute(&self.pool)
        .await
        .map_err(map_db_err)?;
        Ok(())
    }

    async fn get_recovery_blob(&self, account_id: AccountId) -> Result<Option<Vec<u8>>> {
        let row = sqlx::query("SELECT encrypted_blob FROM recovery_blobs WHERE account_id = ?1")
            .bind(account_id.as_bytes().as_slice())
            .fetch_optional(&self.pool)
            .await
            .map_err(map_db_err)?;
        match row {
            Some(r) => Ok(Some(r.try_get("encrypted_blob").map_err(map_db_err)?)),
            None => Ok(None),
        }
    }
}

fn parse_invite_id(bytes: &[u8]) -> Result<InviteId> {
    InviteId::try_from_slice(bytes).map_err(|e| StorageError::InvalidData(e.to_string()))
}

fn row_to_group_invite_link(row: &sqlx::sqlite::SqliteRow) -> Result<GroupInviteLinkRecord> {
    let id: Vec<u8> = row.try_get("id").map_err(map_db_err)?;
    let gid: Vec<u8> = row.try_get("group_id").map_err(map_db_err)?;
    let created_by: Vec<u8> = row.try_get("created_by_account").map_err(map_db_err)?;
    Ok(GroupInviteLinkRecord {
        id: parse_invite_id(&id)?,
        group_id: parse_conv_id(&gid)?,
        token_hash: row.try_get("token_hash").map_err(map_db_err)?,
        created_by_account: parse_account_id(&created_by)?,
        requires_approval: row
            .try_get::<i64, _>("requires_approval")
            .map_err(map_db_err)?
            != 0,
        expires_at_ms: to_u64(row.try_get("expires_at_ms").map_err(map_db_err)?),
        max_uses: u32::try_from(row.try_get::<i64, _>("max_uses").map_err(map_db_err)?)
            .unwrap_or(0),
        uses: u32::try_from(row.try_get::<i64, _>("uses").map_err(map_db_err)?).unwrap_or(0),
        revoked: row.try_get::<i64, _>("revoked").map_err(map_db_err)? != 0,
        created_at_ms: to_u64(row.try_get("created_at_ms").map_err(map_db_err)?),
    })
}

fn row_to_join_request(row: &sqlx::sqlite::SqliteRow) -> Result<GroupJoinRequestRecord> {
    let id: Vec<u8> = row.try_get("id").map_err(map_db_err)?;
    let gid: Vec<u8> = row.try_get("group_id").map_err(map_db_err)?;
    let inv_id: Vec<u8> = row.try_get("invite_id").map_err(map_db_err)?;
    let acc: Vec<u8> = row.try_get("applicant_account").map_err(map_db_err)?;
    let dev: Vec<u8> = row.try_get("applicant_device").map_err(map_db_err)?;
    let status: String = row.try_get("status").map_err(map_db_err)?;
    Ok(GroupJoinRequestRecord {
        id: parse_msg_id(&id)?,
        group_id: parse_conv_id(&gid)?,
        invite_id: parse_invite_id(&inv_id)?,
        applicant_account: parse_account_id(&acc)?,
        applicant_device: parse_device_id(&dev)?,
        key_package_bytes: row.try_get("key_package_bytes").map_err(map_db_err)?,
        status: JoinRequestStatus::from_db_str(&status),
        created_at_ms: to_u64(row.try_get("created_at_ms").map_err(map_db_err)?),
    })
}

#[async_trait]
impl GroupStore for SqliteStorage {
    async fn put_ratchet_tree(&self, record: &RatchetTreeRecord) -> Result<()> {
        sqlx::query(
            "INSERT INTO ratchet_trees (group_id, epoch, tree_bytes, tree_hash, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(group_id, epoch) DO UPDATE SET
                tree_bytes = excluded.tree_bytes,
                tree_hash = excluded.tree_hash,
                created_at_ms = excluded.created_at_ms",
        )
        .bind(record.group_id.as_bytes().as_slice())
        .bind(to_i64(record.epoch))
        .bind(record.tree_bytes.as_slice())
        .bind(record.tree_hash.as_slice())
        .bind(to_i64(record.created_at_ms))
        .execute(&self.pool)
        .await
        .map_err(map_db_err)?;
        Ok(())
    }

    async fn get_ratchet_tree(
        &self,
        group_id: ConversationId,
        epoch: Option<u64>,
    ) -> Result<Option<RatchetTreeRecord>> {
        let row = match epoch {
            Some(ep) => {
                sqlx::query("SELECT * FROM ratchet_trees WHERE group_id = ?1 AND epoch = ?2")
                    .bind(group_id.as_bytes().as_slice())
                    .bind(to_i64(ep))
                    .fetch_optional(&self.pool)
                    .await
                    .map_err(map_db_err)?
            }
            None => sqlx::query(
                "SELECT * FROM ratchet_trees WHERE group_id = ?1 ORDER BY epoch DESC LIMIT 1",
            )
            .bind(group_id.as_bytes().as_slice())
            .fetch_optional(&self.pool)
            .await
            .map_err(map_db_err)?,
        };
        match row {
            None => Ok(None),
            Some(r) => {
                let gid: Vec<u8> = r.try_get("group_id").map_err(map_db_err)?;
                Ok(Some(RatchetTreeRecord {
                    group_id: parse_conv_id(&gid)?,
                    epoch: to_u64(r.try_get("epoch").map_err(map_db_err)?),
                    tree_bytes: r.try_get("tree_bytes").map_err(map_db_err)?,
                    tree_hash: r.try_get("tree_hash").map_err(map_db_err)?,
                    created_at_ms: to_u64(r.try_get("created_at_ms").map_err(map_db_err)?),
                }))
            }
        }
    }

    async fn create_group_invite_link(&self, link: &GroupInviteLinkRecord) -> Result<()> {
        sqlx::query(
            "INSERT INTO group_invite_links (
                id, group_id, token_hash, created_by_account,
                requires_approval, expires_at_ms, max_uses, uses, revoked, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )
        .bind(link.id.as_bytes().as_slice())
        .bind(link.group_id.as_bytes().as_slice())
        .bind(&link.token_hash)
        .bind(link.created_by_account.as_bytes().as_slice())
        .bind(i64::from(link.requires_approval))
        .bind(to_i64(link.expires_at_ms))
        .bind(i64::from(link.max_uses))
        .bind(i64::from(link.uses))
        .bind(i64::from(link.revoked))
        .bind(to_i64(link.created_at_ms))
        .execute(&self.pool)
        .await
        .map_err(map_db_err)?;
        Ok(())
    }

    async fn get_group_invite_link_by_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<GroupInviteLinkRecord>> {
        let row = sqlx::query("SELECT * FROM group_invite_links WHERE token_hash = ?1")
            .bind(token_hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(map_db_err)?;
        row.as_ref().map(row_to_group_invite_link).transpose()
    }

    async fn consume_group_invite_link(
        &self,
        token_hash: &str,
        now_ms: u64,
    ) -> Result<GroupInviteLinkRecord> {
        let row = sqlx::query(
            "UPDATE group_invite_links SET uses = uses + 1
             WHERE token_hash = ?1 AND revoked = 0 AND uses < max_uses AND expires_at_ms > ?2
             RETURNING *",
        )
        .bind(token_hash)
        .bind(to_i64(now_ms))
        .fetch_optional(&self.pool)
        .await
        .map_err(map_db_err)?;
        match row {
            Some(r) => row_to_group_invite_link(&r),
            None => Err(StorageError::Conflict(
                "invalid, revoked, expired, or exhausted group invite link".into(),
            )),
        }
    }

    async fn revoke_group_invite_link(
        &self,
        group_id: ConversationId,
        invite_id: InviteId,
    ) -> Result<()> {
        let res = sqlx::query(
            "UPDATE group_invite_links SET revoked = 1 WHERE group_id = ?1 AND id = ?2",
        )
        .bind(group_id.as_bytes().as_slice())
        .bind(invite_id.as_bytes().as_slice())
        .execute(&self.pool)
        .await
        .map_err(map_db_err)?;
        if res.rows_affected() == 0 {
            return Err(StorageError::NotFound("group invite link"));
        }
        Ok(())
    }

    async fn create_join_request(&self, req: &GroupJoinRequestRecord) -> Result<()> {
        sqlx::query(
            "INSERT INTO group_join_requests (
                id, group_id, invite_id, applicant_account,
                applicant_device, key_package_bytes, status, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )
        .bind(req.id.as_bytes().as_slice())
        .bind(req.group_id.as_bytes().as_slice())
        .bind(req.invite_id.as_bytes().as_slice())
        .bind(req.applicant_account.as_bytes().as_slice())
        .bind(req.applicant_device.as_bytes().as_slice())
        .bind(req.key_package_bytes.as_slice())
        .bind(req.status.as_str())
        .bind(to_i64(req.created_at_ms))
        .execute(&self.pool)
        .await
        .map_err(map_db_err)?;
        Ok(())
    }

    async fn list_pending_join_requests(
        &self,
        group_id: ConversationId,
    ) -> Result<Vec<GroupJoinRequestRecord>> {
        let rows = sqlx::query(
            "SELECT * FROM group_join_requests
             WHERE group_id = ?1 AND status = 'pending'
             ORDER BY created_at_ms ASC",
        )
        .bind(group_id.as_bytes().as_slice())
        .fetch_all(&self.pool)
        .await
        .map_err(map_db_err)?;
        rows.iter().map(row_to_join_request).collect()
    }

    async fn resolve_join_request(
        &self,
        group_id: ConversationId,
        req_id: MessageId,
        status: JoinRequestStatus,
    ) -> Result<Option<GroupJoinRequestRecord>> {
        let row = sqlx::query(
            "UPDATE group_join_requests SET status = ?1
             WHERE group_id = ?2 AND id = ?3 AND status = 'pending'
             RETURNING *",
        )
        .bind(status.as_str())
        .bind(group_id.as_bytes().as_slice())
        .bind(req_id.as_bytes().as_slice())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_db_err)?;
        row.as_ref().map(row_to_join_request).transpose()
    }
}

fn parse_blob_id(bytes: &[u8]) -> Result<[u8; 16]> {
    bytes
        .try_into()
        .map_err(|_| StorageError::InvalidData("blob id must be 16 bytes".into()))
}

fn row_to_blob(row: &sqlx::sqlite::SqliteRow) -> Result<BlobRecord> {
    let id: Vec<u8> = row.try_get("id").map_err(map_db_err)?;
    let owner: Vec<u8> = row.try_get("owner_account").map_err(map_db_err)?;
    let soft_deleted: Option<i64> = row.try_get("soft_deleted_at_ms").map_err(map_db_err)?;
    Ok(BlobRecord {
        id: parse_blob_id(&id)?,
        owner_account: parse_account_id(&owner)?,
        expected_size: to_u64(row.try_get("expected_size").map_err(map_db_err)?),
        uploaded_size: to_u64(row.try_get("uploaded_size").map_err(map_db_err)?),
        finalized: row.try_get::<i64, _>("finalized").map_err(map_db_err)? != 0,
        sha256_root: row.try_get("sha256_root").map_err(map_db_err)?,
        ref_count: to_u64(row.try_get("ref_count").map_err(map_db_err)?),
        soft_deleted_at_ms: soft_deleted.map(to_u64),
        expires_at_ms: to_u64(row.try_get("expires_at_ms").map_err(map_db_err)?),
        created_at_ms: to_u64(row.try_get("created_at_ms").map_err(map_db_err)?),
        updated_at_ms: to_u64(row.try_get("updated_at_ms").map_err(map_db_err)?),
    })
}

#[async_trait]
impl BlobMetaStore for SqliteStorage {
    async fn create_blob(&self, blob: &BlobRecord) -> Result<()> {
        sqlx::query(
            "INSERT INTO blobs (
                id, owner_account, expected_size, uploaded_size, finalized,
                sha256_root, ref_count, soft_deleted_at_ms, expires_at_ms,
                created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        )
        .bind(blob.id.as_slice())
        .bind(blob.owner_account.as_bytes().as_slice())
        .bind(to_i64(blob.expected_size))
        .bind(to_i64(blob.uploaded_size))
        .bind(i64::from(blob.finalized))
        .bind(blob.sha256_root.as_deref())
        .bind(to_i64(blob.ref_count))
        .bind(blob.soft_deleted_at_ms.map(to_i64))
        .bind(to_i64(blob.expires_at_ms))
        .bind(to_i64(blob.created_at_ms))
        .bind(to_i64(blob.updated_at_ms))
        .execute(&self.pool)
        .await
        .map_err(map_db_err)?;
        Ok(())
    }

    async fn get_blob(&self, blob_id: &[u8; 16]) -> Result<Option<BlobRecord>> {
        let row = sqlx::query("SELECT * FROM blobs WHERE id = ?1")
            .bind(blob_id.as_slice())
            .fetch_optional(&self.pool)
            .await
            .map_err(map_db_err)?;
        row.as_ref().map(row_to_blob).transpose()
    }

    async fn set_blob_uploaded_size(
        &self,
        blob_id: &[u8; 16],
        uploaded_size: u64,
        updated_at_ms: u64,
    ) -> Result<()> {
        let res = sqlx::query(
            "UPDATE blobs SET uploaded_size = ?1, updated_at_ms = ?2
             WHERE id = ?3 AND finalized = 0",
        )
        .bind(to_i64(uploaded_size))
        .bind(to_i64(updated_at_ms))
        .bind(blob_id.as_slice())
        .execute(&self.pool)
        .await
        .map_err(map_db_err)?;
        if res.rows_affected() == 0 {
            let exists = sqlx::query("SELECT finalized FROM blobs WHERE id = ?1")
                .bind(blob_id.as_slice())
                .fetch_optional(&self.pool)
                .await
                .map_err(map_db_err)?;
            return match exists {
                None => Err(StorageError::NotFound("blob")),
                Some(_) => Err(StorageError::Conflict("blob is already finalized".into())),
            };
        }
        Ok(())
    }

    async fn finalize_blob(
        &self,
        blob_id: &[u8; 16],
        sha256_root: Option<&[u8]>,
        now_ms: u64,
    ) -> Result<BlobRecord> {
        let mut tx = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(map_db_err)?;
        let row = sqlx::query("SELECT * FROM blobs WHERE id = ?1")
            .bind(blob_id.as_slice())
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_db_err)?;
        let Some(row) = row else {
            return Err(StorageError::NotFound("blob"));
        };
        let blob = row_to_blob(&row)?;
        if blob.finalized {
            tx.commit().await.map_err(map_db_err)?;
            return Ok(blob);
        }
        if blob.uploaded_size != blob.expected_size {
            return Err(StorageError::Conflict(format!(
                "uploaded_size ({}) != expected_size ({})",
                blob.uploaded_size, blob.expected_size
            )));
        }
        let updated = sqlx::query(
            "UPDATE blobs
             SET finalized = 1,
                 sha256_root = COALESCE(?2, sha256_root),
                 updated_at_ms = ?3
             WHERE id = ?1
             RETURNING *",
        )
        .bind(blob_id.as_slice())
        .bind(sha256_root)
        .bind(to_i64(now_ms))
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;
        row_to_blob(&updated)
    }

    async fn account_blob_usage_bytes(&self, account_id: AccountId) -> Result<u64> {
        let row = sqlx::query(
            "SELECT COALESCE(SUM(CASE WHEN finalized = 1 THEN uploaded_size ELSE expected_size END), 0) AS total
             FROM blobs
             WHERE owner_account = ?1",
        )
        .bind(account_id.as_bytes().as_slice())
        .fetch_one(&self.pool)
        .await
        .map_err(map_db_err)?;
        Ok(to_u64(row.try_get("total").map_err(map_db_err)?))
    }

    async fn add_blob_ref(
        &self,
        blob_ref: &BlobRefRecord,
        now_ms: u64,
    ) -> Result<(BlobRecord, bool)> {
        let mut tx = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(map_db_err)?;
        let row = sqlx::query("SELECT * FROM blobs WHERE id = ?1")
            .bind(blob_ref.blob_id.as_slice())
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_db_err)?;
        let Some(row) = row else {
            return Err(StorageError::NotFound("blob"));
        };
        let blob = row_to_blob(&row)?;
        if blob.soft_deleted_at_ms.is_some() && blob.expires_at_ms <= now_ms {
            return Err(StorageError::Conflict("blob grace window expired".into()));
        }

        let inserted = sqlx::query(
            "INSERT INTO blob_refs (blob_id, ref_id, conversation_id, account_id, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(blob_id, ref_id) DO NOTHING",
        )
        .bind(blob_ref.blob_id.as_slice())
        .bind(blob_ref.ref_id.as_slice())
        .bind(blob_ref.conversation_id.map(|c| c.as_bytes().to_vec()))
        .bind(blob_ref.account_id.as_bytes().as_slice())
        .bind(to_i64(blob_ref.created_at_ms))
        .execute(&mut *tx)
        .await
        .map_err(map_db_err)?;

        if inserted.rows_affected() == 0 {
            tx.commit().await.map_err(map_db_err)?;
            return Ok((blob, false));
        }

        let new_expires = if blob.soft_deleted_at_ms.is_some() {
            blob.expires_at_ms
                .max(now_ms.saturating_add(DEFAULT_RESURRECT_TTL_MS))
        } else {
            blob.expires_at_ms
        };
        let updated = sqlx::query(
            "UPDATE blobs
             SET ref_count = ref_count + 1,
                 soft_deleted_at_ms = NULL,
                 expires_at_ms = ?2,
                 updated_at_ms = ?3
             WHERE id = ?1
             RETURNING *",
        )
        .bind(blob_ref.blob_id.as_slice())
        .bind(to_i64(new_expires))
        .bind(to_i64(now_ms))
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;
        Ok((row_to_blob(&updated)?, true))
    }

    async fn remove_blob_ref(
        &self,
        blob_id: &[u8; 16],
        ref_id: &[u8],
        now_ms: u64,
        grace_ms: u64,
    ) -> Result<(BlobRecord, bool)> {
        let mut tx = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(map_db_err)?;
        let row = sqlx::query("SELECT * FROM blobs WHERE id = ?1")
            .bind(blob_id.as_slice())
            .fetch_optional(&mut *tx)
            .await
            .map_err(map_db_err)?;
        let Some(row) = row else {
            return Err(StorageError::NotFound("blob"));
        };
        let blob = row_to_blob(&row)?;

        let deleted = sqlx::query("DELETE FROM blob_refs WHERE blob_id = ?1 AND ref_id = ?2")
            .bind(blob_id.as_slice())
            .bind(ref_id)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;

        if deleted.rows_affected() == 0 {
            tx.commit().await.map_err(map_db_err)?;
            return Ok((blob, false));
        }

        let new_ref_count = blob.ref_count.saturating_sub(1);
        let (soft_deleted_at, expires_at) = if new_ref_count == 0 {
            (Some(now_ms), now_ms.saturating_add(grace_ms))
        } else {
            (blob.soft_deleted_at_ms, blob.expires_at_ms)
        };
        let updated = sqlx::query(
            "UPDATE blobs
             SET ref_count = ?2,
                 soft_deleted_at_ms = ?3,
                 expires_at_ms = ?4,
                 updated_at_ms = ?5
             WHERE id = ?1
             RETURNING *",
        )
        .bind(blob_id.as_slice())
        .bind(to_i64(new_ref_count))
        .bind(soft_deleted_at.map(to_i64))
        .bind(to_i64(expires_at))
        .bind(to_i64(now_ms))
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;
        Ok((row_to_blob(&updated)?, true))
    }

    async fn list_gc_eligible_blobs(
        &self,
        now_ms: u64,
        grace_ms: u64,
        limit: u32,
    ) -> Result<Vec<BlobRecord>> {
        let rows = sqlx::query(
            "SELECT * FROM blobs
             WHERE (finalized = 1 AND ref_count = 0 AND soft_deleted_at_ms IS NOT NULL
                    AND ?1 >= ?2 AND soft_deleted_at_ms <= (?1 - ?2))
                OR (expires_at_ms <= ?1)
             ORDER BY expires_at_ms ASC, created_at_ms ASC
             LIMIT ?3",
        )
        .bind(to_i64(now_ms))
        .bind(to_i64(grace_ms))
        .bind(i64::from(limit.max(1)))
        .fetch_all(&self.pool)
        .await
        .map_err(map_db_err)?;
        rows.iter().map(row_to_blob).collect()
    }

    async fn delete_blob_record(&self, blob_id: &[u8; 16]) -> Result<bool> {
        let res = sqlx::query("DELETE FROM blobs WHERE id = ?1")
            .bind(blob_id.as_slice())
            .execute(&self.pool)
            .await
            .map_err(map_db_err)?;
        Ok(res.rows_affected() > 0)
    }
}

fn row_to_push_registration(row: &sqlx::sqlite::SqliteRow) -> Result<PushRegistrationRecord> {
    let device_id: Vec<u8> = row.try_get("device_id").map_err(map_db_err)?;
    let account_id: Vec<u8> = row.try_get("account_id").map_err(map_db_err)?;
    Ok(PushRegistrationRecord {
        device_id: parse_device_id(&device_id)?,
        account_id: parse_account_id(&account_id)?,
        provider: row.try_get("provider").map_err(map_db_err)?,
        endpoint_payload: row.try_get("endpoint_payload").map_err(map_db_err)?,
        updated_at_ms: to_u64(row.try_get("updated_at_ms").map_err(map_db_err)?),
        created_at_ms: to_u64(row.try_get("created_at_ms").map_err(map_db_err)?),
    })
}

#[async_trait]
impl PushStore for SqliteStorage {
    async fn upsert_push_registration(&self, reg: &PushRegistrationRecord) -> Result<()> {
        sqlx::query(
            "INSERT INTO push_registrations
                (device_id, account_id, provider, endpoint_payload, updated_at_ms, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(device_id) DO UPDATE SET
                account_id = excluded.account_id,
                provider = excluded.provider,
                endpoint_payload = excluded.endpoint_payload,
                updated_at_ms = excluded.updated_at_ms",
        )
        .bind(reg.device_id.as_bytes().as_slice())
        .bind(reg.account_id.as_bytes().as_slice())
        .bind(&reg.provider)
        .bind(&reg.endpoint_payload)
        .bind(to_i64(reg.updated_at_ms))
        .bind(to_i64(reg.created_at_ms))
        .execute(&self.pool)
        .await
        .map_err(map_db_err)?;
        Ok(())
    }

    async fn get_push_registration(
        &self,
        device_id: DeviceId,
    ) -> Result<Option<PushRegistrationRecord>> {
        let row = sqlx::query(
            "SELECT device_id, account_id, provider, endpoint_payload, updated_at_ms, created_at_ms
             FROM push_registrations WHERE device_id = ?1",
        )
        .bind(device_id.as_bytes().as_slice())
        .fetch_optional(&self.pool)
        .await
        .map_err(map_db_err)?;
        row.as_ref().map(row_to_push_registration).transpose()
    }

    async fn list_push_registrations_for_account(
        &self,
        account_id: AccountId,
    ) -> Result<Vec<PushRegistrationRecord>> {
        let rows = sqlx::query(
            "SELECT device_id, account_id, provider, endpoint_payload, updated_at_ms, created_at_ms
             FROM push_registrations WHERE account_id = ?1 ORDER BY created_at_ms ASC",
        )
        .bind(account_id.as_bytes().as_slice())
        .fetch_all(&self.pool)
        .await
        .map_err(map_db_err)?;
        rows.iter().map(row_to_push_registration).collect()
    }

    async fn list_push_registrations_for_devices(
        &self,
        device_ids: &[DeviceId],
    ) -> Result<Vec<PushRegistrationRecord>> {
        if device_ids.is_empty() {
            return Ok(Vec::new());
        }
        let mut results = Vec::with_capacity(device_ids.len());
        for chunk in device_ids.chunks(SQLITE_IN_CHUNK_SIZE) {
            let mut qb = sqlx::QueryBuilder::<sqlx::Sqlite>::new(
                "SELECT device_id, account_id, provider, endpoint_payload, updated_at_ms, created_at_ms \
                 FROM push_registrations WHERE device_id IN (",
            );
            let mut separated = qb.separated(", ");
            for device_id in chunk {
                separated.push_bind(device_id.as_bytes().as_slice());
            }
            separated.push_unseparated(")");
            let rows = qb.build().fetch_all(&self.pool).await.map_err(map_db_err)?;
            for row in &rows {
                results.push(row_to_push_registration(row)?);
            }
        }
        Ok(results)
    }

    async fn delete_push_registration(&self, device_id: DeviceId) -> Result<bool> {
        let res = sqlx::query("DELETE FROM push_registrations WHERE device_id = ?1")
            .bind(device_id.as_bytes().as_slice())
            .execute(&self.pool)
            .await
            .map_err(map_db_err)?;
        Ok(res.rows_affected() > 0)
    }

    async fn delete_push_registration_for_account(
        &self,
        account_id: AccountId,
        device_id: DeviceId,
    ) -> Result<bool> {
        let res =
            sqlx::query("DELETE FROM push_registrations WHERE device_id = ?1 AND account_id = ?2")
                .bind(device_id.as_bytes().as_slice())
                .bind(account_id.as_bytes().as_slice())
                .execute(&self.pool)
                .await
                .map_err(map_db_err)?;
        Ok(res.rows_affected() > 0)
    }
}

fn row_to_audit(row: &sqlx::sqlite::SqliteRow) -> Result<AuditLogRecord> {
    let id: Vec<u8> = row.try_get("id").map_err(map_db_err)?;
    Ok(AuditLogRecord {
        id: parse_msg_id(&id)?,
        actor_kind: row.try_get("actor_kind").map_err(map_db_err)?,
        actor_id: row.try_get("actor_id").map_err(map_db_err)?,
        action: row.try_get("action").map_err(map_db_err)?,
        target_kind: row.try_get("target_kind").map_err(map_db_err)?,
        target_id: row.try_get("target_id").map_err(map_db_err)?,
        detail_json: row.try_get("detail_json").map_err(map_db_err)?,
        prev_hash: row.try_get("prev_hash").map_err(map_db_err)?,
        entry_hash: row.try_get("entry_hash").map_err(map_db_err)?,
        created_at_ms: to_u64(row.try_get("created_at_ms").map_err(map_db_err)?),
    })
}

#[async_trait]
impl AuditStore for SqliteStorage {
    async fn append_audit_entry(&self, entry: &AuditLogRecord) -> Result<()> {
        sqlx::query(
            "INSERT INTO audit_log
                (id, actor_kind, actor_id, action, target_kind, target_id,
                 detail_json, prev_hash, entry_hash, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )
        .bind(entry.id.as_bytes().as_slice())
        .bind(&entry.actor_kind)
        .bind(&entry.actor_id)
        .bind(&entry.action)
        .bind(&entry.target_kind)
        .bind(&entry.target_id)
        .bind(&entry.detail_json)
        .bind(&entry.prev_hash)
        .bind(&entry.entry_hash)
        .bind(to_i64(entry.created_at_ms))
        .execute(&self.pool)
        .await
        .map_err(map_db_err)?;
        Ok(())
    }

    async fn list_audit_entries(
        &self,
        limit: u32,
        before_ms: Option<u64>,
    ) -> Result<Vec<AuditLogRecord>> {
        let capped = i64::from(limit.clamp(1, 500));
        let rows = match before_ms {
            Some(ts) => sqlx::query(
                "SELECT id, actor_kind, actor_id, action, target_kind, target_id,
                            detail_json, prev_hash, entry_hash, created_at_ms
                     FROM audit_log
                     WHERE created_at_ms < ?1
                     ORDER BY created_at_ms DESC, rowid DESC
                     LIMIT ?2",
            )
            .bind(to_i64(ts))
            .bind(capped)
            .fetch_all(&self.pool)
            .await
            .map_err(map_db_err)?,
            None => sqlx::query(
                "SELECT id, actor_kind, actor_id, action, target_kind, target_id,
                            detail_json, prev_hash, entry_hash, created_at_ms
                     FROM audit_log
                     ORDER BY created_at_ms DESC, rowid DESC
                     LIMIT ?1",
            )
            .bind(capped)
            .fetch_all(&self.pool)
            .await
            .map_err(map_db_err)?,
        };
        rows.iter().map(row_to_audit).collect()
    }

    async fn latest_audit_hash(&self) -> Result<Option<String>> {
        sqlx::query_scalar(
            "SELECT entry_hash FROM audit_log ORDER BY created_at_ms DESC, rowid DESC LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(map_db_err)
    }

    async fn purge_expired_audit_entries(&self, cutoff_ms: u64) -> Result<u64> {
        let res = sqlx::query("DELETE FROM audit_log WHERE created_at_ms < ?1")
            .bind(to_i64(cutoff_ms))
            .execute(&self.pool)
            .await
            .map_err(map_db_err)?;
        Ok(res.rows_affected())
    }

    async fn delete_account_cascade(
        &self,
        account_id: AccountId,
    ) -> Result<AccountDeletionSummary> {
        let mut tx = self.pool.begin().await.map_err(map_db_err)?;
        let acc_bytes = account_id.as_bytes().as_slice();

        let owned_rows: Vec<Vec<u8>> =
            sqlx::query_scalar("SELECT id FROM blobs WHERE owner_account = ?1")
                .bind(acc_bytes)
                .fetch_all(&mut *tx)
                .await
                .map_err(map_db_err)?;
        let owned_blob_ids = owned_rows
            .into_iter()
            .filter_map(|b| <[u8; 16]>::try_from(b.as_slice()).ok())
            .collect();

        let devices_deleted: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM devices WHERE account_id = ?1")
                .bind(acc_bytes)
                .fetch_one(&mut *tx)
                .await
                .map_err(map_db_err)?;
        let mailbox_rows_deleted: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM mailbox WHERE device_id IN (SELECT id FROM devices WHERE account_id = ?1)",
        )
        .bind(acc_bytes)
        .fetch_one(&mut *tx)
        .await
        .map_err(map_db_err)?;
        let push_tokens_deleted: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM push_registrations WHERE account_id = ?1")
                .bind(acc_bytes)
                .fetch_one(&mut *tx)
                .await
                .map_err(map_db_err)?;
        let blob_refs_deleted: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM blob_refs WHERE account_id = ?1")
                .bind(acc_bytes)
                .fetch_one(&mut *tx)
                .await
                .map_err(map_db_err)?;

        let res = sqlx::query("DELETE FROM accounts WHERE id = ?1")
            .bind(acc_bytes)
            .execute(&mut *tx)
            .await
            .map_err(map_db_err)?;
        tx.commit().await.map_err(map_db_err)?;

        Ok(AccountDeletionSummary {
            account_deleted: res.rows_affected() > 0,
            devices_deleted: to_u64(devices_deleted),
            mailbox_rows_deleted: to_u64(mailbox_rows_deleted),
            push_tokens_deleted: to_u64(push_tokens_deleted),
            blob_refs_deleted: to_u64(blob_refs_deleted),
            owned_blob_ids,
        })
    }

    async fn export_account_metadata(
        &self,
        account_id: AccountId,
        now_ms: u64,
    ) -> Result<Option<AccountExportRecord>> {
        let Some(account) = self.get_account_by_id(account_id).await? else {
            return Ok(None);
        };
        let devices = self.list_devices(account_id).await?;
        let conv_rows: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT conversation_id FROM conversation_members WHERE account_id = ?1 ORDER BY joined_at_ms ASC",
        )
        .bind(account_id.as_bytes().as_slice())
        .fetch_all(&self.pool)
        .await
        .map_err(map_db_err)?;
        let conversation_ids = conv_rows
            .into_iter()
            .filter_map(|b| parse_conv_id(&b).ok().map(|id| id.to_string()))
            .collect();
        let push_providers: Vec<String> = sqlx::query_scalar(
            "SELECT provider FROM push_registrations WHERE account_id = ?1 ORDER BY created_at_ms ASC",
        )
        .bind(account_id.as_bytes().as_slice())
        .fetch_all(&self.pool)
        .await
        .map_err(map_db_err)?;
        let blob_row = sqlx::query(
            "SELECT COUNT(*) AS cnt, COALESCE(SUM(CASE WHEN finalized = 1 THEN uploaded_size ELSE expected_size END), 0) AS total
             FROM blobs WHERE owner_account = ?1",
        )
        .bind(account_id.as_bytes().as_slice())
        .fetch_one(&self.pool)
        .await
        .map_err(map_db_err)?;
        let blob_count: i64 = blob_row.try_get("cnt").map_err(map_db_err)?;
        let blob_bytes: i64 = blob_row.try_get("total").map_err(map_db_err)?;

        Ok(Some(AccountExportRecord {
            account_id: account.id.to_string(),
            username: account.username,
            disabled: account.disabled,
            created_at_ms: account.created_at_ms,
            devices,
            conversation_ids,
            push_providers,
            blob_count: to_u64(blob_count),
            blob_bytes: to_u64(blob_bytes),
            exported_at_ms: now_ms,
        }))
    }

    async fn list_invites(&self) -> Result<Vec<InviteRecord>> {
        let rows = sqlx::query(
            "SELECT id, code_hash, max_uses, uses, expires_at_ms, created_at_ms
             FROM invites ORDER BY created_at_ms DESC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(map_db_err)?;
        rows.iter()
            .map(|r| {
                let id_bytes: Vec<u8> = r.try_get("id").map_err(map_db_err)?;
                Ok(InviteRecord {
                    id: parse_invite_id(&id_bytes)?,
                    code_hash: r.try_get("code_hash").map_err(map_db_err)?,
                    max_uses: u32::try_from(r.try_get::<i64, _>("max_uses").map_err(map_db_err)?)
                        .unwrap_or(0),
                    uses: u32::try_from(r.try_get::<i64, _>("uses").map_err(map_db_err)?)
                        .unwrap_or(0),
                    expires_at_ms: to_u64(r.try_get("expires_at_ms").map_err(map_db_err)?),
                    created_at_ms: to_u64(r.try_get("created_at_ms").map_err(map_db_err)?),
                })
            })
            .collect()
    }

    async fn delete_invite(&self, invite_id: InviteId) -> Result<bool> {
        let res = sqlx::query("DELETE FROM invites WHERE id = ?1")
            .bind(invite_id.as_bytes().as_slice())
            .execute(&self.pool)
            .await
            .map_err(map_db_err)?;
        Ok(res.rows_affected() > 0)
    }

    async fn storage_stats(&self) -> Result<StorageStats> {
        let row = sqlx::query(
            "SELECT
                (SELECT COUNT(*) FROM accounts) AS accounts_total,
                (SELECT COUNT(*) FROM accounts WHERE disabled = 1) AS accounts_disabled,
                (SELECT COUNT(*) FROM devices WHERE revoked = 0) AS devices_active,
                (SELECT COUNT(*) FROM mailbox) AS mailbox_pending,
                (SELECT COUNT(*) FROM blobs WHERE finalized = 1) AS blobs_finalized,
                (SELECT COALESCE(SUM(expected_size), 0) FROM blobs WHERE finalized = 1) AS blob_bytes_total,
                (SELECT COUNT(*) FROM push_registrations) AS push_registrations,
                (SELECT COUNT(*) FROM audit_log) AS audit_entries",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(map_db_err)?;
        Ok(StorageStats {
            accounts_total: to_u64(row.try_get("accounts_total").map_err(map_db_err)?),
            accounts_disabled: to_u64(row.try_get("accounts_disabled").map_err(map_db_err)?),
            devices_active: to_u64(row.try_get("devices_active").map_err(map_db_err)?),
            mailbox_pending: to_u64(row.try_get("mailbox_pending").map_err(map_db_err)?),
            blobs_finalized: to_u64(row.try_get("blobs_finalized").map_err(map_db_err)?),
            blob_bytes_total: to_u64(row.try_get("blob_bytes_total").map_err(map_db_err)?),
            push_registrations: to_u64(row.try_get("push_registrations").map_err(map_db_err)?),
            audit_entries: to_u64(row.try_get("audit_entries").map_err(map_db_err)?),
        })
    }
}

#[async_trait]
impl Storage for SqliteStorage {
    fn backend_name(&self) -> &'static str {
        "sqlite"
    }

    async fn ping(&self) -> Result<()> {
        SqliteStorage::ping(self).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sqlite_wal_tuning_pragmas_are_applied() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("tuned.db");
        let url = format!("sqlite://{}?mode=rwc", db_path.display());
        let storage = SqliteStorage::connect(&url, 2).await.expect("connect");

        let journal: String = sqlx::query_scalar("PRAGMA journal_mode;")
            .fetch_one(storage.pool())
            .await
            .expect("journal_mode");
        assert_eq!(journal.to_ascii_lowercase(), "wal");

        let sync_mode: i64 = sqlx::query_scalar("PRAGMA synchronous;")
            .fetch_one(storage.pool())
            .await
            .expect("synchronous");
        assert_eq!(sync_mode, 1); // NORMAL

        let cache_size: i64 = sqlx::query_scalar("PRAGMA cache_size;")
            .fetch_one(storage.pool())
            .await
            .expect("cache_size");
        assert_eq!(cache_size, -64000);

        let busy_timeout: i64 = sqlx::query_scalar("PRAGMA busy_timeout;")
            .fetch_one(storage.pool())
            .await
            .expect("busy_timeout");
        assert_eq!(busy_timeout, 5000);

        let mmap_size: i64 = sqlx::query_scalar("PRAGMA mmap_size;")
            .fetch_one(storage.pool())
            .await
            .expect("mmap_size");
        assert!(mmap_size == 268_435_456 || mmap_size == 0);
    }

    #[tokio::test]
    async fn sqlite_wal_checkpoint_passive_runs_cleanly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("wal_ckpt.db");
        let url = format!("sqlite://{}?mode=rwc", db_path.display());
        let storage = SqliteStorage::connect(&url, 2).await.expect("connect");

        let account = AccountRecord {
            id: AccountId::new_v7(),
            username: "ckpt_user".into(),
            password_hash: "$argon2id$dummy".into(),
            totp_secret: None,
            disabled: false,
            created_at_ms: 1_700_000_000_000,
        };
        storage.create_account(&account).await.expect("insert");

        let (busy, log_pages, checkpointed_pages) =
            storage.checkpoint_wal_passive().await.expect("checkpoint");
        assert_eq!(busy, 0);
        assert!(log_pages >= 0);
        assert!(checkpointed_pages >= 0);
        assert!(checkpointed_pages <= log_pages);

        assert!(
            storage
                .clone()
                .spawn_wal_checkpoint_loop(0, tokio::sync::watch::channel(false).1)
                .is_none()
        );
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let handle = storage
            .spawn_wal_checkpoint_loop(1, stop_rx)
            .expect("spawned");
        let _ = stop_tx.send(true);
        handle.await.expect("loop shutdown");
    }

    #[tokio::test]
    async fn sqlite_migration_0007_creates_perf_indexes_idempotently() {
        let storage = SqliteStorage::in_memory().await.expect("connect");
        // Re-running migrate must be strictly idempotent.
        storage.migrate().await.expect("remigrate");
        let names: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND name LIKE 'idx_%'",
        )
        .fetch_all(storage.pool())
        .await
        .expect("indexes");
        for expected in [
            "idx_devices_account_revoked",
            "idx_tokens_account_active",
            "idx_tokens_device_revoked",
            "idx_mailbox_device_expires",
            "idx_mailbox_device_retention_seq",
            "idx_kp_device_last_resort",
            "idx_group_commits_group_info",
            "idx_group_join_reqs_group_status_created",
            "idx_blobs_owner_finalized",
            "idx_blobs_expires",
            "idx_push_registrations_account_provider",
            "idx_audit_log_created_id",
        ] {
            assert!(
                names.iter().any(|n| n == expected),
                "missing expected index {expected}; got {names:?}"
            );
        }
    }

    #[tokio::test]
    async fn sqlite_batched_queries_and_audit_tie_breaker_work() {
        let storage = SqliteStorage::in_memory().await.expect("connect");
        storage.ping().await.expect("trait ping");
        let now = 1_700_000_000_000u64;

        let a1 = AccountRecord {
            id: AccountId::new_v7(),
            username: "batch_a".into(),
            password_hash: "h".into(),
            totp_secret: None,
            disabled: false,
            created_at_ms: now,
        };
        let a2 = AccountRecord {
            id: AccountId::new_v7(),
            username: "batch_b".into(),
            password_hash: "h".into(),
            totp_secret: None,
            disabled: false,
            created_at_ms: now + 1,
        };
        storage.create_account(&a1).await.expect("a1");
        storage.create_account(&a2).await.expect("a2");

        let d1 = DeviceRecord {
            id: DeviceId::new_v7(),
            account_id: a1.id,
            label: "d1".into(),
            revoked: false,
            last_seen_ms: now,
            created_at_ms: now,
        };
        let d2 = DeviceRecord {
            id: DeviceId::new_v7(),
            account_id: a1.id,
            label: "d2".into(),
            revoked: true,
            last_seen_ms: now,
            created_at_ms: now + 1,
        };
        let d3 = DeviceRecord {
            id: DeviceId::new_v7(),
            account_id: a2.id,
            label: "d3".into(),
            revoked: false,
            last_seen_ms: now,
            created_at_ms: now + 2,
        };
        for d in [&d1, &d2, &d3] {
            storage.create_device(d).await.expect("device");
        }

        let grouped = storage
            .list_devices_for_accounts(&[a1.id, a2.id])
            .await
            .expect("grouped");
        assert_eq!(grouped.get(&a1.id).map(Vec::len), Some(2));
        assert_eq!(grouped.get(&a2.id).map(Vec::len), Some(1));

        let active = storage
            .list_active_devices_for_accounts(&[a1.id, a2.id])
            .await
            .expect("active");
        assert_eq!(active.len(), 2);
        assert!(active.contains(&d1.id));
        assert!(active.contains(&d3.id));
        assert!(!active.contains(&d2.id));

        // Batched enqueue across multiple devices preserves per-device sequence numbers.
        let outcome = storage
            .enqueue_message(&EnqueueMessage {
                client_msg_id: MessageId::new_v7(),
                conversation_id: ConversationId::new_v7(),
                sender_account: a1.id,
                sender_device: d1.id,
                target_devices: vec![d3.id, d1.id],
                ciphertext: b"ct".to_vec(),
                retention: RetentionKind::Application,
                server_ts_ms: now,
                expires_at_ms: now + 60_000,
            })
            .await
            .expect("enqueue");
        assert!(!outcome.deduplicated);
        assert_eq!(outcome.delivered_to.len(), 2);
        assert_eq!(outcome.delivered_to[0], (d3.id, 1));
        assert_eq!(outcome.delivered_to[1], (d1.id, 1));

        // Batched push registration lookup returns only matching rows.
        storage
            .upsert_push_registration(&PushRegistrationRecord {
                device_id: d1.id,
                account_id: a1.id,
                provider: "webpush".into(),
                endpoint_payload: b"{}".to_vec(),
                updated_at_ms: now,
                created_at_ms: now,
            })
            .await
            .expect("push1");
        storage
            .upsert_push_registration(&PushRegistrationRecord {
                device_id: d3.id,
                account_id: a2.id,
                provider: "unifiedpush".into(),
                endpoint_payload: b"https://example.com".to_vec(),
                updated_at_ms: now,
                created_at_ms: now,
            })
            .await
            .expect("push3");
        let regs = storage
            .list_push_registrations_for_devices(&[d1.id, d2.id, d3.id])
            .await
            .expect("push batch");
        assert_eq!(regs.len(), 2);

        // Audit entries with identical created_at_ms return newest insertion first (rowid DESC).
        let e1 = AuditLogRecord {
            id: MessageId::new_v7(),
            actor_kind: "admin".into(),
            actor_id: "a".into(),
            action: "first".into(),
            target_kind: "t".into(),
            target_id: "1".into(),
            detail_json: "{}".into(),
            prev_hash: "genesis".into(),
            entry_hash: "h1".into(),
            created_at_ms: now,
        };
        let e2 = AuditLogRecord {
            id: MessageId::new_v7(),
            action: "second".into(),
            prev_hash: "h1".into(),
            entry_hash: "h2".into(),
            ..e1.clone()
        };
        storage.append_audit_entry(&e1).await.expect("e1");
        storage.append_audit_entry(&e2).await.expect("e2");
        let listed = storage.list_audit_entries(10, None).await.expect("list");
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].entry_hash, "h2");
        assert_eq!(listed[1].entry_hash, "h1");
        assert_eq!(
            storage.latest_audit_hash().await.expect("latest"),
            Some("h2".into())
        );

        let stats = storage.storage_stats().await.expect("stats");
        assert_eq!(stats.accounts_total, 2);
        assert_eq!(stats.devices_active, 2);
        assert_eq!(stats.mailbox_pending, 2);
        assert_eq!(stats.push_registrations, 2);
        assert_eq!(stats.audit_entries, 2);
    }
}
