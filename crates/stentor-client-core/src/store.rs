//! Synchronous `LocalStore` trait (ADR-0004 compatible with `openmls` and OPFS workers),
//! in-memory implementation for tests, and SQLite implementation for native clients.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use stentor_core::{AccountId, ConversationId, DeviceId, MessageId};

use crate::error::{ClientError, Result};
use crate::outbox::OutboxItem;

/// A stored message in the client's local timeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalMessage {
    /// Client-generated idempotency identifier.
    pub client_msg_id: MessageId,
    /// Conversation identifier.
    pub conversation_id: ConversationId,
    /// Sender account identifier.
    pub sender_account: AccountId,
    /// Sender device identifier.
    pub sender_device: DeviceId,
    /// Assigned server mailbox sequence (0 while pending outbound).
    pub mailbox_seq: u64,
    /// Opaque payload bytes.
    pub payload: Vec<u8>,
    /// Advisory server timestamp (ms).
    pub server_ts_ms: u64,
}

/// Synchronous local persistence contract shared by native SQLite and web OPFS workers.
pub trait LocalStore: Send + Sync {
    /// Read the last acknowledged `mailbox_seq` sync cursor.
    fn get_sync_cursor(&self) -> Result<u64>;

    /// Persist a new `mailbox_seq` sync cursor (monotonic).
    fn set_sync_cursor(&self, seq: u64) -> Result<()>;

    /// Insert a received or sent message idempotently (deduped by `client_msg_id`).
    /// Returns `true` if newly inserted, `false` if duplicate.
    fn put_message(&self, msg: &LocalMessage) -> Result<bool>;

    /// Return all stored messages for `conversation_id` ordered by `(server_ts_ms, client_msg_id)`.
    fn list_messages(&self, conversation_id: ConversationId) -> Result<Vec<LocalMessage>>;

    /// Enqueue an outbound message into the durable outbox.
    fn outbox_enqueue(&self, item: &OutboxItem) -> Result<()>;

    /// List pending outbound messages awaiting server acknowledgment.
    fn outbox_pending(&self) -> Result<Vec<OutboxItem>>;

    /// Mark an outbox item acknowledged/sent and remove it from pending retry queue.
    fn outbox_mark_sent(&self, client_msg_id: MessageId) -> Result<()>;
}

/// In-memory [`LocalStore`] implementation for deterministic unit and integration tests.
#[derive(Debug, Default, Clone)]
pub struct InMemoryLocalStore {
    inner: Arc<Mutex<InMemoryState>>,
}

#[derive(Debug, Default)]
struct InMemoryState {
    cursor: u64,
    messages: HashMap<MessageId, LocalMessage>,
    outbox: BTreeMap<MessageId, OutboxItem>,
}

impl LocalStore for InMemoryLocalStore {
    fn get_sync_cursor(&self) -> Result<u64> {
        let g = self
            .inner
            .lock()
            .map_err(|_| ClientError::Store("lock poisoned".into()))?;
        Ok(g.cursor)
    }

    fn set_sync_cursor(&self, seq: u64) -> Result<()> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| ClientError::Store("lock poisoned".into()))?;
        if seq > g.cursor {
            g.cursor = seq;
        }
        Ok(())
    }

    fn put_message(&self, msg: &LocalMessage) -> Result<bool> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| ClientError::Store("lock poisoned".into()))?;
        if g.messages.contains_key(&msg.client_msg_id) {
            return Ok(false);
        }
        g.messages.insert(msg.client_msg_id, msg.clone());
        Ok(true)
    }

    fn list_messages(&self, conversation_id: ConversationId) -> Result<Vec<LocalMessage>> {
        let g = self
            .inner
            .lock()
            .map_err(|_| ClientError::Store("lock poisoned".into()))?;
        let mut out: Vec<LocalMessage> = g
            .messages
            .values()
            .filter(|m| m.conversation_id == conversation_id)
            .cloned()
            .collect();
        out.sort_by_key(|m| (m.server_ts_ms, m.mailbox_seq, m.client_msg_id));
        Ok(out)
    }

    fn outbox_enqueue(&self, item: &OutboxItem) -> Result<()> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| ClientError::Store("lock poisoned".into()))?;
        g.outbox.insert(item.client_msg_id, item.clone());
        Ok(())
    }

    fn outbox_pending(&self) -> Result<Vec<OutboxItem>> {
        let g = self
            .inner
            .lock()
            .map_err(|_| ClientError::Store("lock poisoned".into()))?;
        Ok(g.outbox.values().cloned().collect())
    }

    fn outbox_mark_sent(&self, client_msg_id: MessageId) -> Result<()> {
        let mut g = self
            .inner
            .lock()
            .map_err(|_| ClientError::Store("lock poisoned".into()))?;
        g.outbox.remove(&client_msg_id);
        Ok(())
    }
}

/// Native SQLite [`LocalStore`] backed by `rusqlite` (Phase 3 migrates this to SQLCipher).
#[cfg(feature = "native")]
pub struct SqliteLocalStore {
    conn: Mutex<rusqlite::Connection>,
}

#[cfg(feature = "native")]
impl SqliteLocalStore {
    /// Open or create a native client local database file.
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self> {
        let conn =
            rusqlite::Connection::open(path).map_err(|e| ClientError::Store(e.to_string()))?;
        let store = Self {
            conn: Mutex::new(conn),
        };
        store.init_schema()?;
        Ok(store)
    }

    /// Open an isolated in-memory native client SQLite database.
    pub fn in_memory() -> Result<Self> {
        let conn = rusqlite::Connection::open_in_memory()
            .map_err(|e| ClientError::Store(e.to_string()))?;
        let store = Self {
            conn: Mutex::new(conn),
        };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ClientError::Store("lock poisoned".into()))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, val INTEGER NOT NULL);
             CREATE TABLE IF NOT EXISTS messages (
                 client_msg_id BLOB PRIMARY KEY,
                 conversation_id BLOB NOT NULL,
                 sender_account BLOB NOT NULL,
                 sender_device BLOB NOT NULL,
                 mailbox_seq INTEGER NOT NULL,
                 payload BLOB NOT NULL,
                 server_ts_ms INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_local_msg_conv ON messages(conversation_id);
             CREATE TABLE IF NOT EXISTS outbox (
                 client_msg_id BLOB PRIMARY KEY,
                 conversation_id BLOB NOT NULL,
                 ciphertext BLOB NOT NULL,
                 attempts INTEGER NOT NULL DEFAULT 0,
                 created_at_ms INTEGER NOT NULL
             );",
        )
        .map_err(|e| ClientError::Store(e.to_string()))?;
        Ok(())
    }
}

#[cfg(feature = "native")]
impl LocalStore for SqliteLocalStore {
    fn get_sync_cursor(&self) -> Result<u64> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ClientError::Store("lock poisoned".into()))?;
        let mut stmt = conn
            .prepare("SELECT val FROM meta WHERE key = 'sync_cursor'")
            .map_err(|e| ClientError::Store(e.to_string()))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| ClientError::Store(e.to_string()))?;
        if let Some(row) = rows.next().map_err(|e| ClientError::Store(e.to_string()))? {
            let v: i64 = row.get(0).map_err(|e| ClientError::Store(e.to_string()))?;
            Ok(u64::try_from(v).unwrap_or(0))
        } else {
            Ok(0)
        }
    }

    fn set_sync_cursor(&self, seq: u64) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ClientError::Store("lock poisoned".into()))?;
        let val = i64::try_from(seq).unwrap_or(i64::MAX);
        conn.execute(
            "INSERT INTO meta (key, val) VALUES ('sync_cursor', ?1)
             ON CONFLICT(key) DO UPDATE SET val = MAX(val, excluded.val)",
            [val],
        )
        .map_err(|e| ClientError::Store(e.to_string()))?;
        Ok(())
    }

    fn put_message(&self, msg: &LocalMessage) -> Result<bool> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ClientError::Store("lock poisoned".into()))?;
        let changed = conn
            .execute(
                "INSERT OR IGNORE INTO messages (
                    client_msg_id, conversation_id, sender_account, sender_device,
                    mailbox_seq, payload, server_ts_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                rusqlite::params![
                    msg.client_msg_id.as_bytes().as_slice(),
                    msg.conversation_id.as_bytes().as_slice(),
                    msg.sender_account.as_bytes().as_slice(),
                    msg.sender_device.as_bytes().as_slice(),
                    i64::try_from(msg.mailbox_seq).unwrap_or(i64::MAX),
                    msg.payload.as_slice(),
                    i64::try_from(msg.server_ts_ms).unwrap_or(i64::MAX),
                ],
            )
            .map_err(|e| ClientError::Store(e.to_string()))?;
        Ok(changed > 0)
    }

    fn list_messages(&self, conversation_id: ConversationId) -> Result<Vec<LocalMessage>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ClientError::Store("lock poisoned".into()))?;
        let mut stmt = conn
            .prepare(
                "SELECT client_msg_id, conversation_id, sender_account, sender_device,
                        mailbox_seq, payload, server_ts_ms
                 FROM messages
                 WHERE conversation_id = ?1
                 ORDER BY server_ts_ms ASC, mailbox_seq ASC, client_msg_id ASC",
            )
            .map_err(|e| ClientError::Store(e.to_string()))?;
        let rows = stmt
            .query_map([conversation_id.as_bytes().as_slice()], |row| {
                let mid: Vec<u8> = row.get(0)?;
                let cid: Vec<u8> = row.get(1)?;
                let sa: Vec<u8> = row.get(2)?;
                let sd: Vec<u8> = row.get(3)?;
                let seq: i64 = row.get(4)?;
                let payload: Vec<u8> = row.get(5)?;
                let ts: i64 = row.get(6)?;
                Ok((mid, cid, sa, sd, seq, payload, ts))
            })
            .map_err(|e| ClientError::Store(e.to_string()))?;

        let mut out = Vec::new();
        for item in rows {
            let (mid, cid, sa, sd, seq, payload, ts) =
                item.map_err(|e| ClientError::Store(e.to_string()))?;
            out.push(LocalMessage {
                client_msg_id: MessageId::try_from_slice(&mid)?,
                conversation_id: ConversationId::try_from_slice(&cid)?,
                sender_account: AccountId::try_from_slice(&sa)?,
                sender_device: DeviceId::try_from_slice(&sd)?,
                mailbox_seq: u64::try_from(seq).unwrap_or(0),
                payload,
                server_ts_ms: u64::try_from(ts).unwrap_or(0),
            });
        }
        Ok(out)
    }

    fn outbox_enqueue(&self, item: &OutboxItem) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ClientError::Store("lock poisoned".into()))?;
        conn.execute(
            "INSERT OR REPLACE INTO outbox (
                client_msg_id, conversation_id, ciphertext, attempts, created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                item.client_msg_id.as_bytes().as_slice(),
                item.conversation_id.as_bytes().as_slice(),
                item.ciphertext.as_slice(),
                i64::from(item.attempts),
                i64::try_from(item.created_at_ms).unwrap_or(i64::MAX),
            ],
        )
        .map_err(|e| ClientError::Store(e.to_string()))?;
        Ok(())
    }

    fn outbox_pending(&self) -> Result<Vec<OutboxItem>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ClientError::Store("lock poisoned".into()))?;
        let mut stmt = conn
            .prepare(
                "SELECT client_msg_id, conversation_id, ciphertext, attempts, created_at_ms
                 FROM outbox ORDER BY created_at_ms ASC, client_msg_id ASC",
            )
            .map_err(|e| ClientError::Store(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                let mid: Vec<u8> = row.get(0)?;
                let cid: Vec<u8> = row.get(1)?;
                let ct: Vec<u8> = row.get(2)?;
                let attempts: i64 = row.get(3)?;
                let ts: i64 = row.get(4)?;
                Ok((mid, cid, ct, attempts, ts))
            })
            .map_err(|e| ClientError::Store(e.to_string()))?;

        let mut out = Vec::new();
        for row in rows {
            let (mid, cid, ct, attempts, ts) =
                row.map_err(|e| ClientError::Store(e.to_string()))?;
            out.push(OutboxItem {
                client_msg_id: MessageId::try_from_slice(&mid)?,
                conversation_id: ConversationId::try_from_slice(&cid)?,
                ciphertext: ct,
                attempts: u32::try_from(attempts).unwrap_or(0),
                created_at_ms: u64::try_from(ts).unwrap_or(0),
                state: crate::outbox::OutboxState::Pending,
            });
        }
        Ok(out)
    }

    fn outbox_mark_sent(&self, client_msg_id: MessageId) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ClientError::Store("lock poisoned".into()))?;
        conn.execute(
            "DELETE FROM outbox WHERE client_msg_id = ?1",
            [client_msg_id.as_bytes().as_slice()],
        )
        .map_err(|e| ClientError::Store(e.to_string()))?;
        Ok(())
    }
}

#[cfg(all(test, feature = "native"))]
mod tests {
    use super::*;

    #[test]
    fn sqlite_local_store_dedupes_and_persists_cursor() {
        let store = SqliteLocalStore::in_memory().expect("open");
        assert_eq!(store.get_sync_cursor().expect("cursor"), 0);
        store.set_sync_cursor(5).expect("set 5");
        store.set_sync_cursor(2).expect("monotonic");
        assert_eq!(store.get_sync_cursor().expect("cursor"), 5);

        let conv = ConversationId::new_v7();
        let msg = LocalMessage {
            client_msg_id: MessageId::new_v7(),
            conversation_id: conv,
            sender_account: AccountId::new_v7(),
            sender_device: DeviceId::new_v7(),
            mailbox_seq: 1,
            payload: b"hello".to_vec(),
            server_ts_ms: 100,
        };
        assert!(store.put_message(&msg).expect("first"));
        assert!(!store.put_message(&msg).expect("dup"));
        assert_eq!(store.list_messages(conv).expect("list").len(), 1);
    }
}
