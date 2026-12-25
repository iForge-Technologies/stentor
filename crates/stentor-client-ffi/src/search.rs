//! Local encrypted-snapshot full-text search index exposed via UniFFI.

use std::sync::{Arc, Mutex};

use stentor_client_core::{LocalSearchIndex, SearchDocument};

use crate::error::StentorFfiError;

/// Thread-safe client-only full-text search index wrapping [`LocalSearchIndex`].
#[derive(uniffi::Object)]
pub struct FfiLocalSearchIndex {
    inner: Mutex<LocalSearchIndex>,
}

#[uniffi::export]
impl FfiLocalSearchIndex {
    /// Construct a new empty local search index.
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(LocalSearchIndex::new()),
        })
    }

    /// Insert or replace a JSON-encoded `SearchDocument`.
    pub fn upsert_json(&self, doc_json: String) -> Result<(), StentorFfiError> {
        let doc: SearchDocument =
            serde_json::from_str(&doc_json).map_err(|e| StentorFfiError::Codec(e.to_string()))?;
        let mut guard = self.lock()?;
        guard.upsert(doc);
        Ok(())
    }

    /// Remove a message from the index (on edit, tombstone, `delete_for_me`, or TTL expiry).
    pub fn remove(&self, msg_id: String) -> Result<bool, StentorFfiError> {
        let mut guard = self.lock()?;
        Ok(guard.remove(&msg_id))
    }

    /// Clear all indexed documents belonging to `conversation_id`.
    pub fn clear_conversation(&self, conversation_id: String) -> Result<u32, StentorFfiError> {
        let mut guard = self.lock()?;
        Ok(guard.clear_conversation(&conversation_id) as u32)
    }

    /// Query the local index and return a JSON array of ranked `SearchHit` records.
    pub fn query_json(
        &self,
        query_text: String,
        conversation_filter: Option<String>,
        limit: u32,
    ) -> Result<String, StentorFfiError> {
        let guard = self.lock()?;
        let hits = guard.query(&query_text, conversation_filter.as_deref(), limit as usize);
        serde_json::to_string(&hits).map_err(|e| StentorFfiError::Codec(e.to_string()))
    }

    /// Return the total count of indexed documents.
    pub fn doc_count(&self) -> Result<u32, StentorFfiError> {
        let guard = self.lock()?;
        Ok(guard.doc_count() as u32)
    }

    /// Export index documents as JSON so callers can encrypt them at rest.
    pub fn export_snapshot_json(&self) -> Result<String, StentorFfiError> {
        let guard = self.lock()?;
        guard
            .export_snapshot_json()
            .map_err(|e| StentorFfiError::Codec(e.to_string()))
    }

    /// Replace index contents from a previously decrypted JSON snapshot.
    pub fn import_snapshot_json(&self, snapshot_json: String) -> Result<(), StentorFfiError> {
        let restored = LocalSearchIndex::import_snapshot_json(&snapshot_json)
            .map_err(|e| StentorFfiError::Codec(e.to_string()))?;
        let mut guard = self.lock()?;
        *guard = restored;
        Ok(())
    }
}

impl FfiLocalSearchIndex {
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, LocalSearchIndex>, StentorFfiError> {
        self.inner
            .lock()
            .map_err(|_| StentorFfiError::InternalState("search index mutex poisoned".into()))
    }
}
