//! Rich messaging causal conflict-resolution engine and safe codecs via UniFFI.

use std::sync::{Arc, Mutex};

use stentor_client_core::{
    DEFAULT_EDIT_WINDOW_MS, GROUP_RECEIPT_CAP, ReceiptEntry, RichEnvelope, RichTimelineEngine,
    build_message_info, extract_mentions, extract_plain_text, parse_safe_markdown,
    validate_preview_url,
};

use crate::error::StentorFfiError;

/// Return the default sender edit window in milliseconds (`900_000` / 15 minutes).
#[uniffi::export]
pub fn default_edit_window_ms() -> u64 {
    DEFAULT_EDIT_WINDOW_MS
}

/// Return the group member threshold (`64`) above which per-account receipts are disabled.
#[uniffi::export]
pub fn group_receipt_cap() -> u32 {
    GROUP_RECEIPT_CAP as u32
}

/// Parse a safe markdown subset into a JSON array of `MarkdownNode`s (no raw HTML pass-through).
#[uniffi::export]
pub fn parse_safe_markdown_json(input: String) -> Result<String, StentorFfiError> {
    let nodes = parse_safe_markdown(&input);
    serde_json::to_string(&nodes).map_err(|e| StentorFfiError::Codec(e.to_string()))
}

/// Extract unique `@handle` mentions from a markdown message body.
#[uniffi::export]
pub fn extract_mentions_from_markdown(input: String) -> Vec<String> {
    let nodes = parse_safe_markdown(&input);
    extract_mentions(&nodes)
}

/// Flatten safe markdown input into plain text suitable for local search indexing or notifications.
#[uniffi::export]
pub fn extract_plain_text_from_markdown(input: String) -> String {
    let nodes = parse_safe_markdown(&input);
    extract_plain_text(&nodes)
}

/// Validate a link-preview URL against SSRF rules and return JSON-encoded `ValidatedUrl`.
#[uniffi::export]
pub fn validate_preview_url_json(raw_url: String) -> Result<String, StentorFfiError> {
    let validated =
        validate_preview_url(&raw_url).map_err(|e| StentorFfiError::UrlRejected(e.to_string()))?;
    serde_json::to_string(&validated).map_err(|e| StentorFfiError::Codec(e.to_string()))
}

/// Build JSON-encoded `MessageInfo` enforcing `GROUP_RECEIPT_CAP`.
#[uniffi::export]
pub fn build_message_info_json(
    msg_id: String,
    member_count: u32,
    receipts_json: String,
) -> Result<String, StentorFfiError> {
    let receipts: Vec<ReceiptEntry> =
        serde_json::from_str(&receipts_json).map_err(|e| StentorFfiError::Codec(e.to_string()))?;
    let info = build_message_info(&msg_id, member_count as usize, receipts);
    serde_json::to_string(&info).map_err(|e| StentorFfiError::Codec(e.to_string()))
}

/// Thread-safe causal conflict-resolution engine wrapping [`RichTimelineEngine`].
#[derive(uniffi::Object)]
pub struct FfiRichTimelineEngine {
    inner: Mutex<RichTimelineEngine>,
}

#[uniffi::export]
impl FfiRichTimelineEngine {
    /// Construct a new timeline engine (`edit_window_ms = 0` uses the 15-minute default).
    #[uniffi::constructor]
    pub fn new(edit_window_ms: u64) -> Arc<Self> {
        let effective = if edit_window_ms == 0 {
            DEFAULT_EDIT_WINDOW_MS
        } else {
            edit_window_ms
        };
        Arc::new(Self {
            inner: Mutex::new(RichTimelineEngine::new(effective)),
        })
    }

    /// Authorize an account as a group admin permitted to issue `delete_for_everyone` tombstones.
    pub fn add_group_admin(&self, account_id: String) -> Result<(), StentorFfiError> {
        let mut guard = self.lock()?;
        guard.add_group_admin(account_id);
        Ok(())
    }

    /// Revoke group-admin tombstone authorization for an account.
    pub fn remove_group_admin(&self, account_id: String) -> Result<(), StentorFfiError> {
        let mut guard = self.lock()?;
        guard.remove_group_admin(&account_id);
        Ok(())
    }

    /// Apply a JSON-encoded `RichEnvelope` and return the JSON-encoded `ApplyOutcome`.
    pub fn apply_envelope_json(&self, envelope_json: String) -> Result<String, StentorFfiError> {
        let env: RichEnvelope = serde_json::from_str(&envelope_json)
            .map_err(|e| StentorFfiError::Codec(e.to_string()))?;
        let mut guard = self.lock()?;
        let outcome = guard.apply_envelope(env);
        serde_json::to_string(&outcome).map_err(|e| StentorFfiError::Codec(e.to_string()))
    }

    /// Apply a forwarded copy of `source_msg_id` if it has not been tombstoned.
    pub fn apply_forward_json(
        &self,
        source_msg_id: String,
        envelope_json: String,
    ) -> Result<String, StentorFfiError> {
        let env: RichEnvelope = serde_json::from_str(&envelope_json)
            .map_err(|e| StentorFfiError::Codec(e.to_string()))?;
        let mut guard = self.lock()?;
        let outcome = guard.apply_forward(&source_msg_id, env);
        serde_json::to_string(&outcome).map_err(|e| StentorFfiError::Codec(e.to_string()))
    }

    /// Hide `msg_id` strictly on this local client (`delete_for_me`).
    pub fn delete_for_me(&self, msg_id: String) -> Result<(), StentorFfiError> {
        let mut guard = self.lock()?;
        guard.delete_for_me(msg_id);
        Ok(())
    }

    /// Return `true` if `msg_id` has been permanently tombstoned.
    pub fn is_tombstoned(&self, msg_id: String) -> Result<bool, StentorFfiError> {
        let guard = self.lock()?;
        Ok(guard.is_tombstoned(&msg_id))
    }

    /// Prune disappearing messages expired at or before `now_ms`, returning a JSON array of IDs.
    pub fn prune_expired_json(&self, now_ms: u64) -> Result<String, StentorFfiError> {
        let mut guard = self.lock()?;
        let pruned = guard.prune_expired(now_ms);
        serde_json::to_string(&pruned).map_err(|e| StentorFfiError::Codec(e.to_string()))
    }

    /// Return the resolved timeline for `conversation_id` at `now_ms` as JSON.
    pub fn timeline_json(
        &self,
        conversation_id: String,
        now_ms: u64,
    ) -> Result<String, StentorFfiError> {
        let guard = self.lock()?;
        let resolved = guard.resolved_timeline(&conversation_id, now_ms);
        serde_json::to_string(&resolved).map_err(|e| StentorFfiError::Codec(e.to_string()))
    }

    /// Export merged account-data sync state as JSON.
    pub fn account_data_json(&self) -> Result<String, StentorFfiError> {
        let guard = self.lock()?;
        serde_json::to_string(&guard.account_data)
            .map_err(|e| StentorFfiError::Codec(e.to_string()))
    }

    /// Return active non-expired stories at `now_ms` as JSON.
    pub fn active_stories_json(&self, now_ms: u64) -> Result<String, StentorFfiError> {
        let guard = self.lock()?;
        let stories = guard.stories.active_stories(now_ms);
        serde_json::to_string(&stories).map_err(|e| StentorFfiError::Codec(e.to_string()))
    }

    /// Return the current local reference count for an encrypted media `blob_id`.
    pub fn media_ref_count(&self, blob_id: String) -> Result<u64, StentorFfiError> {
        let guard = self.lock()?;
        Ok(guard.media_refs.count(&blob_id))
    }
}

impl FfiRichTimelineEngine {
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, RichTimelineEngine>, StentorFfiError> {
        self.inner
            .lock()
            .map_err(|_| StentorFfiError::InternalState("rich timeline mutex poisoned".into()))
    }
}
