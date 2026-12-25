//! `wasm-bindgen` bindings exposing Stentor wire framing and conversation ID
//! helpers to `@stentor/web` (executed inside a Dedicated Web Worker per ADR-0004).

#![forbid(unsafe_code)]

use stentor_client_core::{
    CallLinkPolicy, ChannelRole, CommunityRole, DEFAULT_EDIT_WINDOW_MS, GROUP_RECEIPT_CAP,
    LocalSearchIndex, PrivacySettings, ReceiptEntry, RichEnvelope, RichTimelineEngine,
    SearchDocument, build_message_info, effective_last_seen_ms as core_effective_last_seen_ms,
    parse_safe_markdown, should_share_last_seen as core_should_share_last_seen,
    validate_channel_handle as core_validate_channel_handle,
    validate_preview_url as core_validate_preview_url,
};
use stentor_core::{AccountId, ConversationId, MessageId};
use stentor_crypto::sframe::SframeSession;
use stentor_crypto::token::{
    hash_opaque_token as core_hash_opaque_token, verify_opaque_token as core_verify_opaque_token,
};
use stentor_proto::{
    DEFAULT_MAX_FRAME_BYTES, Hello, SendRequest, decode_envelope, encode_envelope, envelope,
    make_envelope, send_request::Target,
};
use wasm_bindgen::prelude::*;

fn to_js_err(e: &dyn core::fmt::Display) -> JsValue {
    JsValue::from_str(&e.to_string())
}

fn to_json_js<T: serde::Serialize>(val: &T) -> Result<String, JsValue> {
    serde_json::to_string(val).map_err(|e| to_js_err(&e))
}

fn from_json_js<T: for<'de> serde::Deserialize<'de>>(raw: &str) -> Result<T, JsValue> {
    serde_json::from_str(raw).map_err(|e| to_js_err(&e))
}

/// Return the Stentor wire protocol version implemented by this WASM module.
#[wasm_bindgen]
#[must_use]
pub fn protocol_version() -> u32 {
    stentor_proto::PROTOCOL_VERSION
}

/// Generate a new time-ordered UUIDv7 string.
#[wasm_bindgen]
#[must_use]
pub fn new_uuid_v7() -> String {
    MessageId::new_v7().to_string()
}

/// Derive the symmetric 1:1 direct conversation UUID for two account UUID strings.
#[wasm_bindgen]
pub fn direct_conversation_id(account_a: &str, account_b: &str) -> Result<String, JsValue> {
    let a = AccountId::parse_str(account_a).map_err(|e| to_js_err(&e))?;
    let b = AccountId::parse_str(account_b).map_err(|e| to_js_err(&e))?;
    Ok(ConversationId::direct(a, b).to_string())
}

/// Encode a `Hello` protobuf handshake envelope.
#[wasm_bindgen]
pub fn encode_hello(client_version: &str) -> Result<Vec<u8>, JsValue> {
    let env = make_envelope(
        MessageId::new_v7().to_vec(),
        envelope::Body::Hello(Hello {
            client_version: client_version.to_string(),
            capabilities: vec!["opaque-v1".into()],
        }),
    );
    encode_envelope(&env, DEFAULT_MAX_FRAME_BYTES)
        .map(|b| b.to_vec())
        .map_err(|e| to_js_err(&e))
}

/// Encode a group/conversation-addressed `SendRequest` protobuf envelope.
#[wasm_bindgen]
pub fn encode_send_opaque(
    client_msg_id: &str,
    conversation_id: &str,
    opaque_payload: &[u8],
) -> Result<Vec<u8>, JsValue> {
    let msg_id = MessageId::parse_str(client_msg_id).map_err(|e| to_js_err(&e))?;
    let conv_id = ConversationId::parse_str(conversation_id).map_err(|e| to_js_err(&e))?;
    let env = make_envelope(
        msg_id.to_vec(),
        envelope::Body::Send(SendRequest {
            client_msg_id: msg_id.to_vec().into(),
            conversation_id: conv_id.to_vec().into(),
            target: Some(Target::GroupId(conv_id.to_vec().into())),
            ciphertext: opaque_payload.to_vec().into(),
            lane: stentor_proto::Lane::Reliable as i32,
            retention: stentor_proto::RetentionClass::Application as i32,
            ttl_seconds: 0,
        }),
    );
    encode_envelope(&env, DEFAULT_MAX_FRAME_BYTES)
        .map(|b| b.to_vec())
        .map_err(|e| to_js_err(&e))
}

/// Decode a binary protobuf frame and return a JSON summary tag for the JS SDK wrapper.
#[wasm_bindgen]
pub fn decode_envelope_kind(raw: &[u8]) -> Result<String, JsValue> {
    let env = decode_envelope(raw, DEFAULT_MAX_FRAME_BYTES).map_err(|e| to_js_err(&e))?;
    let kind = match env.body {
        Some(envelope::Body::Ready(_)) => "ready",
        Some(envelope::Body::SendResp(_)) => "send_resp",
        Some(envelope::Body::Deliver(_)) => "deliver",
        Some(envelope::Body::SyncBatch(_)) => "sync_batch",
        Some(envelope::Body::Receipt(_)) => "receipt",
        Some(envelope::Body::Ephemeral(_)) => "ephemeral",
        Some(envelope::Body::Ping(_)) => "ping",
        Some(envelope::Body::Pong(_)) => "pong",
        Some(envelope::Body::Error(_)) => "error",
        _ => "other",
    };
    Ok(kind.to_string())
}

fn js_timestamp_ms(now_ms: f64) -> u64 {
    if !now_ms.is_finite() || now_ms <= 0.0 {
        0
    } else if now_ms >= u64::MAX as f64 {
        u64::MAX
    } else {
        now_ms as u64
    }
}

/// Stateful RFC 9605 SFrame encryption/decryption handle for WebRTC Encoded Transforms.
///
/// Backed by `stentor_crypto::sframe::SframeSession` (`sframe = "=2.1.1"`, pure-Rust
/// `rust-crypto` backend). Holds at most two epochs (`current` and `epoch - 1` during
/// the bounded grace window), validates replay counters before recording, and zeroizes
/// retired keys on expiry, removal, or explicit [`Self::zeroize`].
#[wasm_bindgen]
pub struct SframeContext {
    inner: SframeSession,
}

#[wasm_bindgen]
impl SframeContext {
    /// Construct a new SFrame session for `sender_id` at `epoch` from a 32-byte MLS exporter secret.
    #[wasm_bindgen(constructor)]
    pub fn new(
        sender_id: u64,
        epoch: u64,
        exporter_secret: &[u8],
        grace_ms: u64,
    ) -> Result<SframeContext, JsValue> {
        let inner = SframeSession::new(sender_id, epoch, exporter_secret, grace_ms)
            .map_err(|e| to_js_err(&e))?;
        Ok(Self { inner })
    }

    /// Return the currently active MLS epoch.
    #[must_use]
    pub fn current_epoch(&self) -> u64 {
        self.inner.current_epoch()
    }

    /// Register a remote sender ID so decryption keys are derived for it across epochs.
    pub fn register_remote_sender(&mut self, sender_id: u64) -> Result<(), JsValue> {
        self.inner
            .register_remote_sender(sender_id)
            .map_err(|e| to_js_err(&e))
    }

    /// Rotate to `new_epoch` with a fresh 32-byte MLS exporter secret.
    pub fn rotate_epoch(
        &mut self,
        new_epoch: u64,
        exporter_secret: &[u8],
        now_ms: f64,
    ) -> Result<(), JsValue> {
        self.inner
            .rotate_epoch(new_epoch, exporter_secret, js_timestamp_ms(now_ms))
            .map_err(|e| to_js_err(&e))
    }

    /// Immediately evict `removed_sender_id` from all retained epochs and rekey to `new_epoch`.
    pub fn remove_sender_and_rekey(
        &mut self,
        removed_sender_id: u64,
        new_epoch: u64,
        exporter_secret: &[u8],
        now_ms: f64,
    ) -> Result<(), JsValue> {
        self.inner
            .remove_sender_and_rekey(
                removed_sender_id,
                new_epoch,
                exporter_secret,
                js_timestamp_ms(now_ms),
            )
            .map_err(|e| to_js_err(&e))
    }

    /// Encrypt a plaintext media frame into an RFC 9605 SFrame ciphertext.
    pub fn encrypt_frame(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, JsValue> {
        self.inner
            .encrypt_frame(plaintext)
            .map_err(|e| to_js_err(&e))
    }

    /// Decrypt and replay-validate an RFC 9605 SFrame ciphertext at timestamp `now_ms`.
    pub fn decrypt_frame(&mut self, ciphertext: &[u8], now_ms: f64) -> Result<Vec<u8>, JsValue> {
        self.inner
            .decrypt_frame(ciphertext, js_timestamp_ms(now_ms))
            .map_err(|e| to_js_err(&e))
    }

    /// Evict and zeroize any grace-window keys expired before `now_ms`.
    pub fn evict_expired(&mut self, now_ms: f64) -> usize {
        self.inner.evict_expired_keys(js_timestamp_ms(now_ms))
    }

    /// Zeroize and drop all key material held by this context.
    pub fn zeroize(&mut self) {
        self.inner.zeroize();
    }
}

/// Return the group member threshold (`64`) above which per-account receipts are disabled.
#[wasm_bindgen]
#[must_use]
pub fn group_receipt_cap() -> usize {
    GROUP_RECEIPT_CAP
}

/// Return the default sender edit window in milliseconds (`900000` / 15 minutes).
#[wasm_bindgen]
#[must_use]
pub fn default_edit_window_ms() -> f64 {
    DEFAULT_EDIT_WINDOW_MS as f64
}

/// Parse a safe markdown subset into a JSON array of [`stentor_client_core::MarkdownNode`]s.
///
/// Raw HTML is never interpreted or passed through as markup.
#[wasm_bindgen]
pub fn parse_safe_markdown_json(input: &str) -> Result<String, JsValue> {
    to_json_js(&parse_safe_markdown(input))
}

/// Validate a link-preview URL against SSRF rules and return a JSON [`stentor_client_core::ValidatedUrl`].
#[wasm_bindgen]
pub fn validate_preview_url(raw_url: &str) -> Result<String, JsValue> {
    let validated = core_validate_preview_url(raw_url).map_err(|e| to_js_err(&e))?;
    to_json_js(&validated)
}

/// Evaluate whether `last_seen_ms` may be shared according to JSON-encoded [`PrivacySettings`].
#[wasm_bindgen]
pub fn should_share_last_seen(settings_json: &str, is_contact: bool) -> Result<bool, JsValue> {
    let settings: PrivacySettings = from_json_js(settings_json)?;
    Ok(core_should_share_last_seen(&settings, is_contact))
}

/// Compute the effective `last_seen_ms` (`0` when hidden) according to JSON-encoded [`PrivacySettings`].
#[wasm_bindgen]
pub fn effective_last_seen_ms(
    settings_json: &str,
    is_contact: bool,
    actual_last_seen_ms: f64,
) -> Result<f64, JsValue> {
    let settings: PrivacySettings = from_json_js(settings_json)?;
    let effective =
        core_effective_last_seen_ms(&settings, is_contact, js_timestamp_ms(actual_last_seen_ms));
    Ok(effective as f64)
}

/// Build a JSON-encoded [`stentor_client_core::MessageInfo`] enforcing `GROUP_RECEIPT_CAP`.
#[wasm_bindgen]
pub fn build_message_info_json(
    msg_id: &str,
    member_count: usize,
    receipts_json: &str,
) -> Result<String, JsValue> {
    let receipts: Vec<ReceiptEntry> = from_json_js(receipts_json)?;
    to_json_js(&build_message_info(msg_id, member_count, receipts))
}

/// Stateful causal conflict resolution engine exposed to `@stentor/web`.
#[wasm_bindgen]
pub struct WasmRichTimelineEngine {
    inner: RichTimelineEngine,
}

#[wasm_bindgen]
impl WasmRichTimelineEngine {
    /// Construct a new timeline engine with `edit_window_ms` (0 uses the 15-minute default).
    #[wasm_bindgen(constructor)]
    #[must_use]
    pub fn new(edit_window_ms: f64) -> Self {
        let window = js_timestamp_ms(edit_window_ms);
        let effective = if window == 0 {
            DEFAULT_EDIT_WINDOW_MS
        } else {
            window
        };
        Self {
            inner: RichTimelineEngine::new(effective),
        }
    }

    /// Authorize an account as a group admin permitted to issue `delete_for_everyone` tombstones.
    pub fn add_group_admin(&mut self, account_id: &str) {
        self.inner.add_group_admin(account_id);
    }

    /// Apply a JSON-encoded [`RichEnvelope`] and return the JSON-encoded outcome.
    pub fn apply_envelope_json(&mut self, envelope_json: &str) -> Result<String, JsValue> {
        let env: RichEnvelope = from_json_js(envelope_json)?;
        to_json_js(&self.inner.apply_envelope(env))
    }

    /// Apply a forwarded copy of `source_msg_id` if not tombstoned.
    pub fn apply_forward_json(
        &mut self,
        source_msg_id: &str,
        envelope_json: &str,
    ) -> Result<String, JsValue> {
        let env: RichEnvelope = from_json_js(envelope_json)?;
        to_json_js(&self.inner.apply_forward(source_msg_id, env))
    }

    /// Hide `msg_id` locally (`delete_for_me`).
    pub fn delete_for_me(&mut self, msg_id: &str) {
        self.inner.delete_for_me(msg_id);
    }

    /// Return `true` if `msg_id` has been permanently tombstoned.
    #[must_use]
    pub fn is_tombstoned(&self, msg_id: &str) -> bool {
        self.inner.is_tombstoned(msg_id)
    }

    /// Prune disappearing messages expired at or before `now_ms`, returning JSON array of IDs.
    pub fn prune_expired(&mut self, now_ms: f64) -> Result<String, JsValue> {
        to_json_js(&self.inner.prune_expired(js_timestamp_ms(now_ms)))
    }

    /// Return the resolved timeline for `conversation_id` at `now_ms` as JSON.
    pub fn timeline_json(&self, conversation_id: &str, now_ms: f64) -> Result<String, JsValue> {
        to_json_js(
            &self
                .inner
                .resolved_timeline(conversation_id, js_timestamp_ms(now_ms)),
        )
    }

    /// Export merged account-data sync state as JSON.
    pub fn account_data_json(&self) -> Result<String, JsValue> {
        to_json_js(&self.inner.account_data)
    }

    /// Return active non-expired stories at `now_ms` as JSON.
    pub fn active_stories_json(&self, now_ms: f64) -> Result<String, JsValue> {
        to_json_js(&self.inner.stories.active_stories(js_timestamp_ms(now_ms)))
    }
}

/// Stateful client-only full-text search index exposed to `@stentor/web`.
#[wasm_bindgen]
pub struct WasmLocalSearchIndex {
    inner: LocalSearchIndex,
}

#[wasm_bindgen]
impl WasmLocalSearchIndex {
    /// Construct a new empty local search index.
    #[wasm_bindgen(constructor)]
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: LocalSearchIndex::new(),
        }
    }

    /// Insert or update a JSON-encoded [`SearchDocument`].
    pub fn upsert_json(&mut self, doc_json: &str) -> Result<(), JsValue> {
        let doc: SearchDocument = from_json_js(doc_json)?;
        self.inner.upsert(doc);
        Ok(())
    }

    /// Remove a message from the index (on edit/tombstone/expiry).
    pub fn remove(&mut self, msg_id: &str) -> bool {
        self.inner.remove(msg_id)
    }

    /// Clear all indexed documents for `conversation_id`.
    pub fn clear_conversation(&mut self, conversation_id: &str) -> usize {
        self.inner.clear_conversation(conversation_id)
    }

    /// Execute a local search query returning a JSON array of [`stentor_client_core::SearchHit`].
    pub fn query_json(
        &self,
        query_text: &str,
        conversation_filter: Option<String>,
        limit: usize,
    ) -> Result<String, JsValue> {
        let hits = self
            .inner
            .query(query_text, conversation_filter.as_deref(), limit);
        to_json_js(&hits)
    }

    /// Return total indexed document count.
    #[must_use]
    pub fn doc_count(&self) -> usize {
        self.inner.doc_count()
    }

    /// Export index snapshot JSON for encrypted local persistence.
    pub fn export_snapshot_json(&self) -> Result<String, JsValue> {
        self.inner.export_snapshot_json().map_err(|e| to_js_err(&e))
    }

    /// Replace index contents from a previously decrypted snapshot JSON.
    pub fn import_snapshot_json(&mut self, snapshot_json: &str) -> Result<(), JsValue> {
        self.inner =
            LocalSearchIndex::import_snapshot_json(snapshot_json).map_err(|e| to_js_err(&e))?;
        Ok(())
    }
}

impl Default for WasmLocalSearchIndex {
    fn default() -> Self {
        Self::new()
    }
}

/// Validate a broadcast channel handle slug (3–32 lowercase ASCII chars).
#[wasm_bindgen]
pub fn validate_channel_handle(raw: &str) -> Result<String, JsValue> {
    core_validate_channel_handle(raw).map_err(|e| to_js_err(&e))
}

/// Return `true` when the given JSON role string (`"owner" | "admin" | "subscriber"`) may publish.
#[wasm_bindgen]
#[must_use]
pub fn channel_role_can_publish(role_json: &str) -> bool {
    serde_json::from_str::<ChannelRole>(role_json)
        .map(ChannelRole::can_publish)
        .unwrap_or(false)
}

/// Evaluate whether `actor_role_json` may change `target_role_json` to `new_role_json` in a community.
#[wasm_bindgen]
#[must_use]
pub fn community_can_assign_role(
    actor_role_json: &str,
    target_role_json: &str,
    new_role_json: &str,
) -> bool {
    let Ok(actor) = serde_json::from_str::<CommunityRole>(actor_role_json) else {
        return false;
    };
    let Ok(target) = serde_json::from_str::<CommunityRole>(target_role_json) else {
        return false;
    };
    let Ok(next) = serde_json::from_str::<CommunityRole>(new_role_json) else {
        return false;
    };
    if !actor.can_manage_roles() || next == CommunityRole::Owner || target == CommunityRole::Owner {
        return false;
    }
    if actor != CommunityRole::Owner
        && (target.rank() >= actor.rank() || next.rank() >= actor.rank())
    {
        return false;
    }
    true
}

/// Return `true` if a community role (`"owner" | "admin" | "moderator" | "member"`) may manage rooms.
#[wasm_bindgen]
#[must_use]
pub fn community_role_can_manage_rooms(role_json: &str) -> bool {
    serde_json::from_str::<CommunityRole>(role_json)
        .map(CommunityRole::can_manage_rooms)
        .unwrap_or(false)
}

/// Compute the SHA-256 hex digest of an opaque call link token for storage at rest.
#[wasm_bindgen]
#[must_use]
pub fn hash_call_link_token(raw_token: &str) -> String {
    core_hash_opaque_token(raw_token)
}

/// Verify a presented call link token against a stored SHA-256 hex digest in constant time.
#[wasm_bindgen]
#[must_use]
pub fn verify_call_link_token(raw_token: &str, stored_hash_hex: &str) -> bool {
    core_verify_opaque_token(raw_token, stored_hash_hex)
}

/// Validate a JSON-encoded [`CallLinkPolicy`] against bounds enforced by `stentor-client-core`.
#[wasm_bindgen]
pub fn validate_call_link_policy_json(policy_json: &str) -> Result<(), JsValue> {
    let policy: CallLinkPolicy = from_json_js(policy_json)?;
    policy.validate().map_err(|e| to_js_err(&e))
}
