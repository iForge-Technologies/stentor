//! Metadata-only Plugin API and webhook event contracts (Phase 11).
//!
//! **Blind-server plugin invariant:** plugins and outbound webhooks MUST receive
//! strictly metadata events (opaque IDs, event kinds, timestamps, aggregate counts,
//! machine-readable reason codes) — NEVER message plaintext, attachment bytes,
//! passwords, bearer tokens, or E2EE keys.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::ids::{AccountId, ConversationId, MessageId};

/// Boxed `Send` future returned by object-safe plugin hooks.
pub type PluginFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Metadata key substrings forbidden inside plugin/webhook event metadata bags.
pub const FORBIDDEN_PLUGIN_META_SUBSTRINGS: &[&str] = &[
    "plaintext",
    "content",
    "body",
    "message_text",
    "password",
    "token",
    "secret",
    "private_key",
    "key_material",
    "totp",
    "sdp",
    "ice_candidate",
];

/// Errors returned by plugin hooks and metadata validation.
#[derive(Debug, Error)]
pub enum PluginError {
    /// Plugin metadata contained a forbidden plaintext or secret key.
    #[error("plugin event metadata contains forbidden key: {0}")]
    ForbiddenMetadataKey(String),
    /// Plugin hook failed to handle an event.
    #[error("plugin hook error: {0}")]
    HookFailed(String),
    /// Plugin subsystem is disabled.
    #[error("plugin subsystem is disabled")]
    Disabled,
    /// Invalid webhook configuration or URL.
    #[error("invalid webhook target: {0}")]
    InvalidWebhookTarget(String),
}

/// Strictly metadata-only event kinds emitted to plugins and webhooks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginEventKind {
    /// New account was registered (opaque ID only).
    AccountRegistered,
    /// New group/room was created.
    RoomCreated,
    /// Member joined a room/channel/community.
    MemberJoined,
    /// Member left or was removed from a room/channel/community.
    MemberLeft,
    /// Call session started.
    CallStarted,
    /// Call session ended.
    CallEnded,
    /// Metadata notification that an abuse report was filed.
    AbuseReportFiled,
    /// Broadcast channel was created.
    ChannelCreated,
    /// Community was created.
    CommunityCreated,
    /// Shareable call link was created.
    CallLinkCreated,
}

impl PluginEventKind {
    /// Stable wire/metric label string for this event kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AccountRegistered => "account_registered",
            Self::RoomCreated => "room_created",
            Self::MemberJoined => "member_joined",
            Self::MemberLeft => "member_left",
            Self::CallStarted => "call_started",
            Self::CallEnded => "call_ended",
            Self::AbuseReportFiled => "abuse_report_filed",
            Self::ChannelCreated => "channel_created",
            Self::CommunityCreated => "community_created",
            Self::CallLinkCreated => "call_link_created",
        }
    }
}

/// Metadata-only event payload dispatched to plugins and SSRF-hardened webhooks.
///
/// Contains NO message plaintext, sender display names, keys, or secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginEvent {
    /// Unique UUIDv7 identifier for idempotent webhook consumption.
    pub event_id: MessageId,
    /// Event classification.
    pub kind: PluginEventKind,
    /// Event timestamp (milliseconds since Unix epoch).
    pub occurred_at_ms: u64,
    /// Optional opaque actor account ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_account: Option<AccountId>,
    /// Optional opaque subject conversation/room/channel/community ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_id: Option<ConversationId>,
    /// Optional aggregate member/participant count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_count: Option<u32>,
    /// Optional machine-readable reason/status code (never user-entered text).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    /// Additional strictly non-secret scalar metadata pairs.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, String>,
}

impl PluginEvent {
    /// Create a new minimal metadata-only event.
    #[must_use]
    pub fn new(kind: PluginEventKind, occurred_at_ms: u64) -> Self {
        Self {
            event_id: MessageId::new_v7(),
            kind,
            occurred_at_ms,
            actor_account: None,
            subject_id: None,
            member_count: None,
            reason_code: None,
            metadata: BTreeMap::new(),
        }
    }

    /// Enforce the blind-server invariant by rejecting any secret/plaintext-looking metadata keys.
    pub fn validate_metadata_only(&self) -> Result<(), PluginError> {
        for key in self.metadata.keys() {
            let lower = key.to_ascii_lowercase();
            if FORBIDDEN_PLUGIN_META_SUBSTRINGS
                .iter()
                .any(|needle| lower.contains(needle))
            {
                return Err(PluginError::ForbiddenMetadataKey(key.clone()));
            }
        }
        Ok(())
    }
}

/// Delivery state of an outbound webhook attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookDeliveryStatus {
    /// Delivered with a 2xx response.
    Delivered,
    /// Scheduled for retry after transient error.
    Retrying,
    /// Permanently failed and recorded in the dead-letter buffer.
    DeadLettered,
    /// Blocked before connecting (SSRF or invalid URL).
    Blocked,
}

/// Dead-letter entry captured after a webhook exhausts retries or is blocked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookDeadLetter {
    /// Webhook configuration ID.
    pub webhook_id: String,
    /// Event ID that failed delivery.
    pub event_id: MessageId,
    /// Event kind string.
    pub event_kind: String,
    /// Total attempts performed.
    pub attempts: u32,
    /// Last non-secret error summary.
    pub last_error: String,
    /// Timestamp when the entry was dead-lettered (ms since Unix epoch).
    pub failed_at_ms: u64,
}

/// Object-safe trait implemented by in-process Stentor metadata plugins.
pub trait PluginHook: Send + Sync {
    /// Stable plugin identifier (logged in audit events and metrics).
    fn name(&self) -> &str;

    /// Event kinds this plugin subscribes to. Empty slice means subscribe to all.
    fn subscribed_events(&self) -> &[PluginEventKind] {
        &[]
    }

    /// Handle a validated metadata-only event.
    fn on_event<'a>(&'a self, event: &'a PluginEvent) -> PluginFuture<'a, Result<(), PluginError>>;
}

/// Default no-op plugin implementation used when no plugins are registered.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopPlugin;

impl PluginHook for NoopPlugin {
    fn name(&self) -> &str {
        "noop"
    }

    fn on_event<'a>(
        &'a self,
        _event: &'a PluginEvent,
    ) -> PluginFuture<'a, Result<(), PluginError>> {
        Box::pin(async { Ok(()) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_only_validator_rejects_plaintext_and_secret_keys() {
        let mut ev = PluginEvent::new(PluginEventKind::RoomCreated, 1_700_000_000_000);
        ev.metadata.insert("room_tier".into(), "community".into());
        assert!(ev.validate_metadata_only().is_ok());

        for bad in [
            "plaintext",
            "message_content",
            "api_token",
            "private_key",
            "body",
            "secret",
        ] {
            let mut bad_ev = ev.clone();
            bad_ev.metadata.insert(bad.into(), "x".into());
            assert!(
                matches!(
                    bad_ev.validate_metadata_only(),
                    Err(PluginError::ForbiddenMetadataKey(_))
                ),
                "expected `{bad}` to be rejected"
            );
        }
    }
}
