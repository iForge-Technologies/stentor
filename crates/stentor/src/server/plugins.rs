//! Metadata-only Plugin API registry and dispatch runtime (Phase 11).
//!
//! **Blind-server plugin invariant:** plugins registered here receive strictly
//! metadata-only [`PluginEvent`] values (opaque IDs, event kinds, timestamps,
//! aggregate counts, machine-readable reason codes) — NEVER message plaintext,
//! attachment bytes, passwords, bearer tokens, or E2EE keys.
//!
//! [`PluginRegistry::dispatch`] validates [`PluginEvent::validate_metadata_only`]
//! **before** invoking any hook or recording metrics. When an optional audit
//! backend is attached via [`PluginRegistry::with_audit`], registration and
//! rejection events are appended to the unified tamper-evident audit hash chain
//! via [`crate::server::privacy::append_audit_event`].

use std::sync::Arc;

use stentor_core::{
    AccountId, Clock, ConversationId,
    plugins::{PluginError, PluginEvent, PluginEventKind, PluginHook},
};
use stentor_storage::Storage;
use tokio::sync::RwLock;
use tracing::{info_span, warn};

use crate::server::privacy::append_audit_event;

/// Default maximum number of in-process plugins allowed in one registry.
pub const DEFAULT_MAX_PLUGINS: usize = 64;

/// Maximum allowed plugin name length.
const MAX_PLUGIN_NAME_BYTES: usize = 64;

#[derive(Clone)]
struct AuditSink {
    storage: Arc<dyn Storage>,
    clock: Arc<dyn Clock>,
}

/// Summary returned after dispatching one metadata-only event through [`PluginRegistry`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginDispatchReport {
    /// Number of subscribed plugins that returned `Ok(())`.
    pub delivered: usize,
    /// Number of subscribed plugins that returned `Err(_)`.
    pub failed: usize,
    /// Number of registered plugins skipped due to event-kind filtering.
    pub skipped: usize,
}

/// Bounded registry that validates and dispatches metadata-only events to [`PluginHook`]s.
#[derive(Clone)]
pub struct PluginRegistry {
    enabled: bool,
    max_plugins: usize,
    plugins: Arc<RwLock<Vec<Arc<dyn PluginHook>>>>,
    audit: Option<AuditSink>,
}

impl PluginRegistry {
    /// Create a new plugin registry.
    #[must_use]
    pub fn new(enabled: bool, max_plugins: usize) -> Self {
        Self {
            enabled,
            max_plugins,
            plugins: Arc::new(RwLock::new(Vec::new())),
            audit: None,
        }
    }

    /// Attach a persistent [`Storage`] and [`Clock`] so registration and
    /// rejection events are appended to the unified audit hash chain.
    #[must_use]
    pub fn with_audit(mut self, storage: Arc<dyn Storage>, clock: Arc<dyn Clock>) -> Self {
        self.audit = Some(AuditSink { storage, clock });
        self
    }

    /// Whether plugin dispatching is enabled.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Return the number of currently registered plugins.
    pub async fn len(&self) -> usize {
        self.plugins.read().await.len()
    }

    /// Return `true` when no plugins are registered.
    pub async fn is_empty(&self) -> bool {
        self.plugins.read().await.is_empty()
    }

    /// Validate and register an in-process plugin hook.
    ///
    /// Rejects empty, overly long, or delimiter-unsafe names, duplicate names,
    /// and registrations beyond `max_plugins`. Records a metadata-only audit
    /// entry when configured via [`Self::with_audit`].
    pub async fn register(&self, plugin: Arc<dyn PluginHook>) -> Result<(), PluginError> {
        let name = plugin.name().to_owned();
        if let Err(reason) = validate_plugin_name(&name) {
            self.record_audit(
                "plugin.registration_rejected",
                "plugin",
                "invalid",
                serde_json::json!({ "reason": reason }),
            )
            .await;
            return Err(PluginError::HookFailed(format!(
                "invalid plugin name: {reason}"
            )));
        }

        let mut guard = self.plugins.write().await;
        if guard.len() >= self.max_plugins {
            drop(guard);
            self.record_audit(
                "plugin.registration_rejected",
                "plugin",
                &name,
                serde_json::json!({ "reason": "capacity_exceeded" }),
            )
            .await;
            return Err(PluginError::HookFailed(format!(
                "plugin registry capacity exceeded (max {})",
                self.max_plugins
            )));
        }
        if guard.iter().any(|existing| existing.name() == name) {
            drop(guard);
            self.record_audit(
                "plugin.registration_rejected",
                "plugin",
                &name,
                serde_json::json!({ "reason": "duplicate_name" }),
            )
            .await;
            return Err(PluginError::HookFailed(format!(
                "plugin '{name}' is already registered"
            )));
        }

        let subscribed_count = plugin.subscribed_events().len();
        guard.push(plugin);
        drop(guard);

        self.record_audit(
            "plugin.registered",
            "plugin",
            &name,
            serde_json::json!({ "subscribed_event_count": subscribed_count }),
        )
        .await;
        Ok(())
    }

    /// Validate a metadata-only event and dispatch it to matching registered plugins.
    ///
    /// Enforces [`PluginEvent::validate_metadata_only`] before checking `enabled`
    /// or invoking any hook so forbidden plaintext/secret keys are always rejected
    /// and never leaked into plugin callbacks, traces, metrics, or audit logs.
    pub async fn dispatch(&self, event: &PluginEvent) -> Result<PluginDispatchReport, PluginError> {
        let kind_label = event.kind.as_str();
        let _span = info_span!(
            "plugin.dispatch",
            event_id = %event.event_id,
            event_kind = kind_label
        );

        if let Err(err) = event.validate_metadata_only() {
            metrics::counter!(
                "stentor_plugin_events_total",
                "kind" => kind_label,
                "outcome" => "rejected"
            )
            .increment(1);
            metrics::counter!(
                "stentor_plugin_errors_total",
                "kind" => kind_label,
                "reason" => "forbidden_metadata"
            )
            .increment(1);
            self.record_audit(
                "plugin.event_rejected",
                "event",
                &event.event_id.to_string(),
                serde_json::json!({
                    "event_kind": kind_label,
                    "reason": "forbidden_metadata_key",
                }),
            )
            .await;
            return Err(err);
        }

        if !self.enabled {
            metrics::counter!(
                "stentor_plugin_events_total",
                "kind" => kind_label,
                "outcome" => "disabled"
            )
            .increment(1);
            return Ok(PluginDispatchReport::default());
        }

        let snapshot: Vec<Arc<dyn PluginHook>> = self.plugins.read().await.clone();
        let mut report = PluginDispatchReport::default();

        for plugin in snapshot {
            let subs = plugin.subscribed_events();
            if !subs.is_empty() && !subs.contains(&event.kind) {
                report.skipped = report.skipped.saturating_add(1);
                continue;
            }
            match plugin.on_event(event).await {
                Ok(()) => {
                    report.delivered = report.delivered.saturating_add(1);
                }
                Err(err) => {
                    report.failed = report.failed.saturating_add(1);
                    metrics::counter!(
                        "stentor_plugin_errors_total",
                        "kind" => kind_label,
                        "reason" => "hook_failed"
                    )
                    .increment(1);
                    warn!(
                        plugin = plugin.name(),
                        event_kind = kind_label,
                        error = %err,
                        "plugin hook failed handling metadata event"
                    );
                }
            }
        }

        metrics::counter!(
            "stentor_plugin_events_total",
            "kind" => kind_label,
            "outcome" => "dispatched"
        )
        .increment(1);
        Ok(report)
    }

    async fn record_audit(
        &self,
        action: &str,
        target_kind: &str,
        target_id: &str,
        detail: serde_json::Value,
    ) {
        let Some(sink) = &self.audit else {
            return;
        };
        let detail_json = detail.to_string();
        if let Err(err) = append_audit_event(
            sink.storage.as_ref(),
            "plugin",
            "registry",
            action,
            target_kind,
            target_id,
            &detail_json,
            sink.clock.as_ref(),
        )
        .await
        {
            warn!(action = action, error = %err, "failed to record plugin audit event");
        }
    }
}

fn validate_plugin_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty() {
        return Err("empty_name");
    }
    if name.len() > MAX_PLUGIN_NAME_BYTES {
        return Err("name_too_long");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err("invalid_characters");
    }
    Ok(())
}

/// Build a metadata-only [`PluginEventKind::RoomCreated`] event.
#[must_use]
pub fn room_created_event(
    occurred_at_ms: u64,
    actor_account: Option<AccountId>,
    room_id: ConversationId,
    member_count: u32,
) -> PluginEvent {
    let mut ev = PluginEvent::new(PluginEventKind::RoomCreated, occurred_at_ms);
    ev.actor_account = actor_account;
    ev.subject_id = Some(room_id);
    ev.member_count = Some(member_count);
    ev
}

/// Build a metadata-only [`PluginEventKind::MemberJoined`] event.
#[must_use]
pub fn member_joined_event(
    occurred_at_ms: u64,
    actor_account: AccountId,
    subject_id: ConversationId,
    member_count: Option<u32>,
) -> PluginEvent {
    let mut ev = PluginEvent::new(PluginEventKind::MemberJoined, occurred_at_ms);
    ev.actor_account = Some(actor_account);
    ev.subject_id = Some(subject_id);
    ev.member_count = member_count;
    ev
}

/// Build a metadata-only [`PluginEventKind::CallStarted`] event.
#[must_use]
pub fn call_started_event(
    occurred_at_ms: u64,
    actor_account: AccountId,
    subject_id: ConversationId,
    participant_count: Option<u32>,
) -> PluginEvent {
    let mut ev = PluginEvent::new(PluginEventKind::CallStarted, occurred_at_ms);
    ev.actor_account = Some(actor_account);
    ev.subject_id = Some(subject_id);
    ev.member_count = participant_count;
    ev
}

/// Build a metadata-only [`PluginEventKind::AbuseReportFiled`] event.
#[must_use]
pub fn abuse_report_filed_event(
    occurred_at_ms: u64,
    reporter_account: Option<AccountId>,
    subject_id: ConversationId,
    reason_code: impl Into<String>,
) -> PluginEvent {
    let mut ev = PluginEvent::new(PluginEventKind::AbuseReportFiled, occurred_at_ms);
    ev.actor_account = reporter_account;
    ev.subject_id = Some(subject_id);
    ev.reason_code = Some(reason_code.into());
    ev
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use stentor_core::plugins::PluginFuture;

    struct CountingPlugin {
        name: &'static str,
        subs: &'static [PluginEventKind],
        hits: Arc<AtomicUsize>,
        fail: bool,
    }

    impl PluginHook for CountingPlugin {
        fn name(&self) -> &str {
            self.name
        }

        fn subscribed_events(&self) -> &[PluginEventKind] {
            self.subs
        }

        fn on_event<'a>(
            &'a self,
            _event: &'a PluginEvent,
        ) -> PluginFuture<'a, Result<(), PluginError>> {
            self.hits.fetch_add(1, Ordering::SeqCst);
            let fail = self.fail;
            Box::pin(async move {
                if fail {
                    Err(PluginError::HookFailed("boom".into()))
                } else {
                    Ok(())
                }
            })
        }
    }

    #[tokio::test]
    async fn registry_filters_events_and_isolates_hook_errors() {
        let reg = PluginRegistry::new(true, 4);
        let hits_room = Arc::new(AtomicUsize::new(0));
        let hits_all = Arc::new(AtomicUsize::new(0));
        let hits_fail = Arc::new(AtomicUsize::new(0));

        reg.register(Arc::new(CountingPlugin {
            name: "room_only",
            subs: &[PluginEventKind::RoomCreated],
            hits: hits_room.clone(),
            fail: false,
        }))
        .await
        .expect("register room_only");
        reg.register(Arc::new(CountingPlugin {
            name: "all_events",
            subs: &[],
            hits: hits_all.clone(),
            fail: false,
        }))
        .await
        .expect("register all_events");
        reg.register(Arc::new(CountingPlugin {
            name: "failing_hook",
            subs: &[PluginEventKind::CallStarted],
            hits: hits_fail.clone(),
            fail: true,
        }))
        .await
        .expect("register failing_hook");

        let room_ev = room_created_event(1_730_000_000_000, None, ConversationId::new_v7(), 3);
        let r1 = reg.dispatch(&room_ev).await.expect("dispatch room");
        assert_eq!(
            r1,
            PluginDispatchReport {
                delivered: 2,
                failed: 0,
                skipped: 1
            }
        );

        let call_ev = call_started_event(
            1_730_000_000_100,
            AccountId::new_v7(),
            ConversationId::new_v7(),
            Some(2),
        );
        let r2 = reg.dispatch(&call_ev).await.expect("dispatch call");
        assert_eq!(
            r2,
            PluginDispatchReport {
                delivered: 1,
                failed: 1,
                skipped: 1
            }
        );
        assert_eq!(hits_room.load(Ordering::SeqCst), 1);
        assert_eq!(hits_all.load(Ordering::SeqCst), 2);
        assert_eq!(hits_fail.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn registry_rejects_forbidden_keys_before_dispatching() {
        let reg = PluginRegistry::new(true, 4);
        let hits = Arc::new(AtomicUsize::new(0));
        reg.register(Arc::new(CountingPlugin {
            name: "observer",
            subs: &[],
            hits: hits.clone(),
            fail: false,
        }))
        .await
        .expect("register");

        for bad_key in ["plaintext", "content", "secret", "token", "private_key"] {
            let mut ev =
                abuse_report_filed_event(1_730_000_000_000, None, ConversationId::new_v7(), "spam");
            ev.metadata.insert(bad_key.into(), "CANARY_SECRET".into());
            let err = reg.dispatch(&ev).await.expect_err("must reject");
            assert!(matches!(err, PluginError::ForbiddenMetadataKey(_)));
        }
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn registry_enforces_capacity_and_name_validation() {
        let reg = PluginRegistry::new(true, 1);
        let hits = Arc::new(AtomicUsize::new(0));

        assert!(
            reg.register(Arc::new(CountingPlugin {
                name: "bad|name",
                subs: &[],
                hits: hits.clone(),
                fail: false,
            }))
            .await
            .is_err()
        );

        reg.register(Arc::new(CountingPlugin {
            name: "first",
            subs: &[],
            hits: hits.clone(),
            fail: false,
        }))
        .await
        .expect("first");
        assert!(
            reg.register(Arc::new(CountingPlugin {
                name: "second",
                subs: &[],
                hits,
                fail: false,
            }))
            .await
            .is_err()
        );
        assert_eq!(reg.len().await, 1);
    }
}
