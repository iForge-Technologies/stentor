# Plugins & SSRF-Hardened Webhooks (Phase 11)

Stentor supports metadata-only extensibility via in-process Rust plugins (`crates/stentor/src/server/plugins.rs`) and outbound signed HTTP webhooks (`crates/stentor/src/server/webhooks.rs`). Both subsystems are **disabled by default** (`plugins.enabled = false`).

## 1. Blind-Server Plugin Invariant

Plugins and outbound webhooks receive strictly **metadata-only** `PluginEvent` payloads (`crates/stentor-core/src/plugins.rs`):

- Opaque UUIDv7 IDs (`event_id`, optional `actor_account`, optional `subject_id`)
- Event classification (`PluginEventKind`: `account_registered`, `room_created`, `member_joined`, `member_left`, `call_started`, `call_ended`, `abuse_report_filed`, `channel_created`, `community_created`, `call_link_created`)
- Unix timestamp (`occurred_at_ms`), optional aggregate `member_count`, optional machine-readable `reason_code`, and scalar `metadata` pairs

**Before** invoking any hook, serializing, signing, or connecting, both `PluginRegistry::dispatch` and `WebhookDispatcher` call `PluginEvent::validate_metadata_only()`. Any metadata key containing a forbidden substring is rejected with `PluginError::ForbiddenMetadataKey`:

`plaintext`, `content`, `body`, `message_text`, `password`, `token`, `secret`, `private_key`, `key_material`, `totp`, `sdp`, `ice_candidate`.

## 2. In-Process `PluginHook` Trait & `PluginRegistry`

Implement `PluginHook` (`stentor_core::plugins`) to subscribe to metadata events inside an embedded Stentor server:

```rust
use stentor_core::plugins::{PluginError, PluginEvent, PluginEventKind, PluginFuture, PluginHook};

pub struct AuditForwarder;

impl PluginHook for AuditForwarder {
    fn name(&self) -> &str {
        "audit_forwarder"
    }

    fn subscribed_events(&self) -> &[PluginEventKind] {
        &[PluginEventKind::RoomCreated, PluginEventKind::AbuseReportFiled]
    }

    fn on_event<'a>(&'a self, event: &'a PluginEvent) -> PluginFuture<'a, Result<(), PluginError>> {
        Box::pin(async move {
            let _kind = event.kind.as_str();
            let _event_id = event.event_id;
            Ok(())
        })
    }
}
```

`PluginRegistry` enforces a bounded plugin count (`DEFAULT_MAX_PLUGINS = 64`), validates plugin names (rejecting empty, oversized, duplicate, or delimiter-unsafe names), filters by `subscribed_events()`, emits tracing spans without sensitive payloads, and exposes helper constructors (`room_created_event`, `member_joined_event`, `call_started_event`, `abuse_report_filed_event`).

When `PluginRegistry::with_audit(storage, clock)` is attached, registration and rejection events are appended to the unified tamper-evident audit hash chain.

## 3. Configuration (`stentor.toml`)

```toml
[plugins]
enabled = false                 # opt-in at runtime
max_webhooks = 64
webhook_timeout_secs = 10
webhook_max_retries = 3
webhook_backoff_base_ms = 200
dead_letter_capacity = 1000
allow_private_endpoints = false # SSRF guard; set true only for local mock receivers

[[plugins.webhooks]]
id = "ops-alerts"
url = "https://hooks.example.com/stentor"
# Prefer setting secrets via env rather than committing them:
# STENTOR__PLUGINS__WEBHOOKS...
secret = "<replace-with-env-secret>"
events = ["abuse_report_filed", "room_created"]
enabled = true
```

`WebhookEndpointConfig::fmt` (`Debug`) always redacts `secret` as `[REDACTED]`.

## 4. SSRF-Hardened Webhook Delivery

`WebhookDispatcher` reuses the `hyper` + `tokio-rustls` + `webpki-roots` stack (no extra HTTP client crate):

- **URL validation:** Allows only `http` / `https` URLs without userinfo or fragments.
- **IP & DNS pinning:** Resolves DNS once, validates **every** resolved IP via `is_forbidden_webhook_ip` (which reuses `crate::server::turn::is_forbidden_peer_ip` plus RFC 6598 CGNAT `100.64.0.0/10`, blocking loopback, RFC 1918, link-local, `169.254.169.254`, IPv6 ULA/link-local, and `::ffff:` IPv4-mapped IPv4) unless `allow_private_endpoints = true`, then connects directly to the pinned `SocketAddr` to mitigate DNS rebinding.
- **Redirect blocking:** HTTP redirects are rejected instead of followed automatically, with `Location` validated against SSRF rules.
- **Bounded response & timeouts:** Responses are capped at `16 KiB` and bounded by `webhook_timeout_secs`.

## 5. HMAC-SHA256 Signature Verification

Every webhook POST includes:

| Header | Value |
|---|---|
| `X-Stentor-Timestamp` | Unix timestamp in seconds |
| `X-Stentor-Event-Id` | UUIDv7 event ID |
| `X-Stentor-Event-Kind` | `PluginEventKind::as_str()` |
| `X-Stentor-Signature-256` | `sha256=<lowercase hex HMAC-SHA256>` |

The MAC is computed over the exact byte string `"{timestamp}.{event_id}.{body}"`.

### TypeScript Verification Example

```ts
import crypto from "node:crypto";

export function verifyStentorWebhook(params: {
  secret: string;
  timestamp: string;
  eventId: string;
  rawBody: string;
  signatureHeader: string;
}): boolean {
  const payload = `${params.timestamp}.${params.eventId}.${params.rawBody}`;
  const expected =
    "sha256=" +
    crypto.createHmac("sha256", params.secret).update(payload, "utf8").digest("hex");

  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(params.signatureHeader, "utf8");
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}
```

### Rust Verification Example

Stentor provides a constant-time helper (`subtle::ConstantTimeEq`) in `stentor::server::webhooks`:

```rust
use stentor::server::webhooks::verify_webhook_signature;

let valid = verify_webhook_signature(
    &webhook_secret,
    timestamp_secs,
    &event_id_header,
    &raw_body_str,
    &signature_header,
);
```

## 6. Retries, Backoff & Dead-Letter Queue

- Transient `5xx` responses and transport/timeout errors retry up to `webhook_max_retries` with capped exponential backoff based on `webhook_backoff_base_ms` (capped at `30_000 ms`).
- SSRF-blocked targets are rejected immediately (`attempts = 0` when blocked before connecting) with `WebhookDeliveryStatus::Blocked`.
- Blocked and permanently failed deliveries record a metadata-only `WebhookDeadLetter` (`webhook_id`, `event_id`, `event_kind`, `attempts`, sanitized `last_error`, `failed_at_ms`) into a bounded ring buffer (`dead_letter_capacity`).

## 7. Prometheus Metrics

All labels are bounded static strings (no account IDs, URLs, secrets, or plaintext):

- `stentor_plugin_events_total{kind, outcome}` (`outcome`: `dispatched`, `rejected`, `disabled`)
- `stentor_plugin_errors_total{kind, reason}` (`reason`: `forbidden_metadata`, `hook_failed`)
- `stentor_webhook_deliveries_total{outcome}` (`outcome`: `delivered`, `retrying`, `dead_lettered`, `blocked`)
- `stentor_webhook_latency_ms` (histogram)

## 8. Unified Audit Hash Chain

Phase 11 unifies admin and privacy audit hashing so every audit writer shares `crate::server::privacy`:

- `privacy::compute_audit_entry_hash` / `privacy::hash_audit_record` compute the canonical `SHA-256(prev_hash || "|" || ...)` digest.
- `privacy::append_audit_event` appends metadata-only rows validated by `validate_audit_detail_json`.
- `admin.rs` delegates directly to `privacy::hash_audit_record` and `privacy::append_audit_event`.
- `privacy::verify_audit_chain` and `privacy::verify_audit_chain_newest_first` detect tampered, reordered, or deleted entries across admin, privacy, account-lifecycle, and plugin audit events in the same `audit_log` table.
