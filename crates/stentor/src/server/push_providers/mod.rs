//! Content-free outbound push provider adapters (Phase 9).
//!
//! All adapters strictly enforce the blind-server invariant: payloads contain
//! only opaque wake signals (`type`, `kind`, optional `call_id`, TTL, priority)
//! and never message plaintext, sender names, or group metadata.

pub mod apns;
pub mod fcm;
pub mod http_client;
pub mod unifiedpush;
pub mod webpush;

/// Map the wake priority flag to the RFC 8030 `Urgency` header value.
#[must_use]
pub const fn urgency_header(high_priority: bool) -> &'static str {
    if high_priority { "high" } else { "normal" }
}
