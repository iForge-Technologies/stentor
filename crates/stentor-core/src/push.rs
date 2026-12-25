//! Content-free push notification and call wake-up traits (Phase 6 minimal port).
//!
//! Full push adapters (WebPush, UnifiedPush, APNs, FCM) land in Phase 9.
//! Payloads carried through this boundary must remain strictly content-free:
//! no message plaintext, sender display names, SDP, ICE candidates, or DTLS fingerprints.

use std::future::Future;
use std::pin::Pin;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::ids::{AccountId, CallId, DeviceId};

/// Boxed `Send` future returned by object-safe push traits without external runtime crates.
pub type PushFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Errors returned by [`PushProvider`] and [`CallWakeNotifier`] implementations.
#[derive(Debug, Error)]
pub enum PushError {
    /// Push delivery is disabled or no adapter is configured.
    #[error("push delivery is disabled")]
    Disabled,
    /// Target endpoint payload is malformed or rejected by the provider.
    #[error("invalid push target: {0}")]
    InvalidTarget(String),
    /// Provider indicated the registration token/endpoint is permanently gone.
    #[error("push endpoint is no longer valid")]
    EndpointGone,
    /// Provider temporarily rate-limited delivery.
    #[error("push delivery rate limited")]
    RateLimited {
        /// Optional retry delay suggested by the provider, in seconds.
        retry_after_secs: Option<u64>,
    },
    /// Network or upstream adapter failure.
    #[error("push transport error: {0}")]
    Transport(String),
}

/// Classification of a content-free wake-up push notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PushKind {
    /// Generic encrypted mailbox wake-up (client fetches ciphertext via WS).
    MessageWake,
    /// High-priority wake-up for an incoming 1:1 call ring.
    CallRing,
    /// Cancel wake-up emitted when a call is answered elsewhere, hung up, or times out.
    CallCancel,
}

/// Strictly content-free push wake-up payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushPayload {
    /// Wake-up classification.
    pub kind: PushKind,
    /// Call session identifier (present only for [`PushKind::CallRing`] and [`PushKind::CallCancel`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_id: Option<CallId>,
    /// Requested TTL in seconds before the push distributor discards the wake-up.
    pub expires_in_secs: u32,
    /// Whether the adapter should request high/urgent delivery priority.
    pub high_priority: bool,
}

impl PushPayload {
    /// Construct a content-free mailbox wake-up payload.
    #[must_use]
    pub const fn message_wake(expires_in_secs: u32) -> Self {
        Self {
            kind: PushKind::MessageWake,
            call_id: None,
            expires_in_secs,
            high_priority: false,
        }
    }

    /// Construct a high-priority, content-free incoming call wake-up payload.
    #[must_use]
    pub const fn call_ring(call_id: CallId, expires_in_secs: u32) -> Self {
        Self {
            kind: PushKind::CallRing,
            call_id: Some(call_id),
            expires_in_secs,
            high_priority: true,
        }
    }

    /// Construct a content-free call ring cancellation payload.
    #[must_use]
    pub const fn call_cancel(call_id: CallId) -> Self {
        Self {
            kind: PushKind::CallCancel,
            call_id: Some(call_id),
            expires_in_secs: 30,
            high_priority: true,
        }
    }

    /// Serialize this wake signal as the canonical content-free JSON envelope.
    ///
    /// **Content-Free Push Invariant:** the returned JSON contains ONLY:
    /// `type` (`"wake"`), `kind`, optional `call_id` (for call rings/cancels only),
    /// `expires_in_secs`, and `high_priority`. Never message plaintext, sender names,
    /// group names, or conversation metadata.
    #[must_use]
    pub fn to_content_free_wake_json(&self) -> String {
        #[derive(Serialize)]
        struct WireWake<'a> {
            r#type: &'static str,
            kind: PushKind,
            #[serde(skip_serializing_if = "Option::is_none")]
            call_id: Option<String>,
            expires_in_secs: u32,
            high_priority: bool,
            #[serde(skip)]
            _marker: std::marker::PhantomData<&'a ()>,
        }
        let wire = WireWake {
            r#type: "wake",
            kind: self.kind,
            call_id: self.call_id.map(|id| id.to_string()),
            expires_in_secs: self.expires_in_secs,
            high_priority: self.high_priority,
            _marker: std::marker::PhantomData,
        };
        // WireWake consists solely of primitive JSON types and cannot fail to serialize.
        serde_json::to_string(&wire).unwrap_or_else(|_| {
            r#"{"type":"wake","kind":"message_wake","expires_in_secs":60,"high_priority":false}"#
                .into()
        })
    }

    /// Verify that this payload satisfies the content-free push invariant.
    pub fn validate_content_free(&self) -> Result<(), PushError> {
        match self.kind {
            PushKind::MessageWake if self.call_id.is_some() => Err(PushError::InvalidTarget(
                "message_wake push must not include a call_id".into(),
            )),
            PushKind::CallRing | PushKind::CallCancel if self.call_id.is_none() => Err(
                PushError::InvalidTarget("call push must include a call_id".into()),
            ),
            _ if self.expires_in_secs == 0 => Err(PushError::InvalidTarget(
                "push expires_in_secs must be >= 1".into(),
            )),
            _ => Ok(()),
        }
    }
}

/// Outcome of a single [`PushProvider::send`] attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushOutcome {
    /// Accepted by the upstream push distributor for delivery.
    Accepted,
    /// Intentionally skipped (e.g. [`NoopPushProvider`] or device already connected).
    Skipped,
    /// Dropped due to local policy or backpressure.
    Dropped,
}

/// Registered push destination for a specific client device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushTarget {
    /// Owning account identifier.
    pub account_id: AccountId,
    /// Target device identifier.
    pub device_id: DeviceId,
    /// Provider identifier (e.g. `"webpush"`, `"unifiedpush"`, `"apns"`, `"fcm"`).
    pub provider: String,
    /// Opaque provider-specific endpoint registration bytes.
    pub endpoint_payload: Vec<u8>,
}

/// Pluggable backend adapter for sending content-free push wake-ups.
pub trait PushProvider: Send + Sync {
    /// Short provider identifier matching `PushRegister.provider`.
    fn name(&self) -> &'static str;

    /// Dispatch a content-free wake-up payload to `target`.
    fn send<'a>(
        &'a self,
        target: &'a PushTarget,
        payload: &'a PushPayload,
    ) -> PushFuture<'a, Result<PushOutcome, PushError>>;
}

/// Call-signaling port for waking offline callee devices and cancelling rings.
pub trait CallWakeNotifier: Send + Sync {
    /// Emit content-free ring wake-ups for `call_id` to the given callee devices.
    /// Returns the number of wake-ups accepted by downstream providers.
    fn notify_call_ring<'a>(
        &'a self,
        account_id: AccountId,
        devices: &'a [DeviceId],
        call_id: CallId,
        expires_in_secs: u32,
    ) -> PushFuture<'a, Result<usize, PushError>>;

    /// Emit content-free ring-cancel wake-ups for `call_id` to sibling/ringing devices.
    /// Returns the number of cancellations accepted by downstream providers.
    fn notify_call_cancel<'a>(
        &'a self,
        account_id: AccountId,
        devices: &'a [DeviceId],
        call_id: CallId,
    ) -> PushFuture<'a, Result<usize, PushError>>;
}

/// Default no-op push provider and call wake notifier used when no push adapter is enabled.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopPushProvider;

impl PushProvider for NoopPushProvider {
    fn name(&self) -> &'static str {
        "noop"
    }

    fn send<'a>(
        &'a self,
        _target: &'a PushTarget,
        _payload: &'a PushPayload,
    ) -> PushFuture<'a, Result<PushOutcome, PushError>> {
        Box::pin(std::future::ready(Ok(PushOutcome::Skipped)))
    }
}

impl CallWakeNotifier for NoopPushProvider {
    fn notify_call_ring<'a>(
        &'a self,
        _account_id: AccountId,
        _devices: &'a [DeviceId],
        _call_id: CallId,
        _expires_in_secs: u32,
    ) -> PushFuture<'a, Result<usize, PushError>> {
        Box::pin(std::future::ready(Ok(0)))
    }

    fn notify_call_cancel<'a>(
        &'a self,
        _account_id: AccountId,
        _devices: &'a [DeviceId],
        _call_id: CallId,
    ) -> PushFuture<'a, Result<usize, PushError>> {
        Box::pin(std::future::ready(Ok(0)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::{Context, Poll, Waker};

    fn poll_ready<T>(mut fut: PushFuture<'_, T>) -> T {
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(val) => val,
            Poll::Pending => panic!("NoopPushProvider future should resolve immediately"),
        }
    }

    #[test]
    fn push_payload_constructors_are_content_free() {
        let call_id = CallId::new_v7();

        let msg = PushPayload::message_wake(60);
        assert_eq!(msg.kind, PushKind::MessageWake);
        assert_eq!(msg.call_id, None);
        assert_eq!(msg.expires_in_secs, 60);
        assert!(!msg.high_priority);

        let ring = PushPayload::call_ring(call_id, 45);
        assert_eq!(ring.kind, PushKind::CallRing);
        assert_eq!(ring.call_id, Some(call_id));
        assert_eq!(ring.expires_in_secs, 45);
        assert!(ring.high_priority);

        let cancel = PushPayload::call_cancel(call_id);
        assert_eq!(cancel.kind, PushKind::CallCancel);
        assert_eq!(cancel.call_id, Some(call_id));
        assert!(cancel.high_priority);
    }

    #[test]
    fn noop_provider_skips_and_reports_zero_wakes() {
        let provider = NoopPushProvider;
        let account_id = AccountId::new_v7();
        let device_id = DeviceId::new_v7();
        let call_id = CallId::new_v7();

        assert_eq!(provider.name(), "noop");

        let target = PushTarget {
            account_id,
            device_id,
            provider: "webpush".into(),
            endpoint_payload: Vec::new(),
        };
        let payload = PushPayload::call_ring(call_id, 45);

        let outcome = poll_ready(provider.send(&target, &payload)).expect("send ok");
        assert_eq!(outcome, PushOutcome::Skipped);

        let woken = poll_ready(provider.notify_call_ring(account_id, &[device_id], call_id, 45))
            .expect("ring ok");
        assert_eq!(woken, 0);

        let cancelled = poll_ready(provider.notify_call_cancel(account_id, &[device_id], call_id))
            .expect("cancel ok");
        assert_eq!(cancelled, 0);
    }
}
