//! Content-free multi-node event bus with PostgreSQL `LISTEN/NOTIFY` and in-process fallback.
//!
//! Blind server invariant: [`BusEvent`] carries ONLY opaque identifiers and state enums.
//! No message plaintext, sender handles, group names, media metadata, or secrets ever travel
//! over this bus.

use serde::{Deserialize, Serialize};
use stentor_core::{AccountId, ConversationId, DeviceId};
use thiserror::Error;
use tokio::sync::broadcast;

/// Maximum serialized JSON payload size allowed on the bus (well under PostgreSQL's 8000-byte limit).
pub const MAX_BUS_PAYLOAD_BYTES: usize = 4096;

/// Maximum length for opaque short identifier strings (`call_id`, `kind`).
pub const MAX_BUS_TOKEN_LEN: usize = 128;

/// Default bounded broadcast queue capacity for subscribers.
pub const DEFAULT_BUS_CAPACITY: usize = 1024;

/// Errors returned by event bus validation, serialization, or PostgreSQL transport.
#[derive(Debug, Error)]
pub enum BusError {
    /// Channel identifier violated `^[a-zA-Z_][a-zA-Z0-9_]{0,62}$`.
    #[error("invalid LISTEN/NOTIFY channel name: {0}")]
    InvalidChannel(String),
    /// Event field violated content-free identifier constraints.
    #[error("invalid bus event field: {0}")]
    InvalidEventField(&'static str),
    /// Serialized JSON payload exceeded [`MAX_BUS_PAYLOAD_BYTES`].
    #[error("bus event payload size {actual} exceeds limit {MAX_BUS_PAYLOAD_BYTES}")]
    PayloadTooLarge {
        /// Encoded payload length in bytes.
        actual: usize,
    },
    /// JSON encoding or decoding error.
    #[error("bus serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    /// Underlying database or listener error.
    #[error("bus database error: {0}")]
    Database(String),
}

/// Validate a PostgreSQL `LISTEN/NOTIFY` channel identifier against
/// `^[a-zA-Z_][a-zA-Z0-9_]{0,62}$`.
pub fn validate_channel_name(channel: &str) -> Result<&str, BusError> {
    let bytes = channel.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return Err(BusError::InvalidChannel(channel.to_string()));
    }
    let first = bytes[0];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return Err(BusError::InvalidChannel(channel.to_string()));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return Err(BusError::InvalidChannel(channel.to_string()));
    }
    Ok(channel)
}

fn validate_token(field: &'static str, value: &str) -> Result<(), BusError> {
    if value.is_empty() || value.len() > MAX_BUS_TOKEN_LEN {
        return Err(BusError::InvalidEventField(field));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(BusError::InvalidEventField(field));
    }
    Ok(())
}

/// Content-free inter-node wake and presence event envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum BusEvent {
    /// Wake a connected gateway session to pull pending encrypted mailbox items.
    MailboxWake {
        /// Recipient device identifier.
        device_id: DeviceId,
    },
    /// Wake a connected device for an incoming 1:1 call signaling event.
    CallWake {
        /// Target account identifier.
        account_id: AccountId,
        /// Target device identifier.
        device_id: DeviceId,
        /// Opaque call session identifier.
        call_id: String,
    },
    /// Notify nodes of an SFU room lifecycle event.
    SfuRoomEvent {
        /// Group / conversation identifier.
        group_id: ConversationId,
        /// Short machine-readable event kind (e.g., `"participant_joined"`).
        kind: String,
    },
    /// Ephemeral account online/offline presence transition.
    PresenceUpdate {
        /// Account identifier.
        account_id: AccountId,
        /// Whether the account has at least one active session on the emitting node.
        online: bool,
    },
}

impl BusEvent {
    /// Validate that all fields conform to content-free identifier constraints.
    pub fn validate(&self) -> Result<(), BusError> {
        match self {
            Self::MailboxWake { .. } | Self::PresenceUpdate { .. } => Ok(()),
            Self::CallWake { call_id, .. } => validate_token("call_id", call_id),
            Self::SfuRoomEvent { kind, .. } => validate_token("kind", kind),
        }
    }

    /// Validate and encode the event as compact JSON bounded by [`MAX_BUS_PAYLOAD_BYTES`].
    pub fn encode_json(&self) -> Result<String, BusError> {
        self.validate()?;
        let json = serde_json::to_string(self)?;
        if json.len() > MAX_BUS_PAYLOAD_BYTES {
            return Err(BusError::PayloadTooLarge { actual: json.len() });
        }
        Ok(json)
    }

    /// Decode and validate a JSON bus payload, rejecting unknown fields or oversized input.
    pub fn decode_json(raw: &str) -> Result<Self, BusError> {
        if raw.len() > MAX_BUS_PAYLOAD_BYTES {
            return Err(BusError::PayloadTooLarge { actual: raw.len() });
        }
        let event: Self = serde_json::from_str(raw)?;
        event.validate()?;
        Ok(event)
    }
}

/// Bounded in-process pub/sub fallback used in single-node deployments and tests.
#[derive(Clone, Debug)]
pub struct InProcessBus {
    tx: broadcast::Sender<BusEvent>,
}

impl InProcessBus {
    /// Create a new in-process bus with the given bounded subscriber buffer capacity.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity.max(1));
        Self { tx }
    }

    /// Publish a validated content-free event to local subscribers.
    /// Returns the number of active subscribers that received the event.
    pub fn publish(&self, event: BusEvent) -> Result<usize, BusError> {
        event.validate()?;
        Ok(self.tx.send(event).unwrap_or(0))
    }

    /// Subscribe to events published on this bus.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<BusEvent> {
        self.tx.subscribe()
    }
}

impl Default for InProcessBus {
    fn default() -> Self {
        Self::new(DEFAULT_BUS_CAPACITY)
    }
}

/// Multi-node event bus backed by PostgreSQL `LISTEN/NOTIFY`.
#[cfg(feature = "postgres")]
#[derive(Clone)]
pub struct PostgresBus {
    pool: sqlx::PgPool,
    channel: String,
    tx: broadcast::Sender<BusEvent>,
}

#[cfg(feature = "postgres")]
impl std::fmt::Debug for PostgresBus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PostgresBus")
            .field("channel", &self.channel)
            .field("receivers", &self.tx.receiver_count())
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "postgres")]
impl PostgresBus {
    /// Create a new PostgreSQL `LISTEN/NOTIFY` bus after validating `channel`.
    pub fn new(
        pool: sqlx::PgPool,
        channel: impl Into<String>,
        capacity: usize,
    ) -> Result<Self, BusError> {
        let channel = channel.into();
        validate_channel_name(&channel)?;
        let (tx, _) = broadcast::channel(capacity.max(1));
        Ok(Self { pool, channel, tx })
    }

    /// Return the validated channel name.
    #[must_use]
    pub fn channel(&self) -> &str {
        &self.channel
    }

    /// Subscribe to decoded events received from PostgreSQL `LISTEN` notifications.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<BusEvent> {
        self.tx.subscribe()
    }

    /// Encode and emit a content-free event via `SELECT pg_notify($1, $2)`.
    pub async fn publish(&self, event: &BusEvent) -> Result<(), BusError> {
        let payload = event.encode_json()?;
        sqlx::query("SELECT pg_notify($1, $2)")
            .bind(&self.channel)
            .bind(&payload)
            .execute(&self.pool)
            .await
            .map_err(|e| BusError::Database(e.to_string()))?;
        Ok(())
    }

    /// Spawn a background `PgListener` task with exponential reconnect backoff (250ms..10s)
    /// that stops cleanly when `stop_rx` observes `true` or is dropped.
    #[must_use]
    pub fn spawn_listener(
        self,
        mut stop_rx: tokio::sync::watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut backoff = std::time::Duration::from_millis(250);
            let max_backoff = std::time::Duration::from_secs(10);

            loop {
                if *stop_rx.borrow() {
                    break;
                }

                let mut listener = match sqlx::postgres::PgListener::connect_with(&self.pool).await
                {
                    Ok(l) => l,
                    Err(err) => {
                        tracing::warn!(
                            channel = %self.channel,
                            error = %err,
                            backoff_ms = backoff.as_millis() as u64,
                            "postgres bus listener connect failed; retrying"
                        );
                        if wait_backoff_or_stop(backoff, &mut stop_rx).await {
                            break;
                        }
                        backoff = (backoff * 2).min(max_backoff);
                        continue;
                    }
                };

                if let Err(err) = listener.listen(&self.channel).await {
                    tracing::warn!(
                        channel = %self.channel,
                        error = %err,
                        backoff_ms = backoff.as_millis() as u64,
                        "postgres bus LISTEN failed; retrying"
                    );
                    if wait_backoff_or_stop(backoff, &mut stop_rx).await {
                        break;
                    }
                    backoff = (backoff * 2).min(max_backoff);
                    continue;
                }

                backoff = std::time::Duration::from_millis(250);
                tracing::info!(channel = %self.channel, "postgres LISTEN/NOTIFY bus connected");

                loop {
                    tokio::select! {
                        biased;
                        changed = stop_rx.changed() => {
                            if changed.is_err() || *stop_rx.borrow() {
                                return;
                            }
                        }
                        notif = listener.recv() => {
                            match notif {
                                Ok(msg) => {
                                    match BusEvent::decode_json(msg.payload()) {
                                        Ok(event) => {
                                            let _ = self.tx.send(event);
                                        }
                                        Err(err) => {
                                            tracing::warn!(
                                                channel = %self.channel,
                                                error = %err,
                                                "dropping invalid postgres bus payload"
                                            );
                                        }
                                    }
                                }
                                Err(err) => {
                                    tracing::warn!(
                                        channel = %self.channel,
                                        error = %err,
                                        "postgres bus listener disconnected; reconnecting"
                                    );
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        })
    }
}

#[cfg(feature = "postgres")]
async fn wait_backoff_or_stop(
    backoff: std::time::Duration,
    stop_rx: &mut tokio::sync::watch::Receiver<bool>,
) -> bool {
    tokio::select! {
        biased;
        changed = stop_rx.changed() => changed.is_err() || *stop_rx.borrow(),
        () = tokio::time::sleep(backoff) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_name_validation_accepts_valid_and_rejects_unsafe() {
        assert!(validate_channel_name("stentor_events").is_ok());
        assert!(validate_channel_name("_internal_1").is_ok());
        assert!(validate_channel_name(&"a".repeat(63)).is_ok());

        for bad in [
            "",
            "1starts_with_digit",
            "has-hyphen",
            "has space",
            "events; DROP TABLE accounts;--",
            "schema.channel",
            &"a".repeat(64),
        ] {
            assert!(
                validate_channel_name(bad).is_err(),
                "expected channel '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn bus_events_roundtrip_and_reject_unknown_or_plaintext_fields() {
        let dev = DeviceId::new_v7();
        let acc = AccountId::new_v7();
        let grp = ConversationId::new_v7();

        let events = [
            BusEvent::MailboxWake { device_id: dev },
            BusEvent::CallWake {
                account_id: acc,
                device_id: dev,
                call_id: "call_01HXYZ:abc-1".into(),
            },
            BusEvent::SfuRoomEvent {
                group_id: grp,
                kind: "participant_joined".into(),
            },
            BusEvent::PresenceUpdate {
                account_id: acc,
                online: true,
            },
        ];

        for ev in &events {
            let encoded = ev.encode_json().expect("encode");
            let decoded = BusEvent::decode_json(&encoded).expect("decode");
            assert_eq!(&decoded, ev);
            assert!(!encoded.contains("plaintext"));
            assert!(!encoded.contains("body"));
            assert!(!encoded.contains("message"));
        }

        let injected = format!(r#"{{"type":"mailbox_wake","device_id":"{dev}","body":"secret"}}"#);
        assert!(BusEvent::decode_json(&injected).is_err());

        let bad_call = BusEvent::CallWake {
            account_id: acc,
            device_id: dev,
            call_id: "secret plaintext message".into(),
        };
        assert!(bad_call.encode_json().is_err());

        let oversized = "x".repeat(MAX_BUS_PAYLOAD_BYTES + 1);
        assert!(BusEvent::decode_json(&oversized).is_err());
    }

    #[test]
    fn in_process_bus_pub_sub_delivers_events() {
        let bus = InProcessBus::new(8);
        let mut rx = bus.subscribe();
        let event = BusEvent::PresenceUpdate {
            account_id: AccountId::new_v7(),
            online: false,
        };
        assert_eq!(bus.publish(event.clone()).expect("publish"), 1);
        assert_eq!(rx.try_recv().expect("recv"), event);
    }
}
