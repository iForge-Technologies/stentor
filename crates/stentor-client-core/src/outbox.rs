//! Durable outbox model for offline-first message delivery and retry.

use serde::{Deserialize, Serialize};
use stentor_core::{ConversationId, MessageId};

/// Lifecycle state of an outbound message queued locally.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutboxState {
    /// Queued locally; waiting to be transmitted or retried.
    Pending,
    /// Server acknowledged durable persistence (`SendResponse`).
    Sent,
}

/// Durable outbound queue entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxItem {
    /// Client-generated idempotency identifier.
    pub client_msg_id: MessageId,
    /// Target conversation/group identifier.
    pub conversation_id: ConversationId,
    /// Opaque encrypted payload bytes.
    pub ciphertext: Vec<u8>,
    /// Number of send attempts performed so far.
    pub attempts: u32,
    /// Creation timestamp (ms).
    pub created_at_ms: u64,
    /// Current outbox state.
    pub state: OutboxState,
}
