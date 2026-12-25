//! Encrypted local store wrapper (`XChaCha20-Poly1305`) and prioritized
//! device-linking queue preventing commit storms across hundreds of groups.

use std::collections::VecDeque;
use stentor_core::{ConversationId, MessageId, RngSource};
use stentor_crypto::{KeyStoreCipher, StorageKey};

use crate::error::{ClientError, Result};
use crate::outbox::OutboxItem;
use crate::store::{LocalMessage, LocalStore};

const MSG_AAD: &[u8; 20] = b"stentor:local-msg:v1";
const OUTBOX_AAD: &[u8; 23] = b"stentor:local-outbox:v1";

fn build_msg_aad(msg_id: MessageId) -> [u8; 36] {
    let mut aad = [0u8; 36];
    aad[..20].copy_from_slice(MSG_AAD);
    aad[20..].copy_from_slice(msg_id.as_bytes());
    aad
}

fn build_outbox_aad(msg_id: MessageId) -> [u8; 39] {
    let mut aad = [0u8; 39];
    aad[..23].copy_from_slice(OUTBOX_AAD);
    aad[23..].copy_from_slice(msg_id.as_bytes());
    aad
}

/// Decorator that encrypts message and outbox payloads with `XChaCha20-Poly1305`
/// before writing to any underlying [`LocalStore`].
pub struct EncryptedLocalStore<S: LocalStore, R: RngSource> {
    inner: S,
    cipher: KeyStoreCipher,
    rng: R,
}

impl<S: LocalStore, R: RngSource> EncryptedLocalStore<S, R> {
    /// Wrap an inner [`LocalStore`] with at-rest AEAD encryption under `key`.
    pub fn new(inner: S, key: &StorageKey, rng: R) -> Self {
        Self {
            inner,
            cipher: KeyStoreCipher::new(key),
            rng,
        }
    }

    /// Borrow the underlying store (e.g. for ciphertext inspection in tests).
    #[must_use]
    pub fn inner(&self) -> &S {
        &self.inner
    }
}

impl<S: LocalStore, R: RngSource> LocalStore for EncryptedLocalStore<S, R> {
    fn get_sync_cursor(&self) -> Result<u64> {
        self.inner.get_sync_cursor()
    }

    fn set_sync_cursor(&self, seq: u64) -> Result<()> {
        self.inner.set_sync_cursor(seq)
    }

    fn put_message(&self, msg: &LocalMessage) -> Result<bool> {
        let aad = build_msg_aad(msg.client_msg_id);
        let sealed = self
            .cipher
            .seal(&self.rng, &aad, &msg.payload)
            .map_err(|e| ClientError::Store(e.to_string()))?;
        let mut enc = msg.clone();
        enc.payload = sealed;
        self.inner.put_message(&enc)
    }

    fn list_messages(&self, conversation_id: ConversationId) -> Result<Vec<LocalMessage>> {
        let raw = self.inner.list_messages(conversation_id)?;
        let mut out = Vec::with_capacity(raw.len());
        for mut m in raw {
            let aad = build_msg_aad(m.client_msg_id);
            m.payload = self
                .cipher
                .open(&aad, &m.payload)
                .map_err(|e| ClientError::Store(e.to_string()))?;
            out.push(m);
        }
        Ok(out)
    }

    fn outbox_enqueue(&self, item: &OutboxItem) -> Result<()> {
        let aad = build_outbox_aad(item.client_msg_id);
        let sealed = self
            .cipher
            .seal(&self.rng, &aad, &item.ciphertext)
            .map_err(|e| ClientError::Store(e.to_string()))?;
        let mut enc = item.clone();
        enc.ciphertext = sealed;
        self.inner.outbox_enqueue(&enc)
    }

    fn outbox_pending(&self) -> Result<Vec<OutboxItem>> {
        let raw = self.inner.outbox_pending()?;
        let mut out = Vec::with_capacity(raw.len());
        for mut item in raw {
            let aad = build_outbox_aad(item.client_msg_id);
            item.ciphertext = self
                .cipher
                .open(&aad, &item.ciphertext)
                .map_err(|e| ClientError::Store(e.to_string()))?;
            out.push(item);
        }
        Ok(out)
    }

    fn outbox_mark_sent(&self, client_msg_id: MessageId) -> Result<()> {
        self.inner.outbox_mark_sent(client_msg_id)
    }
}

/// Prioritized, throttled queue of groups needing a newly linked device added.
///
/// Active/pinned chats drain first; background chats drain in bounded batches
/// so linking a device never bursts hundreds of MLS commits simultaneously.
#[derive(Debug, Default)]
pub struct DeviceLinkQueue {
    high_priority: VecDeque<ConversationId>,
    background: VecDeque<ConversationId>,
}

impl DeviceLinkQueue {
    /// Create an empty link queue.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Schedule a conversation for adding a newly linked device.
    pub fn enqueue(&mut self, conv: ConversationId, high_priority: bool) {
        if high_priority {
            self.high_priority.push_back(conv);
        } else {
            self.background.push_back(conv);
        }
    }

    /// Pop up to `batch_size` conversations (high-priority first).
    pub fn next_batch(&mut self, batch_size: usize) -> Vec<ConversationId> {
        let mut out = Vec::with_capacity(batch_size);
        while out.len() < batch_size {
            if let Some(c) = self.high_priority.pop_front() {
                out.push(c);
            } else if let Some(c) = self.background.pop_front() {
                out.push(c);
            } else {
                break;
            }
        }
        out
    }

    /// Remaining queued conversations across both priority lanes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.high_priority.len() + self.background.len()
    }

    /// True if all queued groups have been processed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::InMemoryLocalStore;
    use stentor_core::{AccountId, DeviceId, SeededRng};

    #[test]
    fn encrypted_local_store_hides_plaintext_at_rest() {
        let rng = SeededRng::new(77);
        let key = StorageKey::generate(&rng).expect("key");
        let store = EncryptedLocalStore::new(InMemoryLocalStore::default(), &key, rng);
        let conv = ConversationId::new_v7();
        let msg = LocalMessage {
            client_msg_id: MessageId::new_v7(),
            conversation_id: conv,
            sender_account: AccountId::new_v7(),
            sender_device: DeviceId::new_v7(),
            mailbox_seq: 1,
            payload: b"SUPER_SECRET_AT_REST".to_vec(),
            server_ts_ms: 42,
        };
        assert!(store.put_message(&msg).expect("put"));

        // Raw underlying store must NOT contain plaintext.
        let raw = store.inner().list_messages(conv).expect("raw list");
        assert!(
            !raw[0]
                .payload
                .windows(20)
                .any(|w| w == b"SUPER_SECRET_AT_REST")
        );

        // Reading back through EncryptedLocalStore decrypts cleanly.
        let dec = store.list_messages(conv).expect("dec list");
        assert_eq!(dec[0].payload, b"SUPER_SECRET_AT_REST");
    }

    #[test]
    fn device_link_queue_drains_priority_first_in_batches() {
        let mut q = DeviceLinkQueue::new();
        let bg1 = ConversationId::new_v7();
        let bg2 = ConversationId::new_v7();
        let hi1 = ConversationId::new_v7();
        q.enqueue(bg1, false);
        q.enqueue(bg2, false);
        q.enqueue(hi1, true);
        assert_eq!(q.next_batch(2), vec![hi1, bg1]);
        assert_eq!(q.next_batch(2), vec![bg2]);
        assert!(q.is_empty());
    }
}
