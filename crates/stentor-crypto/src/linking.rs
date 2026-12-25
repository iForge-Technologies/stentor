//! Multi-device QR linking ephemeral channel (X25519 + HKDF-SHA256 + XChaCha20-Poly1305)
//! and bounded recent history-sync snapshot envelope.

use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use stentor_core::{ConversationId, DeviceId, MessageId, RngSource};
use thiserror::Error;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::identity::DeviceCertificate;
use crate::keystore::{KeyStoreCipher, StorageKey};

const LINK_HKDF_INFO: &[u8] = b"stentor:device-link-channel:v1";
const LINK_AAD: &[u8] = b"stentor:device-link:v1";

/// Maximum plaintext bytes allowed in a single Phase 3 recent history-sync chunk.
pub const MAX_HISTORY_CHUNK_BYTES: usize = 512 * 1024;

/// Errors raised during QR device linking or history-sync encryption.
#[derive(Debug, Error)]
pub enum LinkingError {
    /// RNG failure.
    #[error("rng error: {0}")]
    Rng(String),
    /// Key derivation failed.
    #[error("hkdf expand failed")]
    Kdf,
    /// Serialization error.
    #[error("serialization error: {0}")]
    Codec(String),
    /// AEAD sealing or opening failed.
    #[error("linking channel crypto error: {0}")]
    Crypto(String),
    /// History chunk exceeded policy limit.
    #[error("history chunk exceeds cap of {MAX_HISTORY_CHUNK_BYTES} bytes")]
    ChunkTooLarge,
}

/// Public QR payload displayed by a new device awaiting authorization.
#[derive(Clone, Serialize, Deserialize)]
pub struct LinkingQrPayload {
    /// Ephemeral X25519 public key (32 bytes).
    pub ephemeral_pk: Vec<u8>,
    /// One-time random pairing token (16 bytes).
    pub pairing_token: Vec<u8>,
    /// Server endpoint URL hint.
    pub endpoint: String,
    /// New device identifier requesting linkage.
    pub new_device_id: DeviceId,
    /// New device Ed25519 signing public key (32 bytes).
    pub new_device_signing_pk: Vec<u8>,
}

impl std::fmt::Debug for LinkingQrPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkingQrPayload")
            .field("ephemeral_pk", &self.ephemeral_pk)
            .field("pairing_token", &"[REDACTED]")
            .field("endpoint", &self.endpoint)
            .field("new_device_id", &self.new_device_id)
            .field("new_device_signing_pk", &self.new_device_signing_pk)
            .finish()
    }
}

/// Ephemeral device-linking session side.
pub struct LinkingSession {
    secret: StaticSecret,
    /// Public X25519 key (32 bytes).
    pub public_key: [u8; 32],
}

impl LinkingSession {
    /// Generate a fresh ephemeral X25519 keypair.
    pub fn generate(rng: &dyn RngSource) -> Result<Self, LinkingError> {
        let mut raw = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *raw)
            .map_err(|e| LinkingError::Rng(e.to_string()))?;
        let secret = StaticSecret::from(*raw);
        let public_key = PublicKey::from(&secret).to_bytes();
        Ok(Self { secret, public_key })
    }

    /// Derive the shared symmetric channel key with `peer_pk` and `pairing_token`.
    pub fn derive_channel_key(
        &self,
        peer_pk: &[u8; 32],
        pairing_token: &[u8],
    ) -> Result<StorageKey, LinkingError> {
        let peer = PublicKey::from(*peer_pk);
        let shared = Zeroizing::new(self.secret.diffie_hellman(&peer).to_bytes());
        let hk = Hkdf::<Sha256>::new(Some(pairing_token), &*shared);
        let mut okm = Zeroizing::new([0u8; 32]);
        hk.expand(LINK_HKDF_INFO, &mut *okm)
            .map_err(|_| LinkingError::Kdf)?;
        Ok(StorageKey::from_bytes(*okm))
    }
}

/// Bounded message entry transferred during Phase 3 history sync v0.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEntry {
    /// Logical conversation identifier.
    pub conversation_id: ConversationId,
    /// Original client message ID.
    pub client_msg_id: MessageId,
    /// Sender label or account UUID string.
    pub sender_id: String,
    /// Plaintext UTF-8 message body (protected by the E2EE linking channel).
    pub plaintext: Vec<u8>,
    /// Message timestamp (ms).
    pub server_ts_ms: u64,
}

impl std::fmt::Debug for HistoryEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HistoryEntry")
            .field("conversation_id", &self.conversation_id)
            .field("client_msg_id", &self.client_msg_id)
            .field("sender_id", &self.sender_id)
            .field("plaintext_len", &self.plaintext.len())
            .field("plaintext", &"[REDACTED]")
            .field("server_ts_ms", &self.server_ts_ms)
            .finish()
    }
}

/// Authenticated payload sent from an existing device to a newly linked device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkTransferPayload {
    /// Signed certificate authorizing the new device under the account identity key.
    pub certificate: DeviceCertificate,
    /// Bounded window of recent history entries.
    pub recent_history: Vec<HistoryEntry>,
}

/// Encrypt a [`LinkTransferPayload`] over the derived linking channel key.
pub fn seal_link_transfer(
    channel_key: &StorageKey,
    rng: &dyn RngSource,
    payload: &LinkTransferPayload,
) -> Result<Vec<u8>, LinkingError> {
    let raw = Zeroizing::new(
        serde_json::to_vec(payload).map_err(|e| LinkingError::Codec(e.to_string()))?,
    );
    if raw.len() > MAX_HISTORY_CHUNK_BYTES {
        return Err(LinkingError::ChunkTooLarge);
    }
    KeyStoreCipher::new(channel_key)
        .seal(rng, LINK_AAD, &raw)
        .map_err(|e| LinkingError::Crypto(e.to_string()))
}

/// Decrypt and verify a [`LinkTransferPayload`] received from an existing device.
pub fn open_link_transfer(
    channel_key: &StorageKey,
    sealed: &[u8],
) -> Result<LinkTransferPayload, LinkingError> {
    let raw = Zeroizing::new(
        KeyStoreCipher::new(channel_key)
            .open(LINK_AAD, sealed)
            .map_err(|e| LinkingError::Crypto(e.to_string()))?,
    );
    serde_json::from_slice(&raw).map_err(|e| LinkingError::Codec(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::AccountIdentity;
    use stentor_core::{AccountId, SeededRng};

    #[test]
    fn qr_linking_channel_transfers_cert_and_history() {
        let rng = SeededRng::new(55);
        let acc = AccountId::new_v7();
        let new_dev = DeviceId::new_v7();
        let root = AccountIdentity::generate(acc, &rng).expect("root");
        let cert = root.sign_device_certificate(new_dev, [9u8; 32], 100, 10_000);

        let token = [42u8; 16];
        let new_session = LinkingSession::generate(&rng).expect("new");
        let old_session = LinkingSession::generate(&rng).expect("old");

        let k_old = old_session
            .derive_channel_key(&new_session.public_key, &token)
            .expect("k_old");
        let k_new = new_session
            .derive_channel_key(&old_session.public_key, &token)
            .expect("k_new");

        let payload = LinkTransferPayload {
            certificate: cert.clone(),
            recent_history: vec![HistoryEntry {
                conversation_id: ConversationId::new_v7(),
                client_msg_id: MessageId::new_v7(),
                sender_id: acc.to_string(),
                plaintext: b"recent secret history".to_vec(),
                server_ts_ms: 500,
            }],
        };

        let sealed = seal_link_transfer(&k_old, &rng, &payload).expect("seal");
        let opened = open_link_transfer(&k_new, &sealed).expect("open");
        assert_eq!(opened, payload);
        opened
            .certificate
            .verify(acc, Some(&root.public_key_bytes()), 500)
            .expect("cert verifies");
        let entry_dbg = format!("{:?}", opened.recent_history[0]);
        assert!(entry_dbg.contains("[REDACTED]"));
        assert!(!entry_dbg.contains("recent secret history"));
    }
}
