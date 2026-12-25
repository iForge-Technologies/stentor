//! Encrypted snapshot persistence for `openmls_rust_crypto::MemoryStorage`.
//!
//! Serializes OpenMLS provider key-value entries, device identity metadata, and
//! known group IDs using JSON + base64, then seals the entire payload with
//! [`KeyStoreCipher`] (`XChaCha20-Poly1305`) and zeroizes the plaintext buffer.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use openmls_rust_crypto::MemoryStorage;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use stentor_core::{AccountId, ConversationId, DeviceId, RngSource};
use zeroize::Zeroizing;

use crate::keystore::KeyStoreCipher;
use crate::mls::MlsError;

/// Domain-separated AAD bound to encrypted MLS state envelopes.
pub const MLS_STATE_AAD: &[u8] = b"stentor:mls-state:v1";

/// Serializable snapshot of an [`crate::mls::MlsClient`] state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MlsStateSnapshot {
    /// Snapshot schema version.
    pub version: u32,
    /// Owning account ID bytes (base64).
    pub account_id: String,
    /// Owning device ID bytes (base64).
    pub device_id: String,
    /// Optional device Ed25519 signature public key bytes (base64).
    /// Allows restoring a client even before it has joined any group.
    #[serde(default)]
    pub signer_pub_key: Option<String>,
    /// Known MLS group conversation IDs (base64 of 16-byte IDs).
    pub group_ids: Vec<String>,
    /// OpenMLS `MemoryStorage` key-value map (`base64(key) -> base64(value)`).
    pub storage_entries: HashMap<String, String>,
}

impl MlsStateSnapshot {
    /// Capture an OpenMLS `MemoryStorage` and identity metadata into a snapshot.
    pub fn capture(
        account_id: AccountId,
        device_id: DeviceId,
        signer_pub_key: &[u8],
        group_ids: impl IntoIterator<Item = ConversationId>,
        storage: &MemoryStorage,
    ) -> Result<Self, MlsError> {
        let guard = storage
            .values
            .read()
            .map_err(|_| MlsError::Storage("storage lock poisoned".to_string()))?;
        let mut storage_entries = HashMap::with_capacity(guard.len());
        for (k, v) in guard.iter() {
            storage_entries.insert(STANDARD.encode(k), STANDARD.encode(v));
        }
        let encoded_groups = group_ids
            .into_iter()
            .map(|id| STANDARD.encode(id.as_bytes()))
            .collect();
        Ok(Self {
            version: 1,
            account_id: STANDARD.encode(account_id.as_bytes()),
            device_id: STANDARD.encode(device_id.as_bytes()),
            signer_pub_key: Some(STANDARD.encode(signer_pub_key)),
            group_ids: encoded_groups,
            storage_entries,
        })
    }

    /// Decode the optional persisted device signature public key bytes.
    pub fn decode_signer_pub_key(&self) -> Result<Option<Vec<u8>>, MlsError> {
        self.signer_pub_key
            .as_deref()
            .map(|b64| {
                STANDARD
                    .decode(b64)
                    .map_err(|e| MlsError::Storage(format!("invalid signer_pub_key base64: {e}")))
            })
            .transpose()
    }

    /// Restore OpenMLS `MemoryStorage` entries from this snapshot.
    pub fn restore_storage(&self, storage: &MemoryStorage) -> Result<(), MlsError> {
        if self.version != 1 {
            return Err(MlsError::Storage(format!(
                "unsupported MLS snapshot version: {}",
                self.version
            )));
        }
        let mut guard = storage
            .values
            .write()
            .map_err(|_| MlsError::Storage("storage lock poisoned".to_string()))?;
        guard.clear();
        for (k_b64, v_b64) in &self.storage_entries {
            let k = STANDARD
                .decode(k_b64)
                .map_err(|e| MlsError::Storage(format!("invalid storage key base64: {e}")))?;
            let v = STANDARD
                .decode(v_b64)
                .map_err(|e| MlsError::Storage(format!("invalid storage value base64: {e}")))?;
            guard.insert(k, v);
        }
        Ok(())
    }

    /// Decode the owning [`AccountId`].
    pub fn decode_account_id(&self) -> Result<AccountId, MlsError> {
        let bytes = STANDARD
            .decode(&self.account_id)
            .map_err(|e| MlsError::Storage(format!("invalid account_id base64: {e}")))?;
        AccountId::try_from_slice(&bytes)
            .map_err(|e| MlsError::Storage(format!("invalid account_id: {e}")))
    }

    /// Decode the owning [`DeviceId`].
    pub fn decode_device_id(&self) -> Result<DeviceId, MlsError> {
        let bytes = STANDARD
            .decode(&self.device_id)
            .map_err(|e| MlsError::Storage(format!("invalid device_id base64: {e}")))?;
        DeviceId::try_from_slice(&bytes)
            .map_err(|e| MlsError::Storage(format!("invalid device_id: {e}")))
    }

    /// Decode all stored [`ConversationId`] group identifiers.
    pub fn decode_group_ids(&self) -> Result<Vec<ConversationId>, MlsError> {
        let mut out = Vec::with_capacity(self.group_ids.len());
        for g_b64 in &self.group_ids {
            let bytes = STANDARD
                .decode(g_b64)
                .map_err(|e| MlsError::Storage(format!("invalid group_id base64: {e}")))?;
            let id = ConversationId::try_from_slice(&bytes)
                .map_err(|e| MlsError::Storage(format!("invalid group_id: {e}")))?;
            out.push(id);
        }
        Ok(out)
    }

    /// Serialize and seal this snapshot with [`KeyStoreCipher`], zeroizing the plaintext buffer.
    pub fn seal(&self, cipher: &KeyStoreCipher, rng: &dyn RngSource) -> Result<Vec<u8>, MlsError> {
        let json =
            Zeroizing::new(serde_json::to_vec(self).map_err(|e| MlsError::Storage(e.to_string()))?);
        cipher
            .seal(rng, MLS_STATE_AAD, &json)
            .map_err(|e| MlsError::Storage(e.to_string()))
    }

    /// Open and deserialize a sealed snapshot envelope, zeroizing the plaintext buffer.
    pub fn open(cipher: &KeyStoreCipher, envelope: &[u8]) -> Result<Self, MlsError> {
        let json = Zeroizing::new(
            cipher
                .open(MLS_STATE_AAD, envelope)
                .map_err(|e| MlsError::Storage(e.to_string()))?,
        );
        serde_json::from_slice(&json).map_err(|e| MlsError::Storage(e.to_string()))
    }
}
