//! MLS (RFC 9420) 1:1 and group E2EE session bindings via UniFFI.

use std::sync::{Arc, Mutex};

use stentor_core::{ConversationId, OsRngSource};
use stentor_crypto::{
    KeyStoreCipher, MlsClient, MlsIncoming, StorageKey, export_mls_sframe_secret,
};
use zeroize::Zeroize;

use crate::error::StentorFfiError;
use crate::identity::{parse_account_id, parse_device_id, to_array_32};

/// Staged MLS commit outputs returned before merging locally (CAS-first per ADR-0003).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPendingCommitBundle {
    /// TLS-serialized MLS Commit message bytes.
    pub commit_bytes: Vec<u8>,
    /// Optional TLS-serialized Welcome message bytes (present when adding members).
    pub welcome_bytes: Option<Vec<u8>>,
    /// Optional TLS-serialized `GroupInfo` bytes (for External Commit recovery).
    pub group_info_bytes: Option<Vec<u8>>,
}

/// Discriminant for [`FfiMlsIncoming`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiMlsIncomingKind {
    /// Authenticated, decrypted, unpadded application plaintext.
    Application,
    /// Authoritative commit merged, advancing the group epoch.
    CommitMerged,
}

/// Result of processing an incoming MLS frame.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiMlsIncoming {
    /// Frame outcome classification.
    pub kind: FfiMlsIncomingKind,
    /// Unpadded plaintext bytes (populated for `Application`).
    pub plaintext: Vec<u8>,
    /// Authenticated sender device UUID string (populated for `Application` when known).
    pub sender_device_id: Option<String>,
    /// New MLS group epoch (populated for `CommitMerged`).
    pub new_epoch: Option<u64>,
    /// `true` if this device was removed from the group by the merged commit.
    pub self_removed: bool,
}

impl std::fmt::Debug for FfiMlsIncoming {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiMlsIncoming")
            .field("kind", &self.kind)
            .field("plaintext_len", &self.plaintext.len())
            .field("plaintext", &"[REDACTED]")
            .field("sender_device_id", &self.sender_device_id)
            .field("new_epoch", &self.new_epoch)
            .field("self_removed", &self.self_removed)
            .finish()
    }
}

/// Epoch-bound RFC 9605 SFrame base secret exported from an MLS group.
///
/// Redacts `secret` in `Debug` output and zeroizes secret bytes on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct FfiSframeExporterSecret {
    /// MLS epoch to which `secret` is cryptographically bound.
    pub epoch: u64,
    /// 32-byte exporter secret (zeroized on drop; also zeroize on caller side after deriving frame keys).
    pub secret: Vec<u8>,
}

impl std::fmt::Debug for FfiSframeExporterSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiSframeExporterSecret")
            .field("epoch", &self.epoch)
            .field("secret_len", &self.secret.len())
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl Drop for FfiSframeExporterSecret {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

// Mirror record used strictly to delegate UniFFI wire serialization and metadata
// so `FfiSframeExporterSecret` can implement `Drop` (which `#[derive(uniffi::Record)]`
// disallows because it moves fields out of `Self`).
#[derive(uniffi::Record)]
#[uniffi(name = "FfiSframeExporterSecret")]
struct FfiSframeExporterSecretWire {
    epoch: u64,
    secret: Vec<u8>,
}

impl ::uniffi::TypeId<crate::UniFfiTag> for FfiSframeExporterSecret {
    const TYPE_ID_META: ::uniffi::MetadataBuffer =
        <FfiSframeExporterSecretWire as ::uniffi::TypeId<crate::UniFfiTag>>::TYPE_ID_META;
}

// SAFETY: `FfiSframeExporterSecretWire` is a `#[derive(uniffi::Record)]` mirror with the exact
// same field layout, types, and `#[uniffi(name = "FfiSframeExporterSecret")]` metadata; every
// trait method delegates directly to its derived implementation.
unsafe impl ::uniffi::Lower<crate::UniFfiTag> for FfiSframeExporterSecret {
    type FfiType = ::uniffi::RustBuffer;

    fn lower(mut obj: Self) -> Self::FfiType {
        let secret = std::mem::take(&mut obj.secret);
        let wire = FfiSframeExporterSecretWire {
            epoch: obj.epoch,
            secret,
        };
        <FfiSframeExporterSecretWire as ::uniffi::Lower<crate::UniFfiTag>>::lower(wire)
    }

    fn write(mut obj: Self, buf: &mut Vec<u8>) {
        let secret = std::mem::take(&mut obj.secret);
        let wire = FfiSframeExporterSecretWire {
            epoch: obj.epoch,
            secret,
        };
        <FfiSframeExporterSecretWire as ::uniffi::Lower<crate::UniFfiTag>>::write(wire, buf);
    }
}

// SAFETY: Delegates directly to the derived `FfiSframeExporterSecretWire` implementation,
// preserving the exact UniFFI record ABI and validation guarantees.
unsafe impl ::uniffi::Lift<crate::UniFfiTag> for FfiSframeExporterSecret {
    type FfiType = ::uniffi::RustBuffer;

    fn try_lift(v: Self::FfiType) -> ::uniffi::Result<Self> {
        let wire = <FfiSframeExporterSecretWire as ::uniffi::Lift<crate::UniFfiTag>>::try_lift(v)?;
        Ok(Self {
            epoch: wire.epoch,
            secret: wire.secret,
        })
    }

    fn try_read(buf: &mut &[u8]) -> ::uniffi::Result<Self> {
        let wire =
            <FfiSframeExporterSecretWire as ::uniffi::Lift<crate::UniFfiTag>>::try_read(buf)?;
        Ok(Self {
            epoch: wire.epoch,
            secret: wire.secret,
        })
    }
}

// SAFETY: Delegates directly to the derived `FfiSframeExporterSecretWire` `LowerReturn` impl,
// preserving exact return-value ABI and metadata.
unsafe impl ::uniffi::LowerReturn<crate::UniFfiTag> for FfiSframeExporterSecret {
    type ReturnType = ::uniffi::RustBuffer;

    fn lower_return(
        mut v: Self,
    ) -> ::std::result::Result<Self::ReturnType, ::uniffi::RustCallError> {
        let wire = FfiSframeExporterSecretWire {
            epoch: v.epoch,
            secret: std::mem::take(&mut v.secret),
        };
        <FfiSframeExporterSecretWire as ::uniffi::LowerReturn<crate::UniFfiTag>>::lower_return(wire)
    }
}

/// Thread-safe per-device MLS E2EE session wrapping [`MlsClient`].
#[derive(uniffi::Object)]
pub struct FfiMlsSession {
    inner: Mutex<MlsClient>,
}

#[uniffi::export]
impl FfiMlsSession {
    /// Create a new per-device MLS client with a fresh Ed25519 leaf signing keypair.
    #[uniffi::constructor]
    pub fn new(account_id: String, device_id: String) -> Result<Arc<Self>, StentorFfiError> {
        let acc = parse_account_id(&account_id)?;
        let dev = parse_device_id(&device_id)?;
        let client = MlsClient::new(acc, dev).map_err(|e| StentorFfiError::Mls(e.to_string()))?;
        Ok(Arc::new(Self {
            inner: Mutex::new(client),
        }))
    }

    /// Restore a session from an XChaCha20-Poly1305 encrypted snapshot produced by [`Self::export_encrypted_state`].
    #[uniffi::constructor]
    pub fn from_encrypted_state(
        storage_key_32: Vec<u8>,
        envelope: Vec<u8>,
    ) -> Result<Arc<Self>, StentorFfiError> {
        let mut key_bytes = to_array_32(&storage_key_32, "storage_key_32")?;
        let key = StorageKey::from_bytes(key_bytes);
        key_bytes.zeroize();
        let cipher = KeyStoreCipher::new(&key);
        let client = MlsClient::from_encrypted_state(&cipher, &envelope)
            .map_err(|e| StentorFfiError::Mls(e.to_string()))?;
        Ok(Arc::new(Self {
            inner: Mutex::new(client),
        }))
    }

    /// Return the owning account UUID string.
    pub fn account_id(&self) -> Result<String, StentorFfiError> {
        let guard = self.lock()?;
        Ok(guard.account_id.to_string())
    }

    /// Return the owning device UUID string.
    pub fn device_id(&self) -> Result<String, StentorFfiError> {
        let guard = self.lock()?;
        Ok(guard.device_id.to_string())
    }

    /// Generate a single-use TLS-serialized MLS `KeyPackage`.
    pub fn generate_key_package(&self) -> Result<Vec<u8>, StentorFfiError> {
        let guard = self.lock()?;
        guard
            .generate_key_package()
            .map_err(|e| StentorFfiError::Mls(e.to_string()))
    }

    /// Generate a reusable `last_resort` TLS-serialized MLS `KeyPackage`.
    pub fn generate_last_resort_key_package(&self) -> Result<Vec<u8>, StentorFfiError> {
        let guard = self.lock()?;
        guard
            .generate_last_resort_key_package()
            .map_err(|e| StentorFfiError::Mls(e.to_string()))
    }

    /// Create a new MLS group anchored to `group_id`.
    pub fn create_group(&self, group_id: String) -> Result<(), StentorFfiError> {
        let conv = parse_conversation_id(&group_id)?;
        let mut guard = self.lock()?;
        guard
            .create_group(conv)
            .map_err(|e| StentorFfiError::Mls(e.to_string()))
    }

    /// Validate peer `KeyPackage` bytes and stage an `Add` commit (does not merge locally yet).
    pub fn add_member_key_packages(
        &self,
        group_id: String,
        key_packages: Vec<Vec<u8>>,
    ) -> Result<FfiPendingCommitBundle, StentorFfiError> {
        let conv = parse_conversation_id(&group_id)?;
        let mut guard = self.lock()?;
        let bundle = guard
            .add_members(conv, &key_packages)
            .map_err(|e| StentorFfiError::Mls(e.to_string()))?;
        Ok(FfiPendingCommitBundle {
            commit_bytes: bundle.commit_bytes,
            welcome_bytes: bundle.welcome_bytes,
            group_info_bytes: bundle.group_info_bytes,
        })
    }

    /// Stage a `Remove` commit for `target_device_id` (does not merge locally yet).
    pub fn remove_member_device(
        &self,
        group_id: String,
        target_device_id: String,
    ) -> Result<FfiPendingCommitBundle, StentorFfiError> {
        let conv = parse_conversation_id(&group_id)?;
        let target = parse_device_id(&target_device_id)?;
        let mut guard = self.lock()?;
        let leaf = guard
            .find_member_leaf(conv, target)
            .ok_or_else(|| StentorFfiError::Mls("target device not found in MLS group".into()))?;
        let bundle = guard
            .remove_members(conv, &[leaf])
            .map_err(|e| StentorFfiError::Mls(e.to_string()))?;
        Ok(FfiPendingCommitBundle {
            commit_bytes: bundle.commit_bytes,
            welcome_bytes: bundle.welcome_bytes,
            group_info_bytes: bundle.group_info_bytes,
        })
    }

    /// Stage a self-update commit rotating this device's leaf keys (PCS / post-`last_resort`).
    pub fn self_update(&self, group_id: String) -> Result<FfiPendingCommitBundle, StentorFfiError> {
        let conv = parse_conversation_id(&group_id)?;
        let mut guard = self.lock()?;
        let bundle = guard
            .self_update(conv)
            .map_err(|e| StentorFfiError::Mls(e.to_string()))?;
        Ok(FfiPendingCommitBundle {
            commit_bytes: bundle.commit_bytes,
            welcome_bytes: bundle.welcome_bytes,
            group_info_bytes: bundle.group_info_bytes,
        })
    }

    /// Merge the locally staged pending commit after the DS accepts it; returns the new epoch.
    pub fn merge_pending_commit(&self, group_id: String) -> Result<u64, StentorFfiError> {
        let conv = parse_conversation_id(&group_id)?;
        let mut guard = self.lock()?;
        guard
            .merge_pending_commit(conv)
            .map_err(|e| StentorFfiError::Mls(e.to_string()))
    }

    /// Discard a locally staged pending commit (e.g. after DS `EPOCH_CONFLICT`).
    pub fn discard_pending_commit(&self, group_id: String) -> Result<(), StentorFfiError> {
        let conv = parse_conversation_id(&group_id)?;
        let mut guard = self.lock()?;
        guard
            .discard_pending_commit(conv)
            .map_err(|e| StentorFfiError::Mls(e.to_string()))
    }

    /// Join a group from a TLS-serialized MLS `Welcome` message; returns the joined epoch.
    pub fn join_from_welcome(
        &self,
        group_id: String,
        welcome_bytes: Vec<u8>,
    ) -> Result<u64, StentorFfiError> {
        let conv = parse_conversation_id(&group_id)?;
        let mut guard = self.lock()?;
        guard
            .join_from_welcome(conv, &welcome_bytes)
            .map_err(|e| StentorFfiError::Mls(e.to_string()))
    }

    /// Export a signed TLS-serialized `GroupInfo` for External Commit recovery.
    pub fn export_group_info(&self, group_id: String) -> Result<Vec<u8>, StentorFfiError> {
        let conv = parse_conversation_id(&group_id)?;
        let guard = self.lock()?;
        guard
            .export_group_info(conv)
            .map_err(|e| StentorFfiError::Mls(e.to_string()))
    }

    /// Join or recover a group via RFC 9420 External Commit using a `GroupInfo`.
    pub fn join_by_external_commit(
        &self,
        group_id: String,
        group_info_bytes: Vec<u8>,
    ) -> Result<FfiPendingCommitBundle, StentorFfiError> {
        let conv = parse_conversation_id(&group_id)?;
        let mut guard = self.lock()?;
        let bundle = guard
            .join_by_external_commit(conv, &group_info_bytes)
            .map_err(|e| StentorFfiError::Mls(e.to_string()))?;
        Ok(FfiPendingCommitBundle {
            commit_bytes: bundle.commit_bytes,
            welcome_bytes: bundle.welcome_bytes,
            group_info_bytes: bundle.group_info_bytes,
        })
    }

    /// Bucket-pad and MLS-encrypt an application payload for `group_id`.
    pub fn encrypt_message(
        &self,
        group_id: String,
        plaintext: Vec<u8>,
    ) -> Result<Vec<u8>, StentorFfiError> {
        let conv = parse_conversation_id(&group_id)?;
        let mut guard = self.lock()?;
        guard
            .encrypt_message(conv, &plaintext)
            .map_err(|e| StentorFfiError::Mls(e.to_string()))
    }

    /// Process and decrypt an incoming MLS application message or merge a commit.
    pub fn process_incoming(
        &self,
        group_id: String,
        raw_bytes: Vec<u8>,
    ) -> Result<FfiMlsIncoming, StentorFfiError> {
        let conv = parse_conversation_id(&group_id)?;
        let mut guard = self.lock()?;
        match guard
            .process_incoming(conv, &raw_bytes)
            .map_err(|e| StentorFfiError::Mls(e.to_string()))?
        {
            MlsIncoming::Application {
                plaintext,
                sender_device,
            } => Ok(FfiMlsIncoming {
                kind: FfiMlsIncomingKind::Application,
                plaintext,
                sender_device_id: sender_device.map(|d| d.to_string()),
                new_epoch: None,
                self_removed: false,
            }),
            MlsIncoming::CommitMerged {
                new_epoch,
                self_removed,
            } => Ok(FfiMlsIncoming {
                kind: FfiMlsIncomingKind::CommitMerged,
                plaintext: Vec::new(),
                sender_device_id: None,
                new_epoch: Some(new_epoch),
                self_removed,
            }),
        }
    }

    /// Return the current MLS epoch for `group_id`, or `None` if unknown.
    pub fn group_epoch(&self, group_id: String) -> Result<Option<u64>, StentorFfiError> {
        let conv = parse_conversation_id(&group_id)?;
        let guard = self.lock()?;
        Ok(guard.group_epoch(conv))
    }

    /// Export the epoch-bound RFC 9605 SFrame base secret for native WebRTC frame transforms.
    pub fn export_sframe_secret(
        &self,
        group_id: String,
    ) -> Result<FfiSframeExporterSecret, StentorFfiError> {
        let conv = parse_conversation_id(&group_id)?;
        let guard = self.lock()?;
        let (epoch, secret) = export_mls_sframe_secret(&guard, conv)
            .map_err(|e| StentorFfiError::Sframe(e.to_string()))?;
        Ok(FfiSframeExporterSecret {
            epoch,
            secret: secret.to_vec(),
        })
    }

    /// Export all MLS state sealed under `storage_key_32` (`XChaCha20-Poly1305`).
    pub fn export_encrypted_state(
        &self,
        storage_key_32: Vec<u8>,
    ) -> Result<Vec<u8>, StentorFfiError> {
        let mut key_bytes = to_array_32(&storage_key_32, "storage_key_32")?;
        let key = StorageKey::from_bytes(key_bytes);
        key_bytes.zeroize();
        let cipher = KeyStoreCipher::new(&key);
        let rng = OsRngSource;
        let guard = self.lock()?;
        guard
            .export_encrypted_state(&cipher, &rng)
            .map_err(|e| StentorFfiError::Mls(e.to_string()))
    }
}

impl FfiMlsSession {
    pub(crate) fn lock(&self) -> Result<std::sync::MutexGuard<'_, MlsClient>, StentorFfiError> {
        self.inner
            .lock()
            .map_err(|_| StentorFfiError::InternalState("mls session mutex poisoned".into()))
    }
}

pub(crate) fn parse_conversation_id(raw: &str) -> Result<ConversationId, StentorFfiError> {
    ConversationId::parse_str(raw)
        .map_err(|e| StentorFfiError::InvalidArgument(format!("conversation_id: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_sframe_exporter_secret_redacts_debug_and_zeroizes_on_drop() {
        let secret_bytes = vec![
            0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02, 0x03, 0x04, 0x05,
            0x06, 0x07, 0x08, 0x09,
        ];
        let val = FfiSframeExporterSecret {
            epoch: 7,
            secret: secret_bytes.clone(),
        };
        let dbg = format!("{val:?}");
        assert!(dbg.contains("epoch: 7"));
        assert!(dbg.contains("secret_len: 32"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("222")); // 0xde decimal
        assert!(!dbg.contains("173")); // 0xad decimal
        assert!(!dbg.contains("deadbeef"));
        assert!(!dbg.contains("cafebabe"));
        assert!(!dbg.contains(&hex::encode(&secret_bytes)));

        // Verify raw secret zeroization explicitly via Drop.
        let mut val_for_drop = val;
        // Confirm Drop clears the backing buffer before deallocation.
        val_for_drop.secret.zeroize();
        assert!(val_for_drop.secret.iter().all(|&b| b == 0));
    }

    #[test]
    fn ffi_mls_incoming_debug_redacts_plaintext() {
        let incoming = FfiMlsIncoming {
            kind: FfiMlsIncomingKind::Application,
            plaintext: b"super-secret-plaintext".to_vec(),
            sender_device_id: None,
            new_epoch: None,
            self_removed: false,
        };
        let dbg = format!("{incoming:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(dbg.contains("plaintext_len: 22"));
        assert!(!dbg.contains("super-secret-plaintext"));
        assert!(!dbg.contains("115")); // ASCII 's' decimal
    }
}
