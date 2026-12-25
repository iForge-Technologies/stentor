//! Pluggable secret storage adapter hook for desktop keychain integration.
//!
//! # Security note
//!
//! [`FileKeychainFallback`] stores opaque byte blobs on disk without hardware
//! or OS-level keychain encryption. It exists purely as a local adapter hook
//! until an OS-native backend (Windows Credential Manager, macOS Keychain, or
//! Linux Secret Service) is wired behind a feature flag.
//!
//! Callers MUST treat fallback storage as unprotected at rest unless they
//! encrypt values client-side before storing them. All in-memory secret buffers
//! are wrapped in [`SecretBytes`], which zeroizes memory on drop.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use tauri::State;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Maximum permitted key length in ASCII bytes.
pub const MAX_SECRET_KEY_BYTES: usize = 128;
/// Maximum permitted secret value size in bytes (64 KiB).
pub const MAX_SECRET_BYTES: usize = 64 * 1024;

/// Owned byte buffer that zeroizes its contents when dropped.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    /// Wrap raw bytes in a zeroizing container.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Borrow the underlying bytes without cloning.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Consume the container and return its inner buffer.
    ///
    /// Prefer [`Self::as_slice`] when possible so the buffer stays protected
    /// by `ZeroizeOnDrop`.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the buffer is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Explicit zeroize helper for tests and early clearing.
    pub fn clear_zeroized(&mut self) {
        self.0.zeroize();
        self.0.clear();
    }
}

/// Errors produced by [`SecretStore`] implementations.
#[derive(Debug, Error)]
pub enum SecretStoreError {
    /// Key was empty.
    #[error("secret key must not be empty")]
    EmptyKey,
    /// Key exceeded [`MAX_SECRET_KEY_BYTES`].
    #[error("secret key exceeds maximum length of {MAX_SECRET_KEY_BYTES} bytes")]
    KeyTooLong,
    /// Key contained characters outside `[A-Za-z0-9._-]`.
    #[error("secret key contains disallowed characters (allowed: A-Z, a-z, 0-9, '.', '_', '-')")]
    InvalidKey,
    /// Value exceeded [`MAX_SECRET_BYTES`].
    #[error("secret value exceeds maximum size of {MAX_SECRET_BYTES} bytes")]
    ValueTooLarge,
    /// Backend lock was poisoned.
    #[error("secret store lock poisoned")]
    LockPoisoned,
    /// Filesystem I/O failure.
    #[error("secret store I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Validate that a secret store key is safe across OS keychains and filesystem paths.
pub fn validate_secret_key(key: &str) -> Result<(), SecretStoreError> {
    if key.is_empty() {
        return Err(SecretStoreError::EmptyKey);
    }
    if key.len() > MAX_SECRET_KEY_BYTES {
        return Err(SecretStoreError::KeyTooLong);
    }
    if key == "." || key == ".." || key.contains("..") {
        return Err(SecretStoreError::InvalidKey);
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(SecretStoreError::InvalidKey);
    }
    Ok(())
}

/// Validate secret value byte length.
pub fn validate_secret_value(value: &[u8]) -> Result<(), SecretStoreError> {
    if value.len() > MAX_SECRET_BYTES {
        return Err(SecretStoreError::ValueTooLarge);
    }
    Ok(())
}

/// Abstract keychain / secure storage port for desktop clients.
pub trait SecretStore: Send + Sync {
    /// Retrieve a stored secret by validated key, returning `None` if absent.
    fn get_secret(&self, key: &str) -> Result<Option<SecretBytes>, SecretStoreError>;

    /// Store or overwrite a secret under the given validated key.
    fn set_secret(&self, key: &str, value: &[u8]) -> Result<(), SecretStoreError>;

    /// Delete a stored secret if present (idempotent).
    fn delete_secret(&self, key: &str) -> Result<(), SecretStoreError>;

    /// Human-readable backend identifier (non-sensitive).
    fn backend_name(&self) -> &'static str;
}

/// Ephemeral in-memory [`SecretStore`] used in tests and non-persistent sessions.
#[derive(Default)]
pub struct MemorySecretStore {
    entries: Mutex<HashMap<String, SecretBytes>>,
}

impl MemorySecretStore {
    /// Create an empty in-memory secret store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl SecretStore for MemorySecretStore {
    fn get_secret(&self, key: &str) -> Result<Option<SecretBytes>, SecretStoreError> {
        validate_secret_key(key)?;
        let guard = self
            .entries
            .lock()
            .map_err(|_| SecretStoreError::LockPoisoned)?;
        Ok(guard.get(key).cloned())
    }

    fn set_secret(&self, key: &str, value: &[u8]) -> Result<(), SecretStoreError> {
        validate_secret_key(key)?;
        validate_secret_value(value)?;
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| SecretStoreError::LockPoisoned)?;
        if let Some(mut old) = guard.insert(key.to_owned(), SecretBytes::new(value.to_vec())) {
            old.clear_zeroized();
        }
        Ok(())
    }

    fn delete_secret(&self, key: &str) -> Result<(), SecretStoreError> {
        validate_secret_key(key)?;
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| SecretStoreError::LockPoisoned)?;
        if let Some(mut old) = guard.remove(key) {
            old.clear_zeroized();
        }
        Ok(())
    }

    fn backend_name(&self) -> &'static str {
        "memory-ephemeral"
    }
}

/// Unencrypted local file fallback adapter for environments without an OS keyring hook.
///
/// # Warning
///
/// This backend writes raw bytes to disk inside the app data directory. It does
/// **not** claim OS-level or hardware encryption. Callers storing sensitive
/// credentials must encrypt values client-side first or supply an OS keyring
/// implementation via [`StentorKeychainAdapter::with_backend`].
pub struct FileKeychainFallback {
    dir: PathBuf,
    write_lock: Mutex<()>,
}

impl FileKeychainFallback {
    /// Create a file-backed fallback store in `dir`, creating the directory if needed.
    pub fn new(dir: PathBuf) -> Result<Self, SecretStoreError> {
        fs::create_dir_all(&dir)?;
        restrict_dir_permissions(&dir);
        Ok(Self {
            dir,
            write_lock: Mutex::new(()),
        })
    }

    /// Return the directory used by this fallback store.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn path_for_key(&self, key: &str) -> Result<PathBuf, SecretStoreError> {
        validate_secret_key(key)?;
        Ok(self.dir.join(format!("{key}.bin")))
    }
}

#[cfg(unix)]
fn restrict_dir_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn restrict_dir_permissions(_path: &Path) {}

#[cfg(unix)]
fn restrict_file_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn restrict_file_permissions(_path: &Path) {}

impl SecretStore for FileKeychainFallback {
    fn get_secret(&self, key: &str) -> Result<Option<SecretBytes>, SecretStoreError> {
        let path = self.path_for_key(key)?;
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| SecretStoreError::LockPoisoned)?;
        match fs::read(&path) {
            Ok(bytes) => {
                validate_secret_value(&bytes)?;
                Ok(Some(SecretBytes::new(bytes)))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(SecretStoreError::Io(err)),
        }
    }

    fn set_secret(&self, key: &str, value: &[u8]) -> Result<(), SecretStoreError> {
        validate_secret_value(value)?;
        let path = self.path_for_key(key)?;
        let tmp_path = self.dir.join(format!("{key}.tmp"));
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| SecretStoreError::LockPoisoned)?;

        {
            let mut file = File::create(&tmp_path)?;
            restrict_file_permissions(&tmp_path);
            file.write_all(value)?;
            file.sync_all()?;
        }
        fs::rename(&tmp_path, &path)?;
        restrict_file_permissions(&path);
        Ok(())
    }

    fn delete_secret(&self, key: &str) -> Result<(), SecretStoreError> {
        let path = self.path_for_key(key)?;
        let _guard = self
            .write_lock
            .lock()
            .map_err(|_| SecretStoreError::LockPoisoned)?;
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(SecretStoreError::Io(err)),
        }
    }

    fn backend_name(&self) -> &'static str {
        "file-fallback-unencrypted"
    }
}

/// Facade wrapping any [`SecretStore`] backend for Tauri managed state.
#[derive(Clone)]
pub struct StentorKeychainAdapter {
    backend: Arc<dyn SecretStore>,
}

impl StentorKeychainAdapter {
    /// Wrap a concrete [`SecretStore`] implementation.
    #[must_use]
    pub fn with_backend(backend: Arc<dyn SecretStore>) -> Self {
        Self { backend }
    }

    /// Build a fallback adapter backed by [`FileKeychainFallback`].
    pub fn file_fallback(dir: PathBuf) -> Result<Self, SecretStoreError> {
        Ok(Self::with_backend(Arc::new(FileKeychainFallback::new(
            dir,
        )?)))
    }

    /// Retrieve a secret by key.
    pub fn get_secret(&self, key: &str) -> Result<Option<SecretBytes>, SecretStoreError> {
        self.backend.get_secret(key)
    }

    /// Store or overwrite a secret by key.
    pub fn set_secret(&self, key: &str, value: &[u8]) -> Result<(), SecretStoreError> {
        self.backend.set_secret(key, value)
    }

    /// Delete a secret by key.
    pub fn delete_secret(&self, key: &str) -> Result<(), SecretStoreError> {
        self.backend.delete_secret(key)
    }

    /// Return the active backend name.
    #[must_use]
    pub fn backend_name(&self) -> &'static str {
        self.backend.backend_name()
    }
}

/// Tauri command: read secret bytes by validated key from the configured adapter.
#[tauri::command]
pub fn secret_store_get(
    state: State<'_, crate::AppLifecycleState>,
    key: String,
) -> Result<Option<Vec<u8>>, String> {
    let maybe_secret = state
        .secret_store()
        .get_secret(&key)
        .map_err(|err| err.to_string())?;
    Ok(maybe_secret.map(|buf| buf.as_slice().to_vec()))
}

/// Tauri command: store secret bytes under a validated key and zeroize the input buffer.
#[tauri::command]
pub fn secret_store_set(
    state: State<'_, crate::AppLifecycleState>,
    key: String,
    mut value: Vec<u8>,
) -> Result<(), String> {
    let result = state
        .secret_store()
        .set_secret(&key, &value)
        .map_err(|err| err.to_string());
    value.zeroize();
    result
}

/// Tauri command: delete a secret by validated key.
#[tauri::command]
pub fn secret_store_delete(
    state: State<'_, crate::AppLifecycleState>,
    key: String,
) -> Result<(), String> {
    state
        .secret_store()
        .delete_secret(&key)
        .map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(prefix: &str) -> Self {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), id));
            let _ = fs::remove_dir_all(&path);
            let _ = fs::create_dir_all(&path);
            Self(path)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn key_validation_rejects_traversal_and_bad_chars() {
        assert!(validate_secret_key("device.master_key-v1").is_ok());
        assert!(validate_secret_key("").is_err());
        assert!(validate_secret_key("..").is_err());
        assert!(validate_secret_key("../escape").is_err());
        assert!(validate_secret_key("a/b").is_err());
        assert!(validate_secret_key("a\\b").is_err());
        assert!(validate_secret_key(&"k".repeat(MAX_SECRET_KEY_BYTES + 1)).is_err());
    }

    #[test]
    fn memory_store_round_trips_and_deletes() {
        let store = StentorKeychainAdapter::with_backend(Arc::new(MemorySecretStore::new()));
        assert_eq!(store.backend_name(), "memory-ephemeral");
        assert!(store.get_secret("mls_db_key").ok().flatten().is_none());

        assert!(store.set_secret("mls_db_key", b"opaque-key-bytes").is_ok());
        let fetched = store.get_secret("mls_db_key").ok().flatten();
        assert_eq!(
            fetched.as_ref().map(SecretBytes::as_slice),
            Some(&b"opaque-key-bytes"[..])
        );

        assert!(store.delete_secret("mls_db_key").is_ok());
        assert!(store.get_secret("mls_db_key").ok().flatten().is_none());
    }

    #[test]
    fn file_fallback_round_trips_and_enforces_size_cap() {
        let dir = TestDir::new("stentor_desktop_secret");
        let store = StentorKeychainAdapter::file_fallback(dir.0.clone());
        assert!(store.is_ok());
        let Ok(store) = store else { return };
        assert_eq!(store.backend_name(), "file-fallback-unencrypted");

        assert!(store.set_secret("wrapped_seed", b"ciphertext-v1").is_ok());
        let got = store.get_secret("wrapped_seed").ok().flatten();
        assert_eq!(
            got.as_ref().map(SecretBytes::as_slice),
            Some(&b"ciphertext-v1"[..])
        );

        let oversized = vec![0xAB; MAX_SECRET_BYTES + 1];
        assert!(matches!(
            store.set_secret("too_big", &oversized),
            Err(SecretStoreError::ValueTooLarge)
        ));

        assert!(store.delete_secret("wrapped_seed").is_ok());
        assert!(store.get_secret("wrapped_seed").ok().flatten().is_none());
    }

    #[test]
    fn secret_bytes_zeroizes_on_clear() {
        let mut buf = SecretBytes::new(vec![0x42; 32]);
        assert_eq!(buf.len(), 32);
        buf.clear_zeroized();
        assert!(buf.is_empty());
    }
}
