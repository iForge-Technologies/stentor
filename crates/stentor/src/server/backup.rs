//! Phase 10 encrypted backup, verification, and restore library.
//!
//! Uses only audited cryptographic primitives already in the workspace:
//! - `argon2::Argon2::default().hash_password_into(...)` for passphrase-based key derivation
//!   (matching `stentor_crypto::identity::export_recovery_backup`).
//! - `stentor_crypto::stream` (`XChaCha20-Poly1305` chunked AEAD) with a random
//!   per-archive nonce prefix so archives are authenticated against tampering and truncation.
//! - `sha2::Sha256` with constant-time `subtle::ConstantTimeEq` checks for outer archive
//!   checksums and per-entry content integrity.
//!
//! Binary envelope layout (deterministic, zero external tar/zip crate):
//! ```text
//! [magic+version: 12 B ("STENTORBAK\x01\x00")]
//! [kdf_salt:      16 B]
//! [nonce_prefix:  15 B]
//! [chunk_size:     4 B big-endian u32]
//! [ct_len:         8 B big-endian u64]
//! [ciphertext:    ct_len B (STREAM XChaCha20-Poly1305)]
//! [archive_sha256: 32 B over header + ciphertext]
//! ```
//!
//! Inside the decrypted STREAM plaintext:
//! ```text
//! [manifest_len: 4 B BE][manifest_json bytes]
//! [db_len:       8 B BE][db_bytes]
//! [blob_count:   4 B BE]
//! repeated blob_count times:
//!   [path_len: 2 B BE][utf8 posix relative path]
//!   [data_len: 8 B BE][blob_bytes]
//! ```

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use argon2::Argon2;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use stentor_core::{Clock, RngSource};
use stentor_crypto::stream::{
    DEFAULT_CHUNK_SIZE, STREAM_NONCE_PREFIX_LEN, STREAM_TAG_SIZE, StreamDecryptor, StreamEncryptor,
    StreamKey,
};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tracing::warn;
use zeroize::{Zeroize, Zeroizing};

const ARCHIVE_MAGIC: &[u8; 12] = b"STENTORBAK\x01\x00";
const KDF_SALT_LEN: usize = 16;
const HEADER_LEN: usize = ARCHIVE_MAGIC.len() + KDF_SALT_LEN + STREAM_NONCE_PREFIX_LEN + 4 + 8;
const CHECKSUM_LEN: usize = 32;
const BACKUP_FORMAT_VERSION: u32 = 1;
const MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
const MAX_REL_PATH_BYTES: usize = 512;

/// Errors returned by encrypted backup, verification, and restore operations.
#[derive(Debug, Error)]
pub enum BackupError {
    /// Passphrase was empty.
    #[error("backup passphrase must not be empty")]
    EmptyPassphrase,
    /// Target file already exists and `overwrite` was `false`.
    #[error("refusing to overwrite existing path: {0}")]
    AlreadyExists(String),
    /// Backup source database file does not exist.
    #[error("database file not found: {0}")]
    MissingDatabase(String),
    /// Archive header, framing, or length was invalid.
    #[error("malformed backup archive: {0}")]
    MalformedArchive(String),
    /// Outer SHA-256 checksum failed constant-time verification.
    #[error("backup archive checksum mismatch (corrupted or tampered)")]
    ChecksumMismatch,
    /// Key derivation failed.
    #[error("backup key derivation failed: {0}")]
    Kdf(String),
    /// AEAD decryption or integrity check failed (wrong passphrase or tampering).
    #[error("backup decryption or integrity check failed: {0}")]
    Integrity(String),
    /// Unsafe relative path detected inside archive.
    #[error("rejected unsafe archive path: {0}")]
    UnsafePath(String),
    /// CSPRNG error.
    #[error("rng error: {0}")]
    Rng(String),
    /// Filesystem I/O error.
    #[error("backup io error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON serialization/deserialization error.
    #[error("backup manifest json error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Integrity record for a single encrypted blob stored inside a backup archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupBlobEntry {
    /// Validated POSIX relative path under the blob directory.
    pub relative_path: String,
    /// Exact byte length of the blob ciphertext file.
    pub size_bytes: u64,
    /// Lowercase hex SHA-256 digest of the blob ciphertext file.
    pub sha256_hex: String,
}

/// Versioned manifest embedded inside the encrypted backup payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifest {
    /// Format version (`1`).
    pub version: u32,
    /// Backup creation timestamp (ms since Unix epoch).
    pub created_at_ms: u64,
    /// Exact byte length of the backed-up database file.
    pub db_size_bytes: u64,
    /// Lowercase hex SHA-256 digest of the database file.
    pub db_sha256_hex: String,
    /// Total number of blob files included.
    pub blob_count: usize,
    /// Total bytes across all included blob files.
    pub total_blob_bytes: u64,
    /// Per-blob relative paths, sizes, and SHA-256 digests.
    pub blobs: Vec<BackupBlobEntry>,
}

struct ArchiveHeader {
    salt: [u8; KDF_SALT_LEN],
    nonce_prefix: [u8; STREAM_NONCE_PREFIX_LEN],
    chunk_size: u32,
    ct_len: u64,
    raw: [u8; HEADER_LEN],
}

fn derive_backup_key(
    passphrase: &str,
    salt: &[u8; KDF_SALT_LEN],
) -> Result<StreamKey, BackupError> {
    if passphrase.is_empty() {
        return Err(BackupError::EmptyPassphrase);
    }
    let mut key_bytes = Zeroizing::new([0u8; 32]);
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), salt, key_bytes.as_mut())
        .map_err(|e| BackupError::Kdf(e.to_string()))?;
    Ok(StreamKey::from_bytes(*key_bytes))
}

/// Validate a relative POSIX path extracted from an archive to prevent traversal.
pub fn validate_archive_rel_path(rel_path: &str) -> Result<PathBuf, BackupError> {
    if rel_path.is_empty() || rel_path.len() > MAX_REL_PATH_BYTES {
        return Err(BackupError::UnsafePath("empty or oversized path".into()));
    }
    if rel_path.contains('\0') || rel_path.contains('\\') || rel_path.starts_with('/') {
        return Err(BackupError::UnsafePath(rel_path.into()));
    }
    let path = Path::new(rel_path);
    if path.is_absolute() {
        return Err(BackupError::UnsafePath(rel_path.into()));
    }
    let mut clean = PathBuf::new();
    let mut has_component = false;
    for comp in path.components() {
        match comp {
            Component::Normal(part) => {
                let s = part.to_string_lossy();
                if s.is_empty() || s == "." || s == ".." || s.contains(':') {
                    return Err(BackupError::UnsafePath(rel_path.into()));
                }
                clean.push(part);
                has_component = true;
            }
            _ => return Err(BackupError::UnsafePath(rel_path.into())),
        }
    }
    if !has_component {
        return Err(BackupError::UnsafePath(rel_path.into()));
    }
    Ok(clean)
}

fn temp_sibling_path(path: &Path, suffix: &str) -> PathBuf {
    let mut raw = path.as_os_str().to_os_string();
    raw.push(suffix);
    PathBuf::from(raw)
}

fn collect_blob_files(
    root: &Path,
    current: &Path,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), BackupError> {
    if !root.exists() {
        return Ok(());
    }
    let mut entries: Vec<_> = fs::read_dir(current)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let ftype = entry.file_type()?;
        let path = entry.path();
        if ftype.is_dir() {
            collect_blob_files(root, &path, out)?;
        } else if ftype.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|_| BackupError::UnsafePath(path.display().to_string()))?;
            let mut parts = Vec::new();
            for comp in rel.components() {
                if let Component::Normal(p) = comp {
                    parts.push(p.to_string_lossy().into_owned());
                } else {
                    return Err(BackupError::UnsafePath(path.display().to_string()));
                }
            }
            let posix = parts.join("/");
            let _ = validate_archive_rel_path(&posix)?;
            out.push((posix, path));
        }
    }
    Ok(())
}

fn sha256_file(path: &Path) -> Result<(u64, String), BackupError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((total, hex::encode(hasher.finalize())))
}

/// Create an encrypted, authenticated backup archive of `db_path` and `blob_store_dir`.
///
/// For live SQLite databases, callers should execute `PRAGMA wal_checkpoint(PASSIVE)`
/// or snapshot via `VACUUM INTO` prior to invoking this function. Refuses to overwrite
/// `output_path` unless `overwrite` is `true`.
pub fn create_encrypted_backup(
    db_path: &Path,
    blob_store_dir: &Path,
    output_path: &Path,
    passphrase: &str,
    clock: &dyn Clock,
    rng: &dyn RngSource,
    overwrite: bool,
) -> Result<BackupManifest, BackupError> {
    if passphrase.is_empty() {
        return Err(BackupError::EmptyPassphrase);
    }
    if !db_path.is_file() {
        return Err(BackupError::MissingDatabase(db_path.display().to_string()));
    }
    if output_path.exists() && !overwrite {
        return Err(BackupError::AlreadyExists(
            output_path.display().to_string(),
        ));
    }

    let wal_path = PathBuf::from(format!("{}-wal", db_path.display()));
    if let Ok(meta) = fs::metadata(&wal_path)
        && meta.len() > 0
    {
        warn!(
            wal = %wal_path.display(),
            wal_bytes = meta.len(),
            "SQLite WAL file is non-empty; checkpoint WAL before backup for complete snapshot"
        );
    }

    let (db_size_bytes, db_sha256_hex) = sha256_file(db_path)?;
    let mut blob_files = Vec::new();
    collect_blob_files(blob_store_dir, blob_store_dir, &mut blob_files)?;
    blob_files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut blobs = Vec::with_capacity(blob_files.len());
    let mut total_blob_bytes = 0u64;
    for (rel, full_path) in &blob_files {
        let (size_bytes, sha256_hex) = sha256_file(full_path)?;
        total_blob_bytes = total_blob_bytes.saturating_add(size_bytes);
        blobs.push(BackupBlobEntry {
            relative_path: rel.clone(),
            size_bytes,
            sha256_hex,
        });
    }

    let manifest = BackupManifest {
        version: BACKUP_FORMAT_VERSION,
        created_at_ms: clock.now_ms(),
        db_size_bytes,
        db_sha256_hex,
        blob_count: blobs.len(),
        total_blob_bytes,
        blobs,
    };
    let manifest_bytes = serde_json::to_vec(&manifest)?;

    // Build deterministic plaintext stream payload in memory-bounded chunks via a staging buffer.
    let mut payload = Vec::new();
    let manifest_len_u32 = u32::try_from(manifest_bytes.len())
        .map_err(|_| BackupError::MalformedArchive("manifest too large".into()))?;
    payload.extend_from_slice(&manifest_len_u32.to_be_bytes());
    payload.extend_from_slice(&manifest_bytes);

    let db_bytes = fs::read(db_path)?;
    payload.extend_from_slice(&(db_bytes.len() as u64).to_be_bytes());
    payload.extend_from_slice(&db_bytes);

    let blob_count_u32 = u32::try_from(blob_files.len())
        .map_err(|_| BackupError::MalformedArchive("too many blobs".into()))?;
    payload.extend_from_slice(&blob_count_u32.to_be_bytes());

    for (rel, full_path) in &blob_files {
        let rel_bytes = rel.as_bytes();
        let rel_len =
            u16::try_from(rel_bytes.len()).map_err(|_| BackupError::UnsafePath(rel.clone()))?;
        let data = fs::read(full_path)?;
        payload.extend_from_slice(&rel_len.to_be_bytes());
        payload.extend_from_slice(rel_bytes);
        payload.extend_from_slice(&(data.len() as u64).to_be_bytes());
        payload.extend_from_slice(&data);
    }

    let mut salt = [0u8; KDF_SALT_LEN];
    rng.fill_bytes(&mut salt)
        .map_err(|e| BackupError::Rng(e.to_string()))?;
    let mut nonce_prefix = [0u8; STREAM_NONCE_PREFIX_LEN];
    rng.fill_bytes(&mut nonce_prefix)
        .map_err(|e| BackupError::Rng(e.to_string()))?;
    let key = derive_backup_key(passphrase, &salt)?;
    let chunk_size = DEFAULT_CHUNK_SIZE;
    let chunk_size_u32 = u32::try_from(chunk_size)
        .map_err(|_| BackupError::MalformedArchive("invalid chunk size".into()))?;

    let mut enc = StreamEncryptor::new(&key, nonce_prefix, chunk_size)
        .map_err(|e| BackupError::Integrity(e.to_string()))?;
    let mut ciphertext = Vec::new();
    let mut chunks = payload.chunks(chunk_size).peekable();
    if payload.is_empty() {
        let frame = enc
            .encrypt_next_chunk(&[], true)
            .map_err(|e| BackupError::Integrity(e.to_string()))?;
        ciphertext.extend_from_slice(&frame);
    } else {
        while let Some(chunk) = chunks.next() {
            let is_final = chunks.peek().is_none();
            let frame = enc
                .encrypt_next_chunk(chunk, is_final)
                .map_err(|e| BackupError::Integrity(e.to_string()))?;
            ciphertext.extend_from_slice(&frame);
        }
    }
    let _ = enc.finish();
    payload.zeroize();

    let mut header = [0u8; HEADER_LEN];
    let mut pos = 0usize;
    header[pos..pos + ARCHIVE_MAGIC.len()].copy_from_slice(ARCHIVE_MAGIC);
    pos += ARCHIVE_MAGIC.len();
    header[pos..pos + KDF_SALT_LEN].copy_from_slice(&salt);
    pos += KDF_SALT_LEN;
    header[pos..pos + STREAM_NONCE_PREFIX_LEN].copy_from_slice(&nonce_prefix);
    pos += STREAM_NONCE_PREFIX_LEN;
    header[pos..pos + 4].copy_from_slice(&chunk_size_u32.to_be_bytes());
    pos += 4;
    header[pos..pos + 8].copy_from_slice(&(ciphertext.len() as u64).to_be_bytes());

    salt.zeroize();
    nonce_prefix.zeroize();

    let mut checksum_hasher = Sha256::new();
    checksum_hasher.update(header);
    checksum_hasher.update(&ciphertext);
    let checksum: [u8; CHECKSUM_LEN] = checksum_hasher.finalize().into();

    if let Some(parent) = output_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let tmp_path = temp_sibling_path(output_path, ".bak.tmp");
    let mut out_file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&tmp_path)?;
    out_file.write_all(&header)?;
    out_file.write_all(&ciphertext)?;
    out_file.write_all(&checksum)?;
    out_file.sync_all()?;
    drop(out_file);

    if overwrite && output_path.exists() {
        fs::remove_file(output_path)?;
    }
    fs::rename(&tmp_path, output_path)?;
    Ok(manifest)
}

type DecodedBackup = (BackupManifest, Vec<u8>, Vec<(PathBuf, Vec<u8>)>);

fn read_and_decrypt_archive(
    archive_path: &Path,
    passphrase: &str,
) -> Result<DecodedBackup, BackupError> {
    if passphrase.is_empty() {
        return Err(BackupError::EmptyPassphrase);
    }
    let bytes = fs::read(archive_path)?;
    let header = parse_header(&bytes)?;

    let ct_len_usize = usize::try_from(header.ct_len)
        .map_err(|_| BackupError::MalformedArchive("ciphertext exceeds memory".into()))?;
    let expected_total = HEADER_LEN
        .checked_add(ct_len_usize)
        .and_then(|v| v.checked_add(CHECKSUM_LEN))
        .ok_or_else(|| BackupError::MalformedArchive("archive size overflow".into()))?;
    if bytes.len() != expected_total {
        return Err(BackupError::MalformedArchive(format!(
            "archive length ({}) != expected ({expected_total})",
            bytes.len()
        )));
    }

    let ct_end = HEADER_LEN + ct_len_usize;
    let ciphertext = &bytes[HEADER_LEN..ct_end];
    let stored_checksum = &bytes[ct_end..ct_end + CHECKSUM_LEN];

    let mut hasher = Sha256::new();
    hasher.update(header.raw);
    hasher.update(ciphertext);
    let actual_checksum: [u8; CHECKSUM_LEN] = hasher.finalize().into();
    if !bool::from(actual_checksum.ct_eq(stored_checksum)) {
        return Err(BackupError::ChecksumMismatch);
    }

    let key = derive_backup_key(passphrase, &header.salt)?;
    let dec = StreamDecryptor::new(&key, header.nonce_prefix, header.chunk_size as usize)
        .map_err(|e| BackupError::Integrity(e.to_string()))?;
    let mut plaintext = dec
        .decrypt_all(ciphertext, None)
        .map_err(|_| BackupError::Integrity("wrong passphrase or tampered ciphertext".into()))?;

    let parsed = parse_plaintext_payload(&plaintext);
    plaintext.zeroize();
    parsed
}

fn parse_header(bytes: &[u8]) -> Result<ArchiveHeader, BackupError> {
    if bytes.len() < HEADER_LEN + STREAM_TAG_SIZE + CHECKSUM_LEN {
        return Err(BackupError::MalformedArchive("archive too short".into()));
    }
    let mut raw = [0u8; HEADER_LEN];
    raw.copy_from_slice(&bytes[..HEADER_LEN]);
    if &raw[..ARCHIVE_MAGIC.len()] != ARCHIVE_MAGIC {
        return Err(BackupError::MalformedArchive(
            "invalid backup magic or version".into(),
        ));
    }
    let mut pos = ARCHIVE_MAGIC.len();
    let mut salt = [0u8; KDF_SALT_LEN];
    salt.copy_from_slice(&raw[pos..pos + KDF_SALT_LEN]);
    pos += KDF_SALT_LEN;

    let mut nonce_prefix = [0u8; STREAM_NONCE_PREFIX_LEN];
    nonce_prefix.copy_from_slice(&raw[pos..pos + STREAM_NONCE_PREFIX_LEN]);
    pos += STREAM_NONCE_PREFIX_LEN;

    let chunk_size = u32::from_be_bytes(
        raw[pos..pos + 4]
            .try_into()
            .map_err(|_| BackupError::MalformedArchive("bad chunk_size".into()))?,
    );
    pos += 4;
    if chunk_size == 0 {
        return Err(BackupError::MalformedArchive("zero chunk_size".into()));
    }
    let ct_len = u64::from_be_bytes(
        raw[pos..pos + 8]
            .try_into()
            .map_err(|_| BackupError::MalformedArchive("bad ct_len".into()))?,
    );
    Ok(ArchiveHeader {
        salt,
        nonce_prefix,
        chunk_size,
        ct_len,
        raw,
    })
}

fn read_slice<'a>(data: &'a [u8], cursor: &mut usize, len: usize) -> Result<&'a [u8], BackupError> {
    let end = cursor
        .checked_add(len)
        .ok_or_else(|| BackupError::MalformedArchive("cursor overflow".into()))?;
    let slice = data
        .get(*cursor..end)
        .ok_or_else(|| BackupError::MalformedArchive("unexpected end of payload".into()))?;
    *cursor = end;
    Ok(slice)
}

fn parse_plaintext_payload(plaintext: &[u8]) -> Result<DecodedBackup, BackupError> {
    let mut cursor = 0usize;
    let m_len_bytes = read_slice(plaintext, &mut cursor, 4)?;
    let manifest_len = u32::from_be_bytes(
        m_len_bytes
            .try_into()
            .map_err(|_| BackupError::MalformedArchive("bad manifest_len".into()))?,
    ) as usize;
    if manifest_len == 0 || manifest_len > MAX_MANIFEST_BYTES {
        return Err(BackupError::MalformedArchive("invalid manifest_len".into()));
    }
    let manifest_bytes = read_slice(plaintext, &mut cursor, manifest_len)?;
    let manifest: BackupManifest = serde_json::from_slice(manifest_bytes)?;
    if manifest.version != BACKUP_FORMAT_VERSION {
        return Err(BackupError::MalformedArchive(format!(
            "unsupported manifest version {}",
            manifest.version
        )));
    }

    let db_len_bytes = read_slice(plaintext, &mut cursor, 8)?;
    let db_len = u64::from_be_bytes(
        db_len_bytes
            .try_into()
            .map_err(|_| BackupError::MalformedArchive("bad db_len".into()))?,
    );
    let db_len_usize = usize::try_from(db_len)
        .map_err(|_| BackupError::MalformedArchive("db exceeds memory".into()))?;
    let db_bytes = read_slice(plaintext, &mut cursor, db_len_usize)?.to_vec();
    if db_len != manifest.db_size_bytes {
        return Err(BackupError::Integrity("database size mismatch".into()));
    }
    let actual_db_hash = hex::encode(Sha256::digest(&db_bytes));
    if !bool::from(
        actual_db_hash
            .as_bytes()
            .ct_eq(manifest.db_sha256_hex.as_bytes()),
    ) {
        return Err(BackupError::Integrity("database sha256 mismatch".into()));
    }

    let blob_count_bytes = read_slice(plaintext, &mut cursor, 4)?;
    let blob_count = u32::from_be_bytes(
        blob_count_bytes
            .try_into()
            .map_err(|_| BackupError::MalformedArchive("bad blob_count".into()))?,
    ) as usize;
    if blob_count != manifest.blob_count || blob_count != manifest.blobs.len() {
        return Err(BackupError::Integrity("blob count mismatch".into()));
    }

    let mut restored_blobs = Vec::with_capacity(blob_count);
    for expected in &manifest.blobs {
        let p_len_bytes = read_slice(plaintext, &mut cursor, 2)?;
        let path_len = u16::from_be_bytes(
            p_len_bytes
                .try_into()
                .map_err(|_| BackupError::MalformedArchive("bad path_len".into()))?,
        ) as usize;
        let path_bytes = read_slice(plaintext, &mut cursor, path_len)?;
        let rel_str = std::str::from_utf8(path_bytes)
            .map_err(|_| BackupError::UnsafePath("non-utf8 archive path".into()))?;
        let clean_path = validate_archive_rel_path(rel_str)?;
        if rel_str != expected.relative_path {
            return Err(BackupError::Integrity(
                "blob path mismatch with manifest".into(),
            ));
        }

        let d_len_bytes = read_slice(plaintext, &mut cursor, 8)?;
        let data_len = u64::from_be_bytes(
            d_len_bytes
                .try_into()
                .map_err(|_| BackupError::MalformedArchive("bad blob length".into()))?,
        );
        let data_len_usize = usize::try_from(data_len)
            .map_err(|_| BackupError::MalformedArchive("blob exceeds memory".into()))?;
        let blob_data = read_slice(plaintext, &mut cursor, data_len_usize)?.to_vec();
        if data_len != expected.size_bytes {
            return Err(BackupError::Integrity("blob size mismatch".into()));
        }
        let actual_hash = hex::encode(Sha256::digest(&blob_data));
        if !bool::from(actual_hash.as_bytes().ct_eq(expected.sha256_hex.as_bytes())) {
            return Err(BackupError::Integrity("blob sha256 mismatch".into()));
        }
        restored_blobs.push((clean_path, blob_data));
    }

    if cursor != plaintext.len() {
        return Err(BackupError::MalformedArchive(
            "unexpected trailing bytes inside decrypted archive".into(),
        ));
    }
    Ok((manifest, db_bytes, restored_blobs))
}

/// Verify an encrypted backup archive's outer checksum, AEAD authentication,
/// passphrase, manifest integrity, path safety, and per-file SHA-256 digests
/// without writing anything to disk.
pub fn verify_encrypted_backup(
    archive_path: &Path,
    passphrase: &str,
) -> Result<BackupManifest, BackupError> {
    let (manifest, _, _) = read_and_decrypt_archive(archive_path, passphrase)?;
    Ok(manifest)
}

/// Decrypt, verify, and restore an encrypted backup archive to `target_db_path`
/// and `target_blob_dir`.
///
/// Refuses to overwrite an existing `target_db_path` or any existing blob file
/// unless `overwrite` is `true`.
pub fn restore_encrypted_backup(
    archive_path: &Path,
    target_db_path: &Path,
    target_blob_dir: &Path,
    passphrase: &str,
    overwrite: bool,
) -> Result<BackupManifest, BackupError> {
    if target_db_path.exists() && !overwrite {
        return Err(BackupError::AlreadyExists(
            target_db_path.display().to_string(),
        ));
    }
    let (manifest, db_bytes, blobs) = read_and_decrypt_archive(archive_path, passphrase)?;

    if !overwrite {
        for (rel, _) in &blobs {
            let dest = target_blob_dir.join(rel);
            if dest.exists() {
                return Err(BackupError::AlreadyExists(dest.display().to_string()));
            }
        }
    }

    if let Some(parent) = target_db_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let db_tmp = temp_sibling_path(target_db_path, ".restore.tmp");
    fs::write(&db_tmp, &db_bytes)?;
    if overwrite && target_db_path.exists() {
        fs::remove_file(target_db_path)?;
    }
    fs::rename(&db_tmp, target_db_path)?;

    for (rel, data) in blobs {
        let dest = target_blob_dir.join(&rel);
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let tmp = temp_sibling_path(&dest, ".restore.tmp");
        fs::write(&tmp, &data)?;
        if overwrite && dest.exists() {
            fs::remove_file(&dest)?;
        }
        fs::rename(&tmp, &dest)?;
    }

    Ok(manifest)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use stentor_core::{FakeClock, SeededRng};

    #[test]
    fn recomputed_checksum_still_fails_aead_integrity_on_tampered_ciphertext() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = dir.path().join("test.db");
        fs::write(&db, b"sqlite-placeholder-bytes").expect("write db");
        let blobs = dir.path().join("blobs");
        fs::create_dir_all(&blobs).expect("mkdir blobs");
        let out = dir.path().join("test.sbak");

        let clock = FakeClock::new(1_700_000_000_000);
        let rng = SeededRng::new(9);
        create_encrypted_backup(&db, &blobs, &out, "test-passphrase", &clock, &rng, true)
            .expect("create");

        let mut raw = fs::read(&out).expect("read");
        raw[HEADER_LEN + 2] ^= 0x80;
        let body_len = raw.len() - CHECKSUM_LEN;
        let recomputed: [u8; CHECKSUM_LEN] = Sha256::digest(&raw[..body_len]).into();
        raw[body_len..].copy_from_slice(&recomputed);
        fs::write(&out, &raw).expect("write tampered");

        let res = verify_encrypted_backup(&out, "test-passphrase");
        assert!(matches!(res, Err(BackupError::Integrity(_))));
    }
}
