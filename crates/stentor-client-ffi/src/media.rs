//! STREAM chunked AEAD (`XChaCha20-Poly1305`) media encryption and range-seeking helpers.

use stentor_core::OsRngSource;
use stentor_crypto::{
    AlignedCiphertextRange, DEFAULT_CHUNK_SIZE, STREAM_NONCE_PREFIX_LEN, StreamDecryptor,
    StreamHeader, StreamKey, encrypt_bytes, map_plaintext_range_to_ciphertext as crypto_map_range,
};
use zeroize::Zeroize;

use crate::error::StentorFfiError;
use crate::identity::to_array_32;

/// Metadata accompanying a STREAM-encrypted media blob (sent inside E2EE messages).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiStreamHeader {
    /// Random 15-byte nonce prefix unique to this stream.
    pub nonce_prefix: Vec<u8>,
    /// Plaintext chunk size in bytes.
    pub chunk_size: u32,
    /// Total plaintext length in bytes.
    pub plaintext_len: u64,
    /// Total ciphertext length in bytes (including per-chunk Poly1305 tags).
    pub ciphertext_len: u64,
    /// 32-byte SHA-256 digest over all ciphertext frames concatenated in order.
    pub root_hash: Vec<u8>,
}

/// Output of [`encrypt_media_bytes`].
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiEncryptedMedia {
    /// Authenticated STREAM ciphertext blob.
    pub ciphertext: Vec<u8>,
    /// Companion metadata header for decryption and range seeking.
    pub header: FfiStreamHeader,
}

/// Chunk-aligned ciphertext byte range for a requested plaintext byte range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct FfiAlignedRange {
    /// Index of the first chunk containing requested plaintext.
    pub first_chunk: u64,
    /// Index of the last chunk containing requested plaintext.
    pub last_chunk: u64,
    /// Inclusive start offset in the ciphertext blob.
    pub ct_start: u64,
    /// Inclusive end offset in the ciphertext blob.
    pub ct_end_inclusive: u64,
    /// Byte offset inside the decrypted `first_chunk` where requested plaintext begins.
    pub slice_offset_in_first: u64,
    /// Exact number of requested plaintext bytes.
    pub plaintext_len: u64,
}

/// Return the default STREAM plaintext chunk size in bytes (`65_536` / 64 KiB).
#[uniffi::export]
pub fn stream_default_chunk_size() -> u32 {
    DEFAULT_CHUNK_SIZE as u32
}

/// Encrypt `plaintext` with `key_32` using STREAM chunked `XChaCha20-Poly1305`.
/// Passing `chunk_size = 0` selects [`stream_default_chunk_size`].
#[uniffi::export]
pub fn encrypt_media_bytes(
    plaintext: Vec<u8>,
    key_32: Vec<u8>,
    chunk_size: u32,
) -> Result<FfiEncryptedMedia, StentorFfiError> {
    let mut raw_key = to_array_32(&key_32, "key_32")?;
    let key = StreamKey::from_bytes(raw_key);
    raw_key.zeroize();
    let effective_chunk = if chunk_size == 0 {
        DEFAULT_CHUNK_SIZE
    } else {
        chunk_size as usize
    };
    let rng = OsRngSource;
    let (ciphertext, header) = encrypt_bytes(&key, &rng, &plaintext, effective_chunk)
        .map_err(|e| StentorFfiError::Media(e.to_string()))?;
    Ok(FfiEncryptedMedia {
        ciphertext,
        header: FfiStreamHeader {
            nonce_prefix: header.nonce_prefix.to_vec(),
            chunk_size: header.chunk_size,
            plaintext_len: header.plaintext_len,
            ciphertext_len: header.ciphertext_len,
            root_hash: header.root_hash.to_vec(),
        },
    })
}

/// Decrypt and authenticate a complete STREAM ciphertext blob, verifying its rolling root hash.
#[uniffi::export]
pub fn decrypt_media_bytes(
    ciphertext: Vec<u8>,
    key_32: Vec<u8>,
    header: FfiStreamHeader,
) -> Result<Vec<u8>, StentorFfiError> {
    let mut raw_key = to_array_32(&key_32, "key_32")?;
    let key = StreamKey::from_bytes(raw_key);
    raw_key.zeroize();
    let native_header = to_native_header(&header)?;
    let dec = StreamDecryptor::from_header(&key, &native_header)
        .map_err(|e| StentorFfiError::Media(e.to_string()))?;
    dec.decrypt_all(&ciphertext, Some(&native_header.root_hash))
        .map_err(|e| StentorFfiError::Media(e.to_string()))
}

/// Map an inclusive plaintext byte range `[start, end_inclusive]` to chunk-aligned ciphertext offsets.
#[uniffi::export]
pub fn map_plaintext_range_to_ciphertext(
    start: u64,
    end_inclusive: u64,
    total_plaintext_len: u64,
    chunk_size: u32,
) -> Result<FfiAlignedRange, StentorFfiError> {
    let effective_chunk = if chunk_size == 0 {
        DEFAULT_CHUNK_SIZE
    } else {
        chunk_size as usize
    };
    let r = crypto_map_range(start, end_inclusive, total_plaintext_len, effective_chunk)
        .map_err(|e| StentorFfiError::Media(e.to_string()))?;
    Ok(FfiAlignedRange {
        first_chunk: r.first_chunk,
        last_chunk: r.last_chunk,
        ct_start: r.ct_start,
        ct_end_inclusive: r.ct_end_inclusive,
        slice_offset_in_first: r.slice_offset_in_first as u64,
        plaintext_len: r.plaintext_len,
    })
}

/// Decrypt a chunk-aligned ciphertext byte slice returned for an HTTP `Range` request.
#[uniffi::export]
pub fn decrypt_media_range(
    ciphertext_slice: Vec<u8>,
    key_32: Vec<u8>,
    header: FfiStreamHeader,
    range: FfiAlignedRange,
) -> Result<Vec<u8>, StentorFfiError> {
    let mut raw_key = to_array_32(&key_32, "key_32")?;
    let key = StreamKey::from_bytes(raw_key);
    raw_key.zeroize();
    let native_header = to_native_header(&header)?;
    let dec = StreamDecryptor::from_header(&key, &native_header)
        .map_err(|e| StentorFfiError::Media(e.to_string()))?;
    let slice_offset = usize::try_from(range.slice_offset_in_first).map_err(|_| {
        StentorFfiError::InvalidArgument("slice_offset_in_first overflows usize".into())
    })?;
    let native_range = AlignedCiphertextRange {
        first_chunk: range.first_chunk,
        last_chunk: range.last_chunk,
        ct_start: range.ct_start,
        ct_end_inclusive: range.ct_end_inclusive,
        slice_offset_in_first: slice_offset,
        plaintext_len: range.plaintext_len,
    };
    dec.decrypt_range(
        &ciphertext_slice,
        &native_range,
        native_header.ciphertext_len,
    )
    .map_err(|e| StentorFfiError::Media(e.to_string()))
}

fn to_native_header(header: &FfiStreamHeader) -> Result<StreamHeader, StentorFfiError> {
    let nonce_prefix: [u8; STREAM_NONCE_PREFIX_LEN] =
        header.nonce_prefix.as_slice().try_into().map_err(|_| {
            StentorFfiError::InvalidArgument(format!(
                "nonce_prefix must be {STREAM_NONCE_PREFIX_LEN} bytes, got {}",
                header.nonce_prefix.len()
            ))
        })?;
    let root_hash = to_array_32(&header.root_hash, "root_hash")?;
    Ok(StreamHeader {
        nonce_prefix,
        chunk_size: header.chunk_size,
        plaintext_len: header.plaintext_len,
        ciphertext_len: header.ciphertext_len,
        root_hash,
    })
}
