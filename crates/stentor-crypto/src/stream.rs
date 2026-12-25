//! STREAM chunked AEAD encryption (`XChaCha20-Poly1305`) for end-to-end encrypted
//! media and file transfers with constant-memory streaming and O(1) range seeking.
//!
//! Frame layout:
//! - Each plaintext chunk of at most `chunk_size` bytes is encrypted with
//!   `XChaCha20-Poly1305`, adding a 16-byte authentication tag.
//! - An empty plaintext (`0` bytes) produces **one final empty frame of 16 bytes**
//!   so truncation is always detected.
//! - Non-empty plaintexts split into `ceil(plaintext_len / chunk_size)` frames,
//!   where every non-final frame contains exactly `chunk_size` plaintext bytes.
//!
//! Nonce layout (24 bytes):
//! `[nonce_prefix (15 B) || chunk_index.to_be_bytes() (8 B) || is_final (0x00 | 0x01)]`
//!
//! Associated data (AAD) layout (30 bytes):
//! `[b"stentor:stream:v1" (17 B) || chunk_index.to_be_bytes() (8 B) || is_final (1 B) || (chunk_size as u32).to_be_bytes() (4 B)]`

use chacha20poly1305::{
    Tag, XChaCha20Poly1305, XNonce,
    aead::{Aead, AeadInPlace, KeyInit, Payload},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use stentor_core::RngSource;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Default plaintext chunk size (64 KiB).
pub const DEFAULT_CHUNK_SIZE: usize = 64 * 1024;

/// Length in bytes of a [`StreamKey`].
pub const STREAM_KEY_SIZE: usize = 32;

/// Length in bytes of the random per-stream nonce prefix.
pub const STREAM_NONCE_PREFIX_LEN: usize = 15;

/// Length in bytes of the Poly1305 authentication tag appended to each frame.
pub const STREAM_TAG_SIZE: usize = 16;

/// Full XChaCha20-Poly1305 nonce length (`15 + 8 + 1`).
const STREAM_NONCE_LEN: usize = 24;

/// Domain-separation prefix for per-chunk AAD.
const STREAM_AAD_PREFIX: &[u8; 17] = b"stentor:stream:v1";

/// Full AAD length (`17 + 8 + 1 + 4`).
const STREAM_AAD_LEN: usize = 30;

/// Errors returned by STREAM chunked AEAD operations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum StreamError {
    /// Chunk size was zero, exceeded `u32::MAX`, overflowed frame math, or violated canonical framing.
    #[error("invalid chunk size")]
    InvalidChunkSize,
    /// Requested plaintext or ciphertext range was empty, inverted, or out of bounds.
    #[error("invalid byte range")]
    InvalidRange,
    /// Randomness source failed while generating key or nonce material.
    #[error("stream rng error: {0}")]
    Rng(String),
    /// AEAD encryption or decryption failed (wrong key, nonce, AAD, or tampered ciphertext).
    #[error("stream cipher authentication failed")]
    Cipher,
    /// Stream ciphertext was empty or missing its terminating final frame.
    #[error("truncated stream ciphertext")]
    TruncatedStream,
    /// Chunk index was out of order, called after the final frame, or structurally corrupted.
    #[error("reordered or corrupted stream chunk")]
    ReorderedOrCorrupted,
    /// Ciphertext length cannot correspond to any canonical STREAM frame sequence.
    #[error("invalid ciphertext length")]
    InvalidCiphertextLength,
    /// Rolling SHA-256 root hash over ciphertext frames did not match the expected value.
    #[error("stream root hash mismatch")]
    HashMismatch,
}

/// Zeroized 256-bit symmetric key for encrypting and decrypting a single media stream.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct StreamKey([u8; STREAM_KEY_SIZE]);

impl StreamKey {
    /// Wrap a raw 32-byte key.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; STREAM_KEY_SIZE]) -> Self {
        Self(bytes)
    }

    /// Generate a fresh random 256-bit stream key.
    pub fn generate(rng: &dyn RngSource) -> Result<Self, StreamError> {
        let mut bytes = [0u8; STREAM_KEY_SIZE];
        rng.fill_bytes(&mut bytes)
            .map_err(|e| StreamError::Rng(e.to_string()))?;
        Ok(Self(bytes))
    }

    /// Borrow the raw key bytes (never log or transmit to the blind server).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; STREAM_KEY_SIZE] {
        &self.0
    }
}

/// Metadata header accompanying a STREAM-encrypted blob (carried inside E2EE messages).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamHeader {
    /// Random 15-byte nonce prefix unique to this stream.
    pub nonce_prefix: [u8; STREAM_NONCE_PREFIX_LEN],
    /// Plaintext chunk size in bytes.
    pub chunk_size: u32,
    /// Total plaintext length in bytes.
    pub plaintext_len: u64,
    /// Total ciphertext length in bytes (including per-chunk Poly1305 tags).
    pub ciphertext_len: u64,
    /// SHA-256 digest over all ciphertext frames concatenated in order.
    pub root_hash: [u8; 32],
}

/// Ciphertext byte range aligned to full STREAM chunk boundaries for a plaintext range seek.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlignedCiphertextRange {
    /// Index of the first chunk containing requested plaintext.
    pub first_chunk: u64,
    /// Index of the last chunk containing requested plaintext.
    pub last_chunk: u64,
    /// Inclusive start offset in the ciphertext blob.
    pub ct_start: u64,
    /// Inclusive end offset in the ciphertext blob.
    pub ct_end_inclusive: u64,
    /// Byte offset inside the decrypted `first_chunk` where the requested plaintext begins.
    pub slice_offset_in_first: usize,
    /// Exact number of plaintext bytes represented by the original request.
    pub plaintext_len: u64,
}

fn validate_chunk_size(chunk_size: usize) -> Result<u32, StreamError> {
    if chunk_size == 0 {
        return Err(StreamError::InvalidChunkSize);
    }
    let cs_u32 = u32::try_from(chunk_size).map_err(|_| StreamError::InvalidChunkSize)?;
    chunk_size
        .checked_add(STREAM_TAG_SIZE)
        .ok_or(StreamError::InvalidChunkSize)?;
    Ok(cs_u32)
}

/// Build the exact 24-byte `XChaCha20-Poly1305` nonce for a STREAM chunk.
#[must_use]
pub fn build_nonce(
    nonce_prefix: &[u8; STREAM_NONCE_PREFIX_LEN],
    chunk_index: u64,
    is_final: bool,
) -> [u8; STREAM_NONCE_LEN] {
    let mut nonce = [0u8; STREAM_NONCE_LEN];
    nonce[..STREAM_NONCE_PREFIX_LEN].copy_from_slice(nonce_prefix);
    nonce[STREAM_NONCE_PREFIX_LEN..STREAM_NONCE_PREFIX_LEN + 8]
        .copy_from_slice(&chunk_index.to_be_bytes());
    nonce[STREAM_NONCE_LEN - 1] = u8::from(is_final);
    nonce
}

/// Build the exact 30-byte associated data (AAD) for a STREAM chunk.
#[must_use]
pub fn build_aad(chunk_index: u64, is_final: bool, chunk_size: u32) -> [u8; STREAM_AAD_LEN] {
    let mut aad = [0u8; STREAM_AAD_LEN];
    aad[..17].copy_from_slice(STREAM_AAD_PREFIX);
    aad[17..25].copy_from_slice(&chunk_index.to_be_bytes());
    aad[25] = u8::from(is_final);
    aad[26..30].copy_from_slice(&chunk_size.to_be_bytes());
    aad
}

/// Compute the canonical ciphertext length for a plaintext of `plaintext_len` bytes.
///
/// An empty plaintext (`0` bytes) yields a single 16-byte final empty frame so
/// truncation is always detectable.
pub fn ciphertext_len_for_plaintext(
    plaintext_len: u64,
    chunk_size: usize,
) -> Result<u64, StreamError> {
    validate_chunk_size(chunk_size)?;
    if plaintext_len == 0 {
        return Ok(STREAM_TAG_SIZE as u64);
    }
    let num_chunks = plaintext_len.div_ceil(chunk_size as u64);
    let overhead = num_chunks
        .checked_mul(STREAM_TAG_SIZE as u64)
        .ok_or(StreamError::InvalidRange)?;
    plaintext_len
        .checked_add(overhead)
        .ok_or(StreamError::InvalidRange)
}

/// Compute the canonical plaintext length corresponding to `ciphertext_len` bytes.
pub fn plaintext_len_for_ciphertext(
    ciphertext_len: u64,
    chunk_size: usize,
) -> Result<u64, StreamError> {
    validate_chunk_size(chunk_size)?;
    let cs = chunk_size as u64;
    let tag = STREAM_TAG_SIZE as u64;
    let ct_frame_len = cs.checked_add(tag).ok_or(StreamError::InvalidChunkSize)?;

    if ciphertext_len < tag {
        return Err(StreamError::InvalidCiphertextLength);
    }
    if ciphertext_len == tag {
        return Ok(0);
    }

    let full_frames = ciphertext_len / ct_frame_len;
    let remainder = ciphertext_len % ct_frame_len;
    if remainder == 0 {
        full_frames.checked_mul(cs).ok_or(StreamError::InvalidRange)
    } else if remainder > tag {
        let base = full_frames
            .checked_mul(cs)
            .ok_or(StreamError::InvalidRange)?;
        base.checked_add(remainder - tag)
            .ok_or(StreamError::InvalidRange)
    } else {
        Err(StreamError::InvalidCiphertextLength)
    }
}

/// Map an inclusive plaintext byte range `[start, end_inclusive]` to the smallest
/// chunk-aligned ciphertext byte range required to decrypt and authenticate it.
pub fn map_plaintext_range_to_ciphertext(
    start: u64,
    end_inclusive: u64,
    total_plaintext_len: u64,
    chunk_size: usize,
) -> Result<AlignedCiphertextRange, StreamError> {
    validate_chunk_size(chunk_size)?;
    if total_plaintext_len == 0 || start > end_inclusive || end_inclusive >= total_plaintext_len {
        return Err(StreamError::InvalidRange);
    }

    let cs = chunk_size as u64;
    let ct_frame_len = cs
        .checked_add(STREAM_TAG_SIZE as u64)
        .ok_or(StreamError::InvalidChunkSize)?;
    let total_ct_len = ciphertext_len_for_plaintext(total_plaintext_len, chunk_size)?;

    let first_chunk = start / cs;
    let last_chunk = end_inclusive / cs;
    let final_chunk_index = (total_plaintext_len - 1) / cs;

    let ct_start = first_chunk
        .checked_mul(ct_frame_len)
        .ok_or(StreamError::InvalidRange)?;
    let ct_end_inclusive = if last_chunk == final_chunk_index {
        total_ct_len - 1
    } else {
        let last_start = last_chunk
            .checked_mul(ct_frame_len)
            .ok_or(StreamError::InvalidRange)?;
        last_start
            .checked_add(ct_frame_len - 1)
            .ok_or(StreamError::InvalidRange)?
    };
    let slice_offset_in_first =
        usize::try_from(start % cs).map_err(|_| StreamError::InvalidRange)?;
    let plaintext_len = end_inclusive
        .checked_sub(start)
        .and_then(|d| d.checked_add(1))
        .ok_or(StreamError::InvalidRange)?;

    Ok(AlignedCiphertextRange {
        first_chunk,
        last_chunk,
        ct_start,
        ct_end_inclusive,
        slice_offset_in_first,
        plaintext_len,
    })
}

/// Incremental STREAM encryptor computing a rolling SHA-256 hash over ciphertext frames.
pub struct StreamEncryptor {
    cipher: XChaCha20Poly1305,
    nonce_prefix: [u8; STREAM_NONCE_PREFIX_LEN],
    chunk_size: u32,
    next_chunk_index: u64,
    hasher: Sha256,
    finished: bool,
}

impl StreamEncryptor {
    /// Create a new encryptor using `key`, a fresh unique `nonce_prefix`, and `chunk_size`.
    pub fn new(
        key: &StreamKey,
        nonce_prefix: [u8; STREAM_NONCE_PREFIX_LEN],
        chunk_size: usize,
    ) -> Result<Self, StreamError> {
        let chunk_size_u32 = validate_chunk_size(chunk_size)?;
        Ok(Self {
            cipher: XChaCha20Poly1305::new(key.as_bytes().into()),
            nonce_prefix,
            chunk_size: chunk_size_u32,
            next_chunk_index: 0,
            hasher: Sha256::new(),
            finished: false,
        })
    }

    /// Encrypt the next plaintext chunk in sequence and feed its ciphertext into the root hash.
    ///
    /// Canonical framing rules:
    /// - Non-final chunks must be exactly `chunk_size` bytes long.
    /// - The final chunk may be `0..=chunk_size` bytes for chunk 0, or `1..=chunk_size`
    ///   bytes after at least one prior chunk.
    pub fn encrypt_next_chunk(
        &mut self,
        plaintext: &[u8],
        is_final: bool,
    ) -> Result<Vec<u8>, StreamError> {
        if self.finished {
            return Err(StreamError::ReorderedOrCorrupted);
        }
        let max_len = self.chunk_size as usize;
        if plaintext.len() > max_len {
            return Err(StreamError::InvalidChunkSize);
        }
        if !is_final && plaintext.len() != max_len {
            return Err(StreamError::InvalidChunkSize);
        }
        if is_final && self.next_chunk_index > 0 && plaintext.is_empty() {
            return Err(StreamError::InvalidChunkSize);
        }

        let chunk_index = self.next_chunk_index;
        let nonce_bytes = build_nonce(&self.nonce_prefix, chunk_index, is_final);
        let aad = build_aad(chunk_index, is_final, self.chunk_size);
        let nonce = XNonce::from(nonce_bytes);
        let ct = self
            .cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| StreamError::Cipher)?;

        self.hasher.update(&ct);
        self.next_chunk_index = chunk_index
            .checked_add(1)
            .ok_or(StreamError::ReorderedOrCorrupted)?;
        if is_final {
            self.finished = true;
        }
        Ok(ct)
    }

    /// Encrypt the next chunk directly into `out`, avoiding per-chunk heap allocations.
    fn encrypt_next_chunk_into(
        &mut self,
        plaintext: &[u8],
        is_final: bool,
        out: &mut Vec<u8>,
    ) -> Result<(), StreamError> {
        if self.finished {
            return Err(StreamError::ReorderedOrCorrupted);
        }
        let max_len = self.chunk_size as usize;
        if plaintext.len() > max_len {
            return Err(StreamError::InvalidChunkSize);
        }
        if !is_final && plaintext.len() != max_len {
            return Err(StreamError::InvalidChunkSize);
        }
        if is_final && self.next_chunk_index > 0 && plaintext.is_empty() {
            return Err(StreamError::InvalidChunkSize);
        }

        let chunk_index = self.next_chunk_index;
        let nonce_bytes = build_nonce(&self.nonce_prefix, chunk_index, is_final);
        let aad = build_aad(chunk_index, is_final, self.chunk_size);
        let nonce = XNonce::from(nonce_bytes);

        let frame_start = out.len();
        out.extend_from_slice(plaintext);
        let tag = self
            .cipher
            .encrypt_in_place_detached(&nonce, &aad, &mut out[frame_start..])
            .map_err(|_| {
                out.truncate(frame_start);
                StreamError::Cipher
            })?;
        out.extend_from_slice(&tag);

        self.hasher.update(&out[frame_start..]);
        self.next_chunk_index = chunk_index
            .checked_add(1)
            .ok_or(StreamError::ReorderedOrCorrupted)?;
        if is_final {
            self.finished = true;
        }
        Ok(())
    }

    /// Finalize the encryptor and return the rolling SHA-256 root hash over ciphertext frames.
    #[must_use]
    pub fn finish(self) -> [u8; 32] {
        self.hasher.finalize().into()
    }
}

/// Encrypt an entire plaintext buffer in memory and return `(ciphertext, StreamHeader)`.
pub fn encrypt_bytes(
    key: &StreamKey,
    rng: &dyn RngSource,
    plaintext: &[u8],
    chunk_size: usize,
) -> Result<(Vec<u8>, StreamHeader), StreamError> {
    let chunk_size_u32 = validate_chunk_size(chunk_size)?;
    let mut nonce_prefix = [0u8; STREAM_NONCE_PREFIX_LEN];
    rng.fill_bytes(&mut nonce_prefix)
        .map_err(|e| StreamError::Rng(e.to_string()))?;

    let expected_ct_len = ciphertext_len_for_plaintext(plaintext.len() as u64, chunk_size)?;
    let mut enc = StreamEncryptor::new(key, nonce_prefix, chunk_size)?;
    let mut out = Vec::with_capacity(usize::try_from(expected_ct_len).unwrap_or(0));

    if plaintext.is_empty() {
        enc.encrypt_next_chunk_into(&[], true, &mut out)?;
    } else {
        let mut chunks = plaintext.chunks(chunk_size).peekable();
        while let Some(chunk) = chunks.next() {
            let is_final = chunks.peek().is_none();
            enc.encrypt_next_chunk_into(chunk, is_final, &mut out)?;
        }
    }

    let root_hash = enc.finish();
    let header = StreamHeader {
        nonce_prefix,
        chunk_size: chunk_size_u32,
        plaintext_len: plaintext.len() as u64,
        ciphertext_len: out.len() as u64,
        root_hash,
    };
    Ok((out, header))
}

/// Streaming and random-access decryptor for STREAM-encrypted blobs.
pub struct StreamDecryptor {
    cipher: XChaCha20Poly1305,
    nonce_prefix: [u8; STREAM_NONCE_PREFIX_LEN],
    chunk_size: u32,
}

impl StreamDecryptor {
    /// Create a decryptor for a stream encrypted with `key`, `nonce_prefix`, and `chunk_size`.
    pub fn new(
        key: &StreamKey,
        nonce_prefix: [u8; STREAM_NONCE_PREFIX_LEN],
        chunk_size: usize,
    ) -> Result<Self, StreamError> {
        let chunk_size_u32 = validate_chunk_size(chunk_size)?;
        Ok(Self {
            cipher: XChaCha20Poly1305::new(key.as_bytes().into()),
            nonce_prefix,
            chunk_size: chunk_size_u32,
        })
    }

    /// Create a decryptor from a [`StreamKey`] and [`StreamHeader`].
    pub fn from_header(key: &StreamKey, header: &StreamHeader) -> Result<Self, StreamError> {
        Self::new(key, header.nonce_prefix, header.chunk_size as usize)
    }

    /// Decrypt and authenticate a single ciphertext frame at `chunk_index`.
    pub fn decrypt_chunk(
        &self,
        chunk_index: u64,
        is_final: bool,
        ct_frame: &[u8],
    ) -> Result<Vec<u8>, StreamError> {
        if ct_frame.len() < STREAM_TAG_SIZE {
            return Err(StreamError::InvalidCiphertextLength);
        }
        let max_ct_len = (self.chunk_size as usize)
            .checked_add(STREAM_TAG_SIZE)
            .ok_or(StreamError::InvalidChunkSize)?;
        if ct_frame.len() > max_ct_len {
            return Err(StreamError::InvalidCiphertextLength);
        }
        if !is_final && ct_frame.len() != max_ct_len {
            return Err(StreamError::InvalidCiphertextLength);
        }

        let nonce_bytes = build_nonce(&self.nonce_prefix, chunk_index, is_final);
        let aad = build_aad(chunk_index, is_final, self.chunk_size);
        let nonce = XNonce::from(nonce_bytes);
        self.cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ct_frame,
                    aad: &aad,
                },
            )
            .map_err(|_| StreamError::Cipher)
    }

    /// Decrypt a single ciphertext frame directly into `out`, zeroizing partial output on error.
    fn decrypt_chunk_into(
        &self,
        chunk_index: u64,
        is_final: bool,
        ct_frame: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), StreamError> {
        if ct_frame.len() < STREAM_TAG_SIZE {
            return Err(StreamError::InvalidCiphertextLength);
        }
        let max_ct_len = (self.chunk_size as usize)
            .checked_add(STREAM_TAG_SIZE)
            .ok_or(StreamError::InvalidChunkSize)?;
        if ct_frame.len() > max_ct_len {
            return Err(StreamError::InvalidCiphertextLength);
        }
        if !is_final && ct_frame.len() != max_ct_len {
            return Err(StreamError::InvalidCiphertextLength);
        }

        let payload_len = ct_frame.len() - STREAM_TAG_SIZE;
        let (ct_body, tag_bytes) = ct_frame.split_at(payload_len);
        let tag_arr: [u8; STREAM_TAG_SIZE] = tag_bytes
            .try_into()
            .map_err(|_| StreamError::InvalidCiphertextLength)?;
        let tag = Tag::from(tag_arr);
        let nonce_bytes = build_nonce(&self.nonce_prefix, chunk_index, is_final);
        let aad = build_aad(chunk_index, is_final, self.chunk_size);
        let nonce = XNonce::from(nonce_bytes);

        let start = out.len();
        out.extend_from_slice(ct_body);
        if self
            .cipher
            .decrypt_in_place_detached(&nonce, &aad, &mut out[start..], &tag)
            .is_err()
        {
            out[start..].zeroize();
            out.truncate(start);
            return Err(StreamError::Cipher);
        }
        Ok(())
    }

    /// Decrypt and slice a chunk-aligned ciphertext byte range produced by
    /// [`map_plaintext_range_to_ciphertext`].
    pub fn decrypt_range(
        &self,
        ct_slice: &[u8],
        range: &AlignedCiphertextRange,
        total_ciphertext_len: u64,
    ) -> Result<Vec<u8>, StreamError> {
        let cs_usize = self.chunk_size as usize;
        let cs = u64::from(self.chunk_size);
        let ct_frame_len = cs
            .checked_add(STREAM_TAG_SIZE as u64)
            .ok_or(StreamError::InvalidChunkSize)?;
        let ct_frame_len_usize = cs_usize
            .checked_add(STREAM_TAG_SIZE)
            .ok_or(StreamError::InvalidChunkSize)?;

        if range.first_chunk > range.last_chunk
            || range.ct_start > range.ct_end_inclusive
            || range.ct_end_inclusive >= total_ciphertext_len
            || range.plaintext_len == 0
        {
            return Err(StreamError::InvalidRange);
        }

        let expected_slice_len = range
            .ct_end_inclusive
            .checked_sub(range.ct_start)
            .and_then(|d| d.checked_add(1))
            .ok_or(StreamError::InvalidRange)?;
        if ct_slice.len() as u64 != expected_slice_len {
            return Err(StreamError::InvalidCiphertextLength);
        }

        let total_plaintext_len = plaintext_len_for_ciphertext(total_ciphertext_len, cs_usize)?;
        if total_plaintext_len == 0 {
            return Err(StreamError::InvalidRange);
        }
        let final_chunk_index = (total_plaintext_len - 1) / cs;
        if range.last_chunk > final_chunk_index {
            return Err(StreamError::InvalidRange);
        }

        let expected_ct_start = range
            .first_chunk
            .checked_mul(ct_frame_len)
            .ok_or(StreamError::InvalidRange)?;
        if range.ct_start != expected_ct_start {
            return Err(StreamError::InvalidRange);
        }
        let expected_ct_end = if range.last_chunk == final_chunk_index {
            total_ciphertext_len - 1
        } else {
            range
                .last_chunk
                .checked_mul(ct_frame_len)
                .and_then(|s| s.checked_add(ct_frame_len - 1))
                .ok_or(StreamError::InvalidRange)?
        };
        if range.ct_end_inclusive != expected_ct_end {
            return Err(StreamError::InvalidRange);
        }

        let cap = usize::try_from(range.plaintext_len).map_err(|_| StreamError::InvalidRange)?;
        let mut out = Vec::with_capacity(cap);
        let mut scratch = zeroize::Zeroizing::new(Vec::new());
        let mut offset = 0usize;

        for chunk_idx in range.first_chunk..=range.last_chunk {
            let is_final = chunk_idx == final_chunk_index;
            let frame = if chunk_idx < range.last_chunk {
                let end = offset.checked_add(ct_frame_len_usize).ok_or_else(|| {
                    out.zeroize();
                    StreamError::InvalidCiphertextLength
                })?;
                let slice = ct_slice.get(offset..end).ok_or_else(|| {
                    out.zeroize();
                    StreamError::InvalidCiphertextLength
                })?;
                offset = end;
                slice
            } else {
                &ct_slice[offset..]
            };

            let start_in_chunk = if chunk_idx == range.first_chunk {
                range.slice_offset_in_first
            } else {
                0
            };
            let remaining = cap.saturating_sub(out.len());
            let pt_len = frame.len().saturating_sub(STREAM_TAG_SIZE);
            if start_in_chunk == 0 && pt_len <= remaining {
                if let Err(err) = self.decrypt_chunk_into(chunk_idx, is_final, frame, &mut out) {
                    out.zeroize();
                    return Err(err);
                }
            } else {
                scratch.clear();
                if let Err(err) = self.decrypt_chunk_into(chunk_idx, is_final, frame, &mut scratch)
                {
                    out.zeroize();
                    return Err(err);
                }
                if start_in_chunk > scratch.len() {
                    out.zeroize();
                    return Err(StreamError::InvalidRange);
                }
                let available = &scratch[start_in_chunk..];
                let take = available.len().min(remaining);
                out.extend_from_slice(&available[..take]);
                scratch.zeroize();
            }
        }

        if out.len() as u64 != range.plaintext_len {
            out.zeroize();
            return Err(StreamError::InvalidRange);
        }
        Ok(out)
    }

    /// Decrypt and authenticate an entire ciphertext buffer, optionally checking
    /// its rolling SHA-256 root hash in constant time.
    pub fn decrypt_all(
        &self,
        ct: &[u8],
        expected_root_hash: Option<&[u8; 32]>,
    ) -> Result<Vec<u8>, StreamError> {
        if ct.is_empty() {
            return Err(StreamError::TruncatedStream);
        }

        if let Some(expected) = expected_root_hash {
            let actual: [u8; 32] = Sha256::digest(ct).into();
            if !bool::from(actual.ct_eq(expected)) {
                return Err(StreamError::HashMismatch);
            }
        }

        let cs_usize = self.chunk_size as usize;
        let expected_pt_len = plaintext_len_for_ciphertext(ct.len() as u64, cs_usize)?;
        let ct_frame_len = cs_usize
            .checked_add(STREAM_TAG_SIZE)
            .ok_or(StreamError::InvalidChunkSize)?;

        let mut out = Vec::with_capacity(usize::try_from(expected_pt_len).unwrap_or(0));
        let mut frames = ct.chunks(ct_frame_len).enumerate().peekable();
        while let Some((idx, frame)) = frames.next() {
            let is_final = frames.peek().is_none();
            if let Err(err) = self.decrypt_chunk_into(idx as u64, is_final, frame, &mut out) {
                out.zeroize();
                return Err(err);
            }
        }

        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stentor_core::SeededRng;

    #[test]
    fn nonce_and_aad_exact_layout() {
        let prefix = [0xAA; STREAM_NONCE_PREFIX_LEN];
        let nonce = build_nonce(&prefix, 0x0102_0304_0506_0708, true);
        assert_eq!(nonce.len(), 24);
        assert_eq!(&nonce[..15], &prefix);
        assert_eq!(&nonce[15..23], &0x0102_0304_0506_0708u64.to_be_bytes());
        assert_eq!(nonce[23], 0x01);

        let nonce_nf = build_nonce(&prefix, 0, false);
        assert_eq!(nonce_nf[23], 0x00);

        let aad = build_aad(7, false, DEFAULT_CHUNK_SIZE as u32);
        assert_eq!(aad.len(), 30);
        assert_eq!(&aad[..17], b"stentor:stream:v1");
        assert_eq!(&aad[17..25], &7u64.to_be_bytes());
        assert_eq!(aad[25], 0x00);
        assert_eq!(&aad[26..30], &(DEFAULT_CHUNK_SIZE as u32).to_be_bytes());
    }

    #[test]
    fn empty_file_produces_16_byte_final_frame() {
        let rng = SeededRng::new(1);
        let key = StreamKey::generate(&rng).expect("key");
        assert_eq!(
            ciphertext_len_for_plaintext(0, 64).expect("ct len"),
            STREAM_TAG_SIZE as u64
        );
        assert_eq!(
            plaintext_len_for_ciphertext(STREAM_TAG_SIZE as u64, 64).expect("pt len"),
            0
        );

        let (ct, header) = encrypt_bytes(&key, &rng, &[], 64).expect("encrypt");
        assert_eq!(ct.len(), 16);
        assert_eq!(header.plaintext_len, 0);
        assert_eq!(header.ciphertext_len, 16);

        let dec = StreamDecryptor::from_header(&key, &header).expect("dec");
        let pt = dec
            .decrypt_all(&ct, Some(&header.root_hash))
            .expect("decrypt empty");
        assert!(pt.is_empty());

        // Truncating the empty final frame must fail.
        assert_eq!(
            dec.decrypt_all(&[], None),
            Err(StreamError::TruncatedStream)
        );
        assert_eq!(
            dec.decrypt_all(&ct[..15], None),
            Err(StreamError::InvalidCiphertextLength)
        );
    }

    #[test]
    fn exact_chunk_boundary_roundtrip() {
        let rng = SeededRng::new(2);
        let key = StreamKey::generate(&rng).expect("key");
        let chunk_size = 128;

        for mult in [1usize, 2, 4] {
            let plaintext: Vec<u8> = (0..chunk_size * mult)
                .map(|i| (i.wrapping_mul(37)) as u8)
                .collect();
            let expected_ct_len =
                ciphertext_len_for_plaintext(plaintext.len() as u64, chunk_size).expect("ct len");
            assert_eq!(
                expected_ct_len,
                (plaintext.len() + mult * STREAM_TAG_SIZE) as u64
            );
            assert_eq!(
                plaintext_len_for_ciphertext(expected_ct_len, chunk_size).expect("pt len"),
                plaintext.len() as u64
            );

            let (ct, header) = encrypt_bytes(&key, &rng, &plaintext, chunk_size).expect("enc");
            assert_eq!(ct.len() as u64, expected_ct_len);
            let dec = StreamDecryptor::from_header(&key, &header).expect("dec");
            let pt = dec
                .decrypt_all(&ct, Some(&header.root_hash))
                .expect("dec all");
            assert_eq!(pt, plaintext);
        }

        // Canonical ciphertext length rejects trailing empty frame after full frames.
        assert_eq!(
            plaintext_len_for_ciphertext(
                (chunk_size + STREAM_TAG_SIZE + STREAM_TAG_SIZE) as u64,
                chunk_size
            ),
            Err(StreamError::InvalidCiphertextLength)
        );
    }

    #[test]
    fn multi_chunk_incremental_roundtrip_and_order_guards() {
        let rng = SeededRng::new(3);
        let key = StreamKey::generate(&rng).expect("key");
        let prefix = [0x42; STREAM_NONCE_PREFIX_LEN];
        let chunk_size = 32;

        let mut enc = StreamEncryptor::new(&key, prefix, chunk_size).expect("enc");
        // Non-final chunk must equal chunk_size.
        assert_eq!(
            enc.encrypt_next_chunk(&[1u8; 10], false),
            Err(StreamError::InvalidChunkSize)
        );

        let p0 = vec![0x11u8; 32];
        let p1 = vec![0x22u8; 32];
        let p2 = vec![0x33u8; 13];
        let c0 = enc.encrypt_next_chunk(&p0, false).expect("c0");
        let c1 = enc.encrypt_next_chunk(&p1, false).expect("c1");
        let c2 = enc.encrypt_next_chunk(&p2, true).expect("c2");

        // Writing after final frame fails.
        assert_eq!(
            enc.encrypt_next_chunk(&[0u8; 1], true),
            Err(StreamError::ReorderedOrCorrupted)
        );
        let root_hash = enc.finish();

        let mut full_ct = Vec::new();
        full_ct.extend_from_slice(&c0);
        full_ct.extend_from_slice(&c1);
        full_ct.extend_from_slice(&c2);

        let dec = StreamDecryptor::new(&key, prefix, chunk_size).expect("dec");
        let pt = dec
            .decrypt_all(&full_ct, Some(&root_hash))
            .expect("dec all");
        let mut expected_pt = p0;
        expected_pt.extend_from_slice(&p1);
        expected_pt.extend_from_slice(&p2);
        assert_eq!(pt, expected_pt);
    }

    #[test]
    fn range_seek_single_and_multiple_chunks() {
        let rng = SeededRng::new(4);
        let key = StreamKey::generate(&rng).expect("key");
        let chunk_size = 64;
        let plaintext: Vec<u8> = (0..250u32).map(|i| (i & 0xFF) as u8).collect();
        let (ct, header) = encrypt_bytes(&key, &rng, &plaintext, chunk_size).expect("enc");
        let dec = StreamDecryptor::from_header(&key, &header).expect("dec");

        // Single-chunk interior slice.
        let cases = [
            (0u64, 0u64),
            (10, 50),
            (63, 64),   // exact boundary crossing
            (50, 190),  // spans 3 chunks
            (192, 249), // final partial chunk
            (0, 249),   // entire file
        ];

        for (start, end) in cases {
            let range =
                map_plaintext_range_to_ciphertext(start, end, plaintext.len() as u64, chunk_size)
                    .expect("map");
            let ct_slice = &ct[range.ct_start as usize..=range.ct_end_inclusive as usize];
            let got = dec
                .decrypt_range(ct_slice, &range, ct.len() as u64)
                .expect("decrypt_range");
            assert_eq!(got, &plaintext[start as usize..=end as usize]);
        }

        // Invalid range cases.
        assert_eq!(
            map_plaintext_range_to_ciphertext(10, 5, 250, chunk_size),
            Err(StreamError::InvalidRange)
        );
        assert_eq!(
            map_plaintext_range_to_ciphertext(0, 250, 250, chunk_size),
            Err(StreamError::InvalidRange)
        );
        assert_eq!(
            map_plaintext_range_to_ciphertext(0, 0, 0, chunk_size),
            Err(StreamError::InvalidRange)
        );
    }

    #[test]
    fn tamper_truncation_reorder_wrong_key_and_hash_mismatch_fail() {
        let rng = SeededRng::new(5);
        let key = StreamKey::generate(&rng).expect("key");
        let wrong_key = StreamKey::generate(&rng).expect("wrong_key");
        let chunk_size = 64;
        let plaintext: Vec<u8> = (0..180u32).map(|i| (i * 3) as u8).collect();
        let (ct, header) = encrypt_bytes(&key, &rng, &plaintext, chunk_size).expect("enc");
        let dec = StreamDecryptor::from_header(&key, &header).expect("dec");
        let frame_len = chunk_size + STREAM_TAG_SIZE;

        // 1. Bit-flip failure.
        let mut flipped = ct.clone();
        flipped[17] ^= 0x01;
        assert_eq!(dec.decrypt_all(&flipped, None), Err(StreamError::Cipher));

        // 2. Truncation failure (drop final chunk -> last remaining chunk lacks final flag).
        let truncated = &ct[..2 * frame_len];
        assert_eq!(dec.decrypt_all(truncated, None), Err(StreamError::Cipher));

        // 3. Chunk-reorder failure (swap chunk 0 and chunk 1).
        let mut reordered = ct.clone();
        let (left, right) = reordered.split_at_mut(frame_len);
        left.swap_with_slice(&mut right[..frame_len]);
        assert_eq!(dec.decrypt_all(&reordered, None), Err(StreamError::Cipher));

        // 4. Wrong key failure.
        let wrong_dec = StreamDecryptor::from_header(&wrong_key, &header).expect("wrong_dec");
        assert_eq!(wrong_dec.decrypt_all(&ct, None), Err(StreamError::Cipher));

        // 5. Root-hash mismatch failure.
        let mut bad_hash = header.root_hash;
        bad_hash[0] ^= 0x80;
        assert_eq!(
            dec.decrypt_all(&ct, Some(&bad_hash)),
            Err(StreamError::HashMismatch)
        );
    }
}
