//! Client-side encrypted media attachment descriptors, transfer progress/cancel
//! controls, and resumable upload/range-download helpers built on STREAM AEAD.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use serde::{Deserialize, Serialize};
use stentor_crypto::stream::{
    AlignedCiphertextRange, StreamDecryptor, ciphertext_len_for_plaintext,
    map_plaintext_range_to_ciphertext,
};

use crate::error::{ClientError, Result};

/// High-level media category carried inside an end-to-end encrypted attachment descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaKind {
    /// Still image attachment.
    Image,
    /// Video attachment.
    Video,
    /// Audio file attachment.
    Audio,
    /// Voice note with optional waveform preview.
    VoiceNote,
    /// Arbitrary file/document attachment.
    Document,
}

/// End-to-end encrypted media attachment descriptor transmitted inside message plaintext.
///
/// The blind server only ever sees the opaque ciphertext blob referenced by `blob_id`;
/// filenames, MIME types, keys, hashes, dimensions, and thumbnails remain E2EE.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaAttachment {
    /// Opaque server-assigned blob identifier (32 lowercase hex characters).
    pub blob_id: String,
    /// Attachment category.
    pub kind: MediaKind,
    /// Client-side MIME type (never sent to the server in plaintext).
    pub mime_type: String,
    /// Client-side display filename (never sent to the server in plaintext).
    pub file_name: String,
    /// Total plaintext byte length.
    pub plaintext_len: u64,
    /// Total ciphertext byte length including STREAM tags.
    pub ciphertext_len: u64,
    /// STREAM plaintext chunk size in bytes.
    pub chunk_size: u32,
    /// Base64-encoded 32-byte STREAM content key.
    pub key_b64: String,
    /// Base64-encoded 15-byte STREAM nonce prefix.
    pub nonce_prefix_b64: String,
    /// Hex-encoded SHA-256 root hash over concatenated ciphertext frames.
    pub root_hash_hex: String,
    /// Optional image/video pixel width.
    pub width: Option<u32>,
    /// Optional image/video pixel height.
    pub height: Option<u32>,
    /// Optional audio/video duration in milliseconds.
    pub duration_ms: Option<u64>,
    /// Optional quantized waveform amplitude samples for voice notes.
    pub waveform: Option<Vec<u8>>,
    /// Optional BlurHash placeholder string for progressive preview.
    pub blurhash: Option<String>,
    /// Optional base64-encoded encrypted/inlined thumbnail bytes.
    pub thumbnail_b64: Option<String>,
    /// Whether this attachment was forwarded by reference from another message.
    pub forwarded: bool,
}

impl std::fmt::Debug for MediaAttachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaAttachment")
            .field("blob_id", &self.blob_id)
            .field("kind", &self.kind)
            .field("mime_type", &self.mime_type)
            .field("file_name", &self.file_name)
            .field("plaintext_len", &self.plaintext_len)
            .field("ciphertext_len", &self.ciphertext_len)
            .field("chunk_size", &self.chunk_size)
            .field("key_b64", &"[REDACTED]")
            .field("nonce_prefix_b64", &"[REDACTED]")
            .field("root_hash_hex", &self.root_hash_hex)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("duration_ms", &self.duration_ms)
            .field("waveform_len", &self.waveform.as_ref().map(Vec::len))
            .field("blurhash", &self.blurhash)
            .field(
                "thumbnail_b64_len",
                &self.thumbnail_b64.as_ref().map(String::len),
            )
            .field("forwarded", &self.forwarded)
            .finish()
    }
}

impl MediaAttachment {
    /// Clone this descriptor for forwarding by reference without re-uploading or
    /// re-encrypting the underlying blob ciphertext.
    #[must_use]
    pub fn forward_by_reference(&self) -> Self {
        let mut cloned = self.clone();
        cloned.forwarded = true;
        cloned
    }
}

/// Snapshot of progress for an in-flight upload or download.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferProgress {
    /// Number of bytes transferred so far.
    pub transferred_bytes: u64,
    /// Total expected bytes for the transfer.
    pub total_bytes: u64,
    /// Next byte offset to upload or fetch on resume.
    pub next_offset: u64,
}

/// Thread-safe cooperative cancellation token shared across transfer workers.
#[derive(Debug, Clone, Default)]
pub struct TransferControl {
    cancelled: Arc<AtomicBool>,
}

impl TransferControl {
    /// Create a new non-cancelled control handle.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Signal cooperative cancellation to the associated transfer.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    /// Return `true` if cancellation has been requested.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

/// Client-side state for resuming a chunked ciphertext upload across disconnects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumableUploadState {
    /// Server-assigned opaque blob identifier.
    pub blob_id: String,
    /// Next ciphertext byte offset to send.
    pub next_offset: u64,
    /// Total expected ciphertext length in bytes.
    pub total_bytes: u64,
    /// STREAM plaintext chunk size in bytes.
    pub chunk_size: usize,
    /// Whether the final STREAM frame has been uploaded.
    pub is_final_sent: bool,
}

impl ResumableUploadState {
    /// Initialize state for a new upload beginning at offset `0`.
    #[must_use]
    pub fn new(blob_id: impl Into<String>, total_bytes: u64, chunk_size: usize) -> Self {
        Self {
            blob_id: blob_id.into(),
            next_offset: 0,
            total_bytes,
            chunk_size,
            is_final_sent: false,
        }
    }

    /// Current upload progress snapshot.
    #[must_use]
    pub const fn progress(&self) -> TransferProgress {
        TransferProgress {
            transferred_bytes: self.next_offset,
            total_bytes: self.total_bytes,
            next_offset: self.next_offset,
        }
    }

    /// Record a successfully uploaded chunk and advance `next_offset`.
    pub fn record_chunk(&mut self, bytes_written: u64, is_final: bool) -> Result<()> {
        if self.is_final_sent {
            return Err(ClientError::Rejected(
                "upload already completed final frame".to_string(),
            ));
        }
        let next = self
            .next_offset
            .checked_add(bytes_written)
            .ok_or_else(|| ClientError::Rejected("upload offset overflow".to_string()))?;
        if next > self.total_bytes {
            return Err(ClientError::Rejected(format!(
                "upload offset {next} exceeds expected total {}",
                self.total_bytes
            )));
        }
        self.next_offset = next;
        if is_final {
            self.is_final_sent = true;
        }
        Ok(())
    }

    /// Resynchronize local offset after a server `409 Conflict` returning its authoritative offset.
    pub fn sync_offset(&mut self, server_offset: u64) -> Result<()> {
        if server_offset > self.total_bytes {
            return Err(ClientError::Rejected(format!(
                "server offset {server_offset} exceeds expected total {}",
                self.total_bytes
            )));
        }
        self.next_offset = server_offset;
        self.is_final_sent = server_offset == self.total_bytes;
        Ok(())
    }
}

/// Helper validating chunk-aligned ciphertext ranges and decrypting them via [`StreamDecryptor`].
#[derive(Debug, Clone)]
pub struct ResumableDownloader {
    chunk_size: usize,
    total_plaintext_len: u64,
    total_ciphertext_len: u64,
    downloaded_ciphertext_bytes: u64,
}

impl ResumableDownloader {
    /// Construct a downloader for a STREAM-encrypted blob of `total_plaintext_len` bytes.
    pub fn new(total_plaintext_len: u64, chunk_size: usize) -> Result<Self> {
        let total_ciphertext_len = ciphertext_len_for_plaintext(total_plaintext_len, chunk_size)
            .map_err(|e| ClientError::Rejected(format!("invalid stream parameters: {e}")))?;
        Ok(Self {
            chunk_size,
            total_plaintext_len,
            total_ciphertext_len,
            downloaded_ciphertext_bytes: 0,
        })
    }

    /// Expected total plaintext length in bytes.
    #[must_use]
    pub const fn total_plaintext_len(&self) -> u64 {
        self.total_plaintext_len
    }

    /// Expected total ciphertext length in bytes.
    #[must_use]
    pub const fn total_ciphertext_len(&self) -> u64 {
        self.total_ciphertext_len
    }

    /// STREAM plaintext chunk size in bytes.
    #[must_use]
    pub const fn chunk_size(&self) -> usize {
        self.chunk_size
    }

    /// Current ciphertext download progress snapshot.
    #[must_use]
    pub const fn progress(&self) -> TransferProgress {
        TransferProgress {
            transferred_bytes: self.downloaded_ciphertext_bytes,
            total_bytes: self.total_ciphertext_len,
            next_offset: self.downloaded_ciphertext_bytes,
        }
    }

    /// Map an inclusive plaintext range `[start, end_inclusive]` to an aligned ciphertext range.
    pub fn plan_range(&self, start: u64, end_inclusive: u64) -> Result<AlignedCiphertextRange> {
        map_plaintext_range_to_ciphertext(
            start,
            end_inclusive,
            self.total_plaintext_len,
            self.chunk_size,
        )
        .map_err(|e| ClientError::Rejected(format!("invalid media range: {e}")))
    }

    /// Validate that `range` lies within this blob's ciphertext bounds, decrypt `ct_slice`,
    /// and advance download progress.
    pub fn decrypt_aligned_range(
        &mut self,
        decryptor: &StreamDecryptor,
        ct_slice: &[u8],
        range: &AlignedCiphertextRange,
    ) -> Result<Vec<u8>> {
        if range.ct_end_inclusive >= self.total_ciphertext_len {
            return Err(ClientError::Rejected(format!(
                "ciphertext range end {} exceeds total {}",
                range.ct_end_inclusive, self.total_ciphertext_len
            )));
        }
        let plaintext = decryptor
            .decrypt_range(ct_slice, range, self.total_ciphertext_len)
            .map_err(|e| ClientError::Rejected(format!("media decrypt_range failed: {e}")))?;
        self.downloaded_ciphertext_bytes = self
            .downloaded_ciphertext_bytes
            .saturating_add(ct_slice.len() as u64)
            .min(self.total_ciphertext_len);
        Ok(plaintext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::ser::{self, SerializeMap, SerializeSeq, SerializeStruct};
    use stentor_core::SeededRng;
    use stentor_crypto::stream::{DEFAULT_CHUNK_SIZE, StreamKey, encrypt_bytes};

    /// Minimal field-collecting serializer to verify `MediaAttachment`'s serde schema
    /// without adding extra dependencies to `stentor-client-core`.
    #[derive(Default)]
    struct FieldCollector {
        fields: Vec<(String, String)>,
    }

    #[derive(Debug, thiserror::Error)]
    #[error("{0}")]
    struct SerErr(String);

    impl ser::Error for SerErr {
        fn custom<T: std::fmt::Display>(msg: T) -> Self {
            Self(msg.to_string())
        }
    }

    struct StructCollector<'a> {
        fields: &'a mut Vec<(String, String)>,
    }

    impl SerializeStruct for StructCollector<'_> {
        type Ok = ();
        type Error = SerErr;

        fn serialize_field<T: ?Sized + Serialize>(
            &mut self,
            key: &'static str,
            value: &T,
        ) -> std::result::Result<(), SerErr> {
            let mut val_ser = ValueString::default();
            value.serialize(&mut val_ser)?;
            self.fields.push((key.to_string(), val_ser.out));
            Ok(())
        }

        fn end(self) -> std::result::Result<(), SerErr> {
            Ok(())
        }
    }

    #[derive(Default)]
    struct ValueString {
        out: String,
    }

    impl<'a> ser::Serializer for &'a mut FieldCollector {
        type Ok = ();
        type Error = SerErr;
        type SerializeSeq = ser::Impossible<(), SerErr>;
        type SerializeTuple = ser::Impossible<(), SerErr>;
        type SerializeTupleStruct = ser::Impossible<(), SerErr>;
        type SerializeTupleVariant = ser::Impossible<(), SerErr>;
        type SerializeMap = ser::Impossible<(), SerErr>;
        type SerializeStruct = StructCollector<'a>;
        type SerializeStructVariant = ser::Impossible<(), SerErr>;

        fn serialize_struct(
            self,
            _name: &'static str,
            _len: usize,
        ) -> std::result::Result<Self::SerializeStruct, SerErr> {
            Ok(StructCollector {
                fields: &mut self.fields,
            })
        }

        fn serialize_bool(self, _v: bool) -> std::result::Result<(), SerErr> {
            Err(SerErr("unexpected".into()))
        }
        fn serialize_i8(self, _v: i8) -> std::result::Result<(), SerErr> {
            Err(SerErr("unexpected".into()))
        }
        fn serialize_i16(self, _v: i16) -> std::result::Result<(), SerErr> {
            Err(SerErr("unexpected".into()))
        }
        fn serialize_i32(self, _v: i32) -> std::result::Result<(), SerErr> {
            Err(SerErr("unexpected".into()))
        }
        fn serialize_i64(self, _v: i64) -> std::result::Result<(), SerErr> {
            Err(SerErr("unexpected".into()))
        }
        fn serialize_u8(self, _v: u8) -> std::result::Result<(), SerErr> {
            Err(SerErr("unexpected".into()))
        }
        fn serialize_u16(self, _v: u16) -> std::result::Result<(), SerErr> {
            Err(SerErr("unexpected".into()))
        }
        fn serialize_u32(self, _v: u32) -> std::result::Result<(), SerErr> {
            Err(SerErr("unexpected".into()))
        }
        fn serialize_u64(self, _v: u64) -> std::result::Result<(), SerErr> {
            Err(SerErr("unexpected".into()))
        }
        fn serialize_f32(self, _v: f32) -> std::result::Result<(), SerErr> {
            Err(SerErr("unexpected".into()))
        }
        fn serialize_f64(self, _v: f64) -> std::result::Result<(), SerErr> {
            Err(SerErr("unexpected".into()))
        }
        fn serialize_char(self, _v: char) -> std::result::Result<(), SerErr> {
            Err(SerErr("unexpected".into()))
        }
        fn serialize_str(self, _v: &str) -> std::result::Result<(), SerErr> {
            Err(SerErr("unexpected".into()))
        }
        fn serialize_bytes(self, _v: &[u8]) -> std::result::Result<(), SerErr> {
            Err(SerErr("unexpected".into()))
        }
        fn serialize_none(self) -> std::result::Result<(), SerErr> {
            Err(SerErr("unexpected".into()))
        }
        fn serialize_some<T: ?Sized + Serialize>(self, _v: &T) -> std::result::Result<(), SerErr> {
            Err(SerErr("unexpected".into()))
        }
        fn serialize_unit(self) -> std::result::Result<(), SerErr> {
            Err(SerErr("unexpected".into()))
        }
        fn serialize_unit_struct(self, _n: &'static str) -> std::result::Result<(), SerErr> {
            Err(SerErr("unexpected".into()))
        }
        fn serialize_unit_variant(
            self,
            _n: &'static str,
            _i: u32,
            _v: &'static str,
        ) -> std::result::Result<(), SerErr> {
            Err(SerErr("unexpected".into()))
        }
        fn serialize_newtype_struct<T: ?Sized + Serialize>(
            self,
            _n: &'static str,
            _v: &T,
        ) -> std::result::Result<(), SerErr> {
            Err(SerErr("unexpected".into()))
        }
        fn serialize_newtype_variant<T: ?Sized + Serialize>(
            self,
            _n: &'static str,
            _i: u32,
            _v: &'static str,
            _val: &T,
        ) -> std::result::Result<(), SerErr> {
            Err(SerErr("unexpected".into()))
        }
        fn serialize_seq(
            self,
            _len: Option<usize>,
        ) -> std::result::Result<Self::SerializeSeq, SerErr> {
            Err(SerErr("unexpected".into()))
        }
        fn serialize_tuple(self, _len: usize) -> std::result::Result<Self::SerializeTuple, SerErr> {
            Err(SerErr("unexpected".into()))
        }
        fn serialize_tuple_struct(
            self,
            _n: &'static str,
            _len: usize,
        ) -> std::result::Result<Self::SerializeTupleStruct, SerErr> {
            Err(SerErr("unexpected".into()))
        }
        fn serialize_tuple_variant(
            self,
            _n: &'static str,
            _i: u32,
            _v: &'static str,
            _len: usize,
        ) -> std::result::Result<Self::SerializeTupleVariant, SerErr> {
            Err(SerErr("unexpected".into()))
        }
        fn serialize_map(
            self,
            _len: Option<usize>,
        ) -> std::result::Result<Self::SerializeMap, SerErr> {
            Err(SerErr("unexpected".into()))
        }
        fn serialize_struct_variant(
            self,
            _n: &'static str,
            _i: u32,
            _v: &'static str,
            _len: usize,
        ) -> std::result::Result<Self::SerializeStructVariant, SerErr> {
            Err(SerErr("unexpected".into()))
        }
    }

    struct SeqNoop;
    impl SerializeSeq for SeqNoop {
        type Ok = ();
        type Error = SerErr;
        fn serialize_element<T: ?Sized + Serialize>(
            &mut self,
            _value: &T,
        ) -> std::result::Result<(), SerErr> {
            Ok(())
        }
        fn end(self) -> std::result::Result<(), SerErr> {
            Ok(())
        }
    }

    struct MapNoop;
    impl SerializeMap for MapNoop {
        type Ok = ();
        type Error = SerErr;
        fn serialize_key<T: ?Sized + Serialize>(
            &mut self,
            _key: &T,
        ) -> std::result::Result<(), SerErr> {
            Ok(())
        }
        fn serialize_value<T: ?Sized + Serialize>(
            &mut self,
            _value: &T,
        ) -> std::result::Result<(), SerErr> {
            Ok(())
        }
        fn end(self) -> std::result::Result<(), SerErr> {
            Ok(())
        }
    }

    impl ser::Serializer for &mut ValueString {
        type Ok = ();
        type Error = SerErr;
        type SerializeSeq = SeqNoop;
        type SerializeTuple = ser::Impossible<(), SerErr>;
        type SerializeTupleStruct = ser::Impossible<(), SerErr>;
        type SerializeTupleVariant = ser::Impossible<(), SerErr>;
        type SerializeMap = MapNoop;
        type SerializeStruct = ser::Impossible<(), SerErr>;
        type SerializeStructVariant = ser::Impossible<(), SerErr>;

        fn serialize_bool(self, v: bool) -> std::result::Result<(), SerErr> {
            self.out = v.to_string();
            Ok(())
        }
        fn serialize_i8(self, v: i8) -> std::result::Result<(), SerErr> {
            self.out = v.to_string();
            Ok(())
        }
        fn serialize_i16(self, v: i16) -> std::result::Result<(), SerErr> {
            self.out = v.to_string();
            Ok(())
        }
        fn serialize_i32(self, v: i32) -> std::result::Result<(), SerErr> {
            self.out = v.to_string();
            Ok(())
        }
        fn serialize_i64(self, v: i64) -> std::result::Result<(), SerErr> {
            self.out = v.to_string();
            Ok(())
        }
        fn serialize_u8(self, v: u8) -> std::result::Result<(), SerErr> {
            self.out = v.to_string();
            Ok(())
        }
        fn serialize_u16(self, v: u16) -> std::result::Result<(), SerErr> {
            self.out = v.to_string();
            Ok(())
        }
        fn serialize_u32(self, v: u32) -> std::result::Result<(), SerErr> {
            self.out = v.to_string();
            Ok(())
        }
        fn serialize_u64(self, v: u64) -> std::result::Result<(), SerErr> {
            self.out = v.to_string();
            Ok(())
        }
        fn serialize_f32(self, v: f32) -> std::result::Result<(), SerErr> {
            self.out = v.to_string();
            Ok(())
        }
        fn serialize_f64(self, v: f64) -> std::result::Result<(), SerErr> {
            self.out = v.to_string();
            Ok(())
        }
        fn serialize_char(self, v: char) -> std::result::Result<(), SerErr> {
            self.out = v.to_string();
            Ok(())
        }
        fn serialize_str(self, v: &str) -> std::result::Result<(), SerErr> {
            self.out = v.to_string();
            Ok(())
        }
        fn serialize_bytes(self, v: &[u8]) -> std::result::Result<(), SerErr> {
            self.out = format!("[{} bytes]", v.len());
            Ok(())
        }
        fn serialize_none(self) -> std::result::Result<(), SerErr> {
            self.out = "null".to_string();
            Ok(())
        }
        fn serialize_some<T: ?Sized + Serialize>(self, v: &T) -> std::result::Result<(), SerErr> {
            v.serialize(self)
        }
        fn serialize_unit(self) -> std::result::Result<(), SerErr> {
            self.out = "null".to_string();
            Ok(())
        }
        fn serialize_unit_struct(self, _n: &'static str) -> std::result::Result<(), SerErr> {
            Ok(())
        }
        fn serialize_unit_variant(
            self,
            _n: &'static str,
            _i: u32,
            variant: &'static str,
        ) -> std::result::Result<(), SerErr> {
            self.out = variant.to_string();
            Ok(())
        }
        fn serialize_newtype_struct<T: ?Sized + Serialize>(
            self,
            _n: &'static str,
            v: &T,
        ) -> std::result::Result<(), SerErr> {
            v.serialize(self)
        }
        fn serialize_newtype_variant<T: ?Sized + Serialize>(
            self,
            _n: &'static str,
            _i: u32,
            _v: &'static str,
            _val: &T,
        ) -> std::result::Result<(), SerErr> {
            Ok(())
        }
        fn serialize_seq(
            self,
            len: Option<usize>,
        ) -> std::result::Result<Self::SerializeSeq, SerErr> {
            self.out = format!("seq({len:?})");
            Ok(SeqNoop)
        }
        fn serialize_tuple(self, _len: usize) -> std::result::Result<Self::SerializeTuple, SerErr> {
            Err(SerErr("unexpected".into()))
        }
        fn serialize_tuple_struct(
            self,
            _n: &'static str,
            _len: usize,
        ) -> std::result::Result<Self::SerializeTupleStruct, SerErr> {
            Err(SerErr("unexpected".into()))
        }
        fn serialize_tuple_variant(
            self,
            _n: &'static str,
            _i: u32,
            _v: &'static str,
            _len: usize,
        ) -> std::result::Result<Self::SerializeTupleVariant, SerErr> {
            Err(SerErr("unexpected".into()))
        }
        fn serialize_map(
            self,
            _len: Option<usize>,
        ) -> std::result::Result<Self::SerializeMap, SerErr> {
            Ok(MapNoop)
        }
        fn serialize_struct(
            self,
            _n: &'static str,
            _len: usize,
        ) -> std::result::Result<Self::SerializeStruct, SerErr> {
            Err(SerErr("unexpected".into()))
        }
        fn serialize_struct_variant(
            self,
            _n: &'static str,
            _i: u32,
            _v: &'static str,
            _len: usize,
        ) -> std::result::Result<Self::SerializeStructVariant, SerErr> {
            Err(SerErr("unexpected".into()))
        }
    }

    fn sample_attachment() -> MediaAttachment {
        MediaAttachment {
            blob_id: "0123456789abcdef0123456789abcdef".to_string(),
            kind: MediaKind::VoiceNote,
            mime_type: "audio/ogg".to_string(),
            file_name: "note.ogg".to_string(),
            plaintext_len: 1024,
            ciphertext_len: 1040,
            chunk_size: DEFAULT_CHUNK_SIZE as u32,
            key_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
            nonce_prefix_b64: "BBBBBBBBBBBBBBBBBBBB".to_string(),
            root_hash_hex: "00".repeat(32),
            width: None,
            height: None,
            duration_ms: Some(4200),
            waveform: Some(vec![10, 40, 90, 20]),
            blurhash: None,
            thumbnail_b64: None,
            forwarded: false,
        }
    }

    #[test]
    fn media_attachment_serializes_expected_schema_and_forwards_by_reference() {
        let orig = sample_attachment();
        let mut collector = FieldCollector::default();
        orig.serialize(&mut collector).expect("serialize");

        let names: Vec<&str> = collector.fields.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "blob_id",
                "kind",
                "mime_type",
                "file_name",
                "plaintext_len",
                "ciphertext_len",
                "chunk_size",
                "key_b64",
                "nonce_prefix_b64",
                "root_hash_hex",
                "width",
                "height",
                "duration_ms",
                "waveform",
                "blurhash",
                "thumbnail_b64",
                "forwarded",
            ]
        );
        assert_eq!(collector.fields[1].1, "voice_note");
        assert_eq!(collector.fields[16].1, "false");

        let fwd = orig.forward_by_reference();
        assert!(fwd.forwarded);
        assert!(!orig.forwarded);
        assert_eq!(fwd.blob_id, orig.blob_id);
        assert_eq!(fwd.key_b64, orig.key_b64);
        assert_eq!(fwd.root_hash_hex, orig.root_hash_hex);
        let dbg = format!("{orig:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(&orig.key_b64));
        assert!(!dbg.contains(&orig.nonce_prefix_b64));
    }

    #[test]
    fn transfer_control_cancels_across_clones() {
        let ctrl = TransferControl::new();
        let clone = ctrl.clone();
        assert!(!ctrl.is_cancelled());
        assert!(!clone.is_cancelled());
        clone.cancel();
        assert!(ctrl.is_cancelled());
        assert!(clone.is_cancelled());
    }

    #[test]
    fn resumable_upload_state_progress_and_resync() {
        let mut state = ResumableUploadState::new("deadbeef".repeat(4), 200, 64);
        assert_eq!(
            state.progress(),
            TransferProgress {
                transferred_bytes: 0,
                total_bytes: 200,
                next_offset: 0,
            }
        );

        state.record_chunk(80, false).expect("chunk 0");
        assert_eq!(state.next_offset, 80);
        assert!(!state.is_final_sent);

        // Simulate 409 Conflict offset resync.
        state.sync_offset(64).expect("sync");
        assert_eq!(state.next_offset, 64);
        assert!(state.sync_offset(201).is_err());

        // Advance to completion.
        state.record_chunk(136, true).expect("final chunk");
        assert!(state.is_final_sent);
        assert_eq!(
            state.progress(),
            TransferProgress {
                transferred_bytes: 200,
                total_bytes: 200,
                next_offset: 200,
            }
        );
        assert!(state.record_chunk(1, false).is_err());
    }

    #[test]
    fn resumable_downloader_validates_and_decrypts_aligned_range() {
        let rng = SeededRng::new(11);
        let key = StreamKey::generate(&rng).expect("key");
        let chunk_size = 64;
        let plaintext: Vec<u8> = (0..180u32).map(|i| (i * 7) as u8).collect();
        let (ct, header) = encrypt_bytes(&key, &rng, &plaintext, chunk_size).expect("encrypt");
        let dec = StreamDecryptor::from_header(&key, &header).expect("dec");

        let mut dl = ResumableDownloader::new(plaintext.len() as u64, chunk_size).expect("dl");
        assert_eq!(dl.total_ciphertext_len(), ct.len() as u64);

        let range = dl.plan_range(50, 140).expect("plan");
        let ct_slice = &ct[range.ct_start as usize..=range.ct_end_inclusive as usize];
        let got = dl
            .decrypt_aligned_range(&dec, ct_slice, &range)
            .expect("decrypt_aligned_range");
        assert_eq!(got, &plaintext[50..=140]);
        assert_eq!(
            dl.progress().transferred_bytes,
            (range.ct_end_inclusive - range.ct_start + 1)
        );
        assert!(dl.plan_range(0, 180).is_err());
    }
}
