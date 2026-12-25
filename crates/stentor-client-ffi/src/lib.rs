//! Mobile/desktop FFI boundary for Kotlin and Swift via UniFFI (`0.33.0`).
//!
//! `stentor-client-ffi` is the sole crate in the Stentor workspace permitted to
//! opt out of `#![forbid(unsafe_code)]` because UniFFI scaffolding proc-macros
//! emit `extern "C"` FFI entrypoints. Handwritten code in this crate contains
//! zero `unsafe` blocks.

pub mod calls;
pub mod error;
pub mod identity;
pub mod media;
pub mod mls;
pub mod push_wake;
pub mod rich_messaging;
pub mod search;

pub use calls::{
    FfiCallAction, FfiCallActionKind, FfiCallStateKind, FfiCallStateMachine, FfiGlareDecision,
    FfiSframeKey, resolve_call_glare,
};
pub use error::StentorFfiError;
pub use identity::{
    FfiAccountIdentity, FfiDeviceCertificate, FfiIdentityPinStore, FfiPinOutcome, FfiSafetyNumber,
    compute_safety_number_record, verify_device_certificate, verify_safety_number,
};
pub use media::{
    FfiAlignedRange, FfiEncryptedMedia, FfiStreamHeader, decrypt_media_bytes, decrypt_media_range,
    encrypt_media_bytes, map_plaintext_range_to_ciphertext, stream_default_chunk_size,
};
pub use mls::{
    FfiMlsIncoming, FfiMlsIncomingKind, FfiMlsSession, FfiPendingCommitBundle,
    FfiSframeExporterSecret,
};
pub use push_wake::{FfiPushWakeResult, FfiWakeKind, process_background_push_wake};
pub use rich_messaging::{
    FfiRichTimelineEngine, build_message_info_json, default_edit_window_ms,
    extract_mentions_from_markdown, extract_plain_text_from_markdown, group_receipt_cap,
    parse_safe_markdown_json, validate_preview_url_json,
};
pub use search::FfiLocalSearchIndex;

uniffi::setup_scaffolding!();

/// Return the Stentor wire protocol version exposed to FFI callers.
#[uniffi::export]
#[must_use]
pub fn protocol_version() -> u32 {
    stentor_proto::PROTOCOL_VERSION
}

/// Generate a fresh time-ordered UUIDv7 string.
#[uniffi::export]
#[must_use]
pub fn new_uuid_v7() -> String {
    stentor_core::MessageId::new_v7().to_string()
}

/// Derive a deterministic direct-chat UUID string for two account UUIDs.
#[uniffi::export]
pub fn direct_conversation_id(
    account_a: String,
    account_b: String,
) -> Result<String, StentorFfiError> {
    let a = stentor_core::AccountId::parse_str(&account_a)
        .map_err(|e| StentorFfiError::InvalidArgument(format!("account_a: {e}")))?;
    let b = stentor_core::AccountId::parse_str(&account_b)
        .map_err(|e| StentorFfiError::InvalidArgument(format!("account_b: {e}")))?;
    Ok(stentor_core::ConversationId::direct(a, b).to_string())
}
