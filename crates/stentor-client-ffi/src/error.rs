//! Typed error enum exported across UniFFI to Kotlin and Swift callers.

use thiserror::Error;

/// Errors returned by Stentor FFI operations.
#[derive(Debug, Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum StentorFfiError {
    /// Invalid UUID, key length, chunk size, or argument format.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    /// Cryptographic, certificate, safety-number, or recovery error.
    #[error("identity error: {0}")]
    Identity(String),
    /// MLS group state, encryption, decryption, or snapshot error.
    #[error("mls error: {0}")]
    Mls(String),
    /// STREAM media encryption, decryption, range-mapping, or hash error.
    #[error("media error: {0}")]
    Media(String),
    /// RFC 9605 SFrame session or frame error.
    #[error("sframe error: {0}")]
    Sframe(String),
    /// JSON serialization or deserialization error.
    #[error("codec error: {0}")]
    Codec(String),
    /// SSRF URL validation rejected a link preview URL.
    #[error("url rejected: {0}")]
    UrlRejected(String),
    /// Content-free push wake payload violated the blind-server invariant.
    #[error("invalid wake payload: {0}")]
    InvalidWakePayload(String),
    /// Internal mutex was poisoned by a panic on another thread.
    #[error("internal state poisoned: {0}")]
    InternalState(String),
}
