//! Error types for the Stentor server.

use thiserror::Error;

/// Convenience result alias for server operations.
pub type Result<T> = std::result::Result<T, ServerError>;

/// Errors returned by server initialization, auth, or gateway subsystems.
#[derive(Debug, Error)]
pub enum ServerError {
    /// Core configuration or ID error.
    #[error(transparent)]
    Core(#[from] stentor_core::CoreError),
    /// Storage backend error.
    #[error(transparent)]
    Storage(#[from] stentor_storage::StorageError),
    /// Password hashing error.
    #[error(transparent)]
    Password(#[from] stentor_crypto::PasswordError),
    /// Invalid request or client input.
    #[error("bad request: {0}")]
    BadRequest(String),
    /// Authentication required or failed.
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    /// Operation denied by server policy.
    #[error("forbidden: {0}")]
    Forbidden(String),
    /// Rate limit exceeded.
    #[error("rate limited")]
    RateLimited,
    /// Network or I/O error.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// Observability setup error.
    #[error("observability error: {0}")]
    Observability(String),
}
