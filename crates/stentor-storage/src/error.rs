//! Storage error taxonomy.

use thiserror::Error;

/// Convenience alias for storage results.
pub type Result<T> = std::result::Result<T, StorageError>;

/// Errors returned by storage backends.
#[derive(Debug, Error)]
pub enum StorageError {
    /// Requested entity does not exist.
    #[error("not found: {0}")]
    NotFound(&'static str),
    /// Unique constraint violation or CAS conflict.
    #[error("conflict: {0}")]
    Conflict(String),
    /// Compare-and-swap epoch mismatch (MLS commit race).
    #[error("epoch conflict: expected {expected}, actual {actual}")]
    EpochConflict {
        /// Epoch expected by the caller.
        expected: u64,
        /// Current authoritative epoch stored by the server.
        actual: u64,
    },
    /// Invalid stored record data (corruption or schema mismatch).
    #[error("invalid data: {0}")]
    InvalidData(String),
    /// Underlying database driver error.
    #[error("database error: {0}")]
    Database(String),
}
