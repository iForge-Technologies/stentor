//! Core error taxonomy for Stentor libraries.

use thiserror::Error;

/// Convenience result alias for [`CoreError`].
pub type Result<T> = std::result::Result<T, CoreError>;

/// Shared errors across core configuration, identifiers, and injected traits.
#[derive(Debug, Error)]
pub enum CoreError {
    /// Invalid UUID identifier value or length.
    #[error("invalid {kind}: {reason}")]
    InvalidId {
        /// Identifier type name.
        kind: &'static str,
        /// Validation failure description.
        reason: String,
    },
    /// Invalid account username format.
    #[error("invalid username: {0}")]
    InvalidUsername(String),
    /// Configuration loading or validation failure.
    #[error("configuration error: {0}")]
    Config(String),
    /// OS randomness generation failure.
    #[error("rng error: {0}")]
    Rng(String),
}
