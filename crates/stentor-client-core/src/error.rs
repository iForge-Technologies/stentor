//! Client-engine error types.

use thiserror::Error;

/// Convenience result alias for client-engine calls.
pub type Result<T> = std::result::Result<T, ClientError>;

/// Errors returned by the headless client engine.
#[derive(Debug, Error)]
pub enum ClientError {
    /// Local storage error.
    #[error("local store error: {0}")]
    Store(String),
    /// Wire framing error.
    #[error(transparent)]
    Frame(#[from] stentor_proto::FrameError),
    /// Core ID error.
    #[error(transparent)]
    Core(#[from] stentor_core::CoreError),
    /// Transport/WebSocket error.
    #[error("transport error: {0}")]
    Transport(String),
    /// Server rejected handshake or operation.
    #[error("server rejected request: {0}")]
    Rejected(String),
}
