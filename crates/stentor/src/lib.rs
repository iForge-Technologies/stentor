//! Stentor — self-hosted, Rust-native messenger framework.
//!
//! Embed the server in your own binary using [`Stentor::builder()`], or install
//! the ready-made CLI via `cargo install stentor`.

#![forbid(unsafe_code)]

pub use stentor_core as core;
pub use stentor_crypto as crypto;
pub use stentor_proto as proto;
pub use stentor_storage as storage;

#[cfg(feature = "server")]
pub mod server;

#[cfg(feature = "server")]
pub use server::{ServerError, Stentor, StentorBuilder, StentorHandle};

/// Common re-exports for framework embedders (`use stentor::prelude::*`).
pub mod prelude {
    pub use stentor_core::{
        AccountId, Clock, ConversationId, DeviceId, MessageId, OsRngSource, RngSource,
        StentorConfig, SystemClock,
    };
    pub use stentor_storage::{SqliteStorage, Storage};

    #[cfg(feature = "server")]
    pub use crate::server::{ServerError, Stentor, StentorBuilder, StentorHandle};
}
