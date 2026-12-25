//! Shared identifiers, injectable clock/RNG traits, errors, identifier redaction,
//! and server configuration for Stentor.

#![forbid(unsafe_code)]

#[cfg(feature = "config")]
pub mod config;
pub mod error;
pub mod ids;
pub mod media_engine;
pub mod plugins;
pub mod push;
pub mod redact;
pub mod rng;
pub mod time;

#[cfg(feature = "config")]
pub use config::{
    AdminConfig, BackupConfig, CallsConfig, PluginsConfig, PrivacyConfig, PushConfig, SfuConfig,
    StentorConfig, TurnsMode, WebhookEndpointConfig,
};
pub use error::{CoreError, Result};
pub use ids::{AccountId, CallId, ConversationId, DeviceId, InviteId, MessageId, RequestId};
pub use media_engine::{
    ForwardedRtp, FrameMetadata, MediaEngine, MediaEngineError, MediaEvent, SessionId,
    SimulcastLayer, TrackKind,
};
pub use plugins::{
    NoopPlugin, PluginError, PluginEvent, PluginEventKind, PluginFuture, PluginHook,
    WebhookDeadLetter, WebhookDeliveryStatus,
};
pub use redact::Redacted;
pub use rng::{OsRngSource, RngSource, SeededRng};
pub use time::{Clock, FakeClock, SystemClock};
