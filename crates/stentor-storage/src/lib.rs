//! Storage repository traits, CAS/locking contracts, SQLite implementation,
//! and backend conformance tests for Stentor.

#![forbid(unsafe_code)]

pub mod error;
pub mod models;
pub mod traits;

#[cfg(feature = "sqlite")]
pub mod sqlite;

#[cfg(feature = "postgres")]
pub mod postgres;

pub mod conformance;

pub use error::{Result, StorageError};
pub use models::{
    AccountDeletionSummary, AccountExportRecord, AccountRecord, AuditLogRecord, BlobRecord,
    BlobRefRecord, ClaimedKeyPackage, DeviceCertRecord, DeviceRecord, EnqueueMessage,
    GroupCommitRecord, GroupCommitSync, GroupInviteLinkRecord, GroupJoinRequestRecord,
    InviteRecord, JoinRequestStatus, KeyPackageRecord, MailboxItem, PushRegistrationRecord,
    RatchetTreeRecord, RetentionKind, StorageStats, TokenRecord,
};
#[cfg(feature = "postgres")]
pub use postgres::PostgresStorage;
#[cfg(feature = "sqlite")]
pub use sqlite::SqliteStorage;
pub use traits::{
    AuditStore, AuthStore, BlobMetaStore, E2eeStore, GroupStore, MailboxStore, PushStore, Storage,
};
