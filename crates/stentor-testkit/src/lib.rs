//! In-process Stentor server harness for integration and fault-injection tests.

#![forbid(unsafe_code)]

use std::sync::Arc;
use stentor::core::{
    AccountId, ConversationId, DeviceId, FakeClock, OsRngSource, StentorConfig,
    config::RegistrationMode,
};
use stentor::crypto::hash_password;
use stentor::server::{Stentor, StentorHandle, auth::issue_device_token};
use stentor::storage::{AccountRecord, SqliteStorage};

/// Running isolated Stentor test server backed by an ephemeral temp SQLite file.
pub struct TestServer {
    /// Active server handle (`addr`, `shutdown`, `state`).
    pub handle: StentorHandle,
    /// Shared deterministic clock injected into the server.
    pub clock: FakeClock,
    /// Temp directory holding the SQLite file (dropped on teardown).
    _dir: tempfile::TempDir,
}

impl TestServer {
    /// Spawn a fresh isolated Stentor server on `127.0.0.1:0`.
    pub async fn start() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("test.db");
        Self::start_at(db_path, FakeClock::new(1_700_000_000_000), dir).await
    }

    /// Spawn a server bound to a specific SQLite file path (supports restart / `kill -9` tests).
    pub async fn restart_at(db_path: std::path::PathBuf, clock: FakeClock) -> StentorHandle {
        let mut cfg = StentorConfig::default();
        cfg.server.listen = "127.0.0.1:0".into();
        cfg.auth.registration = RegistrationMode::Open;
        cfg.storage.url = format!(
            "sqlite://{}?mode=rwc",
            db_path.display().to_string().replace('\\', "/")
        );
        let blobs_dir = db_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("blobs");
        cfg.blobs.path = blobs_dir.display().to_string();
        cfg.gateway.heartbeat_interval_secs = 60;
        cfg.gateway.rate_limit_per_sec = 50_000;
        cfg.gateway.rate_limit_burst = 50_000;
        // Disable embedded TURN by default in parallel test harnesses to avoid :3478 collisions.
        cfg.calls.turn_enabled = false;
        let storage = SqliteStorage::connect(&cfg.storage.url, 4)
            .await
            .expect("sqlite");
        Stentor::builder()
            .config(cfg)
            .storage(storage)
            .clock(clock)
            .build()
            .await
            .expect("build")
            .spawn()
            .await
            .expect("spawn")
    }

    async fn start_at(
        db_path: std::path::PathBuf,
        clock: FakeClock,
        dir: tempfile::TempDir,
    ) -> Self {
        let handle = Self::restart_at(db_path, clock.clone()).await;
        Self {
            handle,
            clock,
            _dir: dir,
        }
    }

    /// WebSocket URL (`ws://127.0.0.1:<port>/v1/ws`).
    #[must_use]
    pub fn ws_url(&self) -> String {
        format!("ws://{}/v1/ws", self.handle.addr)
    }

    /// Create an account + first device directly and return `(account_id, device_id, raw_token)`.
    pub async fn create_user_with_device(
        &self,
        username: &str,
        label: &str,
    ) -> (AccountId, DeviceId, String) {
        let acc_id = AccountId::new_v7();
        let hash = hash_password("test-password-1234", &OsRngSource).expect("hash");
        let acc = AccountRecord {
            id: acc_id,
            username: username.to_string(),
            password_hash: hash,
            totp_secret: None,
            disabled: false,
            created_at_ms: 1_700_000_000_000,
        };
        self.handle
            .state
            .storage
            .create_account(&acc)
            .await
            .expect("create account");
        let (dev_id, token, _) = issue_device_token(&self.handle.state, acc_id, label)
            .await
            .expect("issue token");
        (acc_id, dev_id, token)
    }

    /// Add both accounts to their deterministic 1:1 conversation for routing.
    pub async fn join_direct(&self, a: AccountId, b: AccountId) -> ConversationId {
        let conv = ConversationId::direct(a, b);
        self.handle
            .state
            .storage
            .add_conversation_member(conv, a, 1_700_000_000_000)
            .await
            .expect("join a");
        self.handle
            .state
            .storage
            .add_conversation_member(conv, b, 1_700_000_000_000)
            .await
            .expect("join b");
        conv
    }

    /// Graceful shutdown.
    pub async fn stop(self) {
        self.handle.stop().await;
    }

    /// Convenience helper creating a fresh in-memory client store.
    #[must_use]
    pub fn memory_store() -> Arc<stentor_client_core::InMemoryLocalStore> {
        Arc::new(stentor_client_core::InMemoryLocalStore::default())
    }
}
