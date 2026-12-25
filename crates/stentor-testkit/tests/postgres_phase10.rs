//! Phase 10 PostgreSQL conformance, SQLite WAL checkpoint, and event bus tests.
//!
//! When `STENTOR_TEST_POSTGRES_URL` is set and the `postgres` feature is enabled,
//! runs the full [`stentor_storage::conformance::run_conformance_suite`] against a live
//! PostgreSQL instance. When unset, prints a clear skip message and exits cleanly.

use stentor_core::AccountId;
use stentor_storage::{AccountRecord, AuthStore, SqliteStorage};

/// Verify SQLite passive WAL checkpoint returns valid stats after writes on a file-backed DB.
#[tokio::test]
async fn sqlite_checkpoint_wal_passive_returns_valid_stats() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("phase10_wal.db");
    let url = format!("sqlite://{}?mode=rwc", db_path.display());
    let store = SqliteStorage::connect(&url, 2).await.expect("connect");

    let account = AccountRecord {
        id: AccountId::new_v7(),
        username: "wal_tester".into(),
        password_hash: "$argon2id$dummy".into(),
        totp_secret: None,
        disabled: false,
        created_at_ms: 1_700_000_000_000,
    };
    store
        .create_account(&account)
        .await
        .expect("create account");

    let (busy, log_pages, checkpointed_pages) =
        store.checkpoint_wal_passive().await.expect("checkpoint");
    assert_eq!(busy, 0);
    assert!(log_pages >= 0);
    assert!(checkpointed_pages >= 0);
    assert!(checkpointed_pages <= log_pages);

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let handle = store
        .spawn_wal_checkpoint_loop(60, stop_rx)
        .expect("spawn wal loop");
    let _ = stop_tx.send(true);
    handle.await.expect("stop wal loop");
}

/// Run the full storage conformance suite against PostgreSQL when `STENTOR_TEST_POSTGRES_URL`
/// is set and compiled with `--features postgres`.
#[tokio::test]
async fn postgres_conformance_suite_when_configured() {
    let Ok(url) = std::env::var("STENTOR_TEST_POSTGRES_URL") else {
        eprintln!("skipping postgres conformance suite: STENTOR_TEST_POSTGRES_URL is not set");
        return;
    };

    #[cfg(feature = "postgres")]
    {
        use stentor_storage::{PostgresStorage, Storage, conformance::run_conformance_suite};
        let store = PostgresStorage::connect(&url, 4)
            .await
            .expect("connect postgres");
        assert_eq!(store.backend_name(), "postgres");
        store.ping().await.expect("ping postgres");
        run_conformance_suite(&store).await;
    }

    #[cfg(not(feature = "postgres"))]
    {
        let _ = url;
        eprintln!(
            "skipping postgres conformance suite: rebuild stentor-testkit with --features postgres"
        );
    }
}
