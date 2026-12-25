# PostgreSQL, S3-Compatible Blobs & Encrypted Backups

## 1. PostgreSQL Storage Backend & `LISTEN/NOTIFY` Bus

Build Stentor with `--features postgres`:

```toml
[storage]
backend = "postgres"
url = "postgres://stentor:PASSWORD@127.0.0.1:5432/stentor"
max_connections = 32
postgres_min_connections = 2
postgres_acquire_timeout_secs = 10
listen_notify_enabled = true
listen_notify_channel = "stentor_events"
```

- Portable DDL migrations live in `crates/stentor-storage/migrations/postgres/0001_init.sql` through `0006_audit.sql` and run idempotently on startup (`PostgresStorage::migrate`).
- Multi-node event wakeups use `stentor::server::bus_postgres::PostgresBus` (`PgListener` + `pg_notify`, bounded broadcast queue, exponential reconnect backoff `250 ms` → `10 s`, strict channel-name validation `^[a-zA-Z_][a-zA-Z0-9_]{0,62}$`, strictly content-free `BusEvent` payloads).
- **Running the conformance suite locally:**

```powershell
$env:STENTOR_TEST_POSTGRES_URL = "postgres://stentor_test:stentor_test@127.0.0.1:5432/stentor_test"
cargo test -p stentor-storage --features postgres --lib
cargo test -p stentor-testkit --features postgres --test postgres_phase10
```

## 2. SQLite Periodic WAL Checkpointing

For solo deployments using SQLite, `storage.wal_checkpoint_interval_secs` (default: `60`, set `0` to disable) runs a background `PRAGMA wal_checkpoint(PASSIVE)` loop (`SqliteStorage::spawn_wal_checkpoint_loop`) to keep WAL files bounded under burst traffic.

## 3. Optional S3-Compatible Blob Store (Self-Hosted)

`S3ProtocolBlobStore` (`crates/stentor/src/server/s3_blob.rs`) speaks AWS SigV4 over `hyper` + `tokio-rustls` + `webpki-roots` to self-hosted S3-protocol stores (Garage, SeaweedFS, MinIO, Ceph):

```toml
[blobs]
backend = "s3"
s3_endpoint = "https://garage.internal.example"
s3_bucket = "stentor-ciphertext"
s3_region = "garage"
s3_path_style = true
s3_allow_private_endpoints = false # SSRF guard; true only for local mock/dev
# Provide credentials via environment variables:
# STENTOR__BLOBS__S3_ACCESS_KEY
# STENTOR__BLOBS__S3_SECRET_KEY
```

- Secret keys are wrapped in `Zeroizing` and redacted in `Debug`.
- SSRF guard checks every resolved IP via `turn::is_forbidden_peer_ip` and pins the validated `SocketAddr`.
- Strict ciphertext-only invariant: objects are stored under `staging/{id}` / `blobs/{aa}/{bb}/{id}` with `Content-Type: application/octet-stream` and zero filenames, MIME types, or plaintext metadata headers.

## 4. Encrypted Backup & Restore CLI

Backups archive the SQLite database file and local blob directory inside a deterministic length-prefixed payload encrypted with **Argon2id** key derivation + **STREAM (`XChaCha20-Poly1305`)** chunked AEAD, protected by a SHA-256 integrity checksum and zeroized keys.

```bash
export STENTOR_BACKUP_PASSPHRASE="<strong-random-passphrase>"

# Create backup
stentor backup --output data/backups/stentor-2026-12-22.stbk

# Verify archive checksum + AEAD tags without writing output files
stentor backup-verify --input data/backups/stentor-2026-12-22.stbk

# Restore to target paths (refuses overwrite unless --overwrite is passed; rejects traversal)
stentor restore \
  --input data/backups/stentor-2026-12-22.stbk \
  --db-path data/restored.db \
  --blob-dir data/restored-blobs
```
