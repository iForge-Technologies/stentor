-- Stentor E2EE Delivery Service schema (v2 — Phase 3)
-- Server stores ONLY public keys, KeyPackages, opaque ciphertext commits,
-- signed device certificates, and client-encrypted recovery blobs.
-- NO private keys and NO plaintext ever touch these tables.

CREATE TABLE IF NOT EXISTS key_packages (
    id                BLOB PRIMARY KEY NOT NULL,
    account_id        BLOB NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    device_id         BLOB NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    key_package_bytes BLOB NOT NULL,
    is_last_resort    INTEGER NOT NULL DEFAULT 0,
    consumed          INTEGER NOT NULL DEFAULT 0,
    created_at_ms     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_kp_device_avail
    ON key_packages(device_id, is_last_resort, consumed, created_at_ms);

CREATE TABLE IF NOT EXISTS device_certificates (
    device_id          BLOB PRIMARY KEY NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    account_id         BLOB NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    identity_pk        BLOB NOT NULL,
    device_signing_pk  BLOB NOT NULL,
    certificate_json   TEXT NOT NULL,
    expires_at_ms      INTEGER NOT NULL,
    created_at_ms      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dev_certs_account ON device_certificates(account_id);

CREATE TABLE IF NOT EXISTS group_commits (
    group_id          BLOB NOT NULL,
    epoch             INTEGER NOT NULL,
    sender_account    BLOB NOT NULL,
    sender_device     BLOB NOT NULL,
    commit_bytes      BLOB NOT NULL,
    welcome_bytes     BLOB,
    group_info_bytes  BLOB,
    server_ts_ms      INTEGER NOT NULL,
    expires_at_ms     INTEGER NOT NULL,
    PRIMARY KEY (group_id, epoch)
);
CREATE INDEX IF NOT EXISTS idx_group_commits_expires ON group_commits(expires_at_ms);

CREATE TABLE IF NOT EXISTS recovery_blobs (
    account_id        BLOB PRIMARY KEY NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    encrypted_blob    BLOB NOT NULL,
    updated_at_ms     INTEGER NOT NULL
);
