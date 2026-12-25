-- Stentor PostgreSQL schema (v1 — Phases 1–2)
-- Mirrors SQLite migrations/0001_init.sql for Phase 10 PostgreSQL backend.

CREATE TABLE IF NOT EXISTS accounts (
    id              BYTEA PRIMARY KEY NOT NULL, -- UUIDv7 (16 bytes)
    username        TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    totp_secret     TEXT,
    disabled        INTEGER NOT NULL DEFAULT 0,
    created_at_ms   BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS devices (
    id              BYTEA PRIMARY KEY NOT NULL,
    account_id      BYTEA NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    label           TEXT NOT NULL,
    revoked         INTEGER NOT NULL DEFAULT 0,
    last_seen_ms    BIGINT NOT NULL,
    created_at_ms   BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_devices_account ON devices(account_id);

CREATE TABLE IF NOT EXISTS tokens (
    token_hash      TEXT PRIMARY KEY NOT NULL, -- SHA-256 hex digest
    account_id      BYTEA NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    device_id       BYTEA NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    expires_at_ms   BIGINT NOT NULL,
    revoked         INTEGER NOT NULL DEFAULT 0,
    created_at_ms   BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tokens_device ON tokens(device_id);

CREATE TABLE IF NOT EXISTS invites (
    id              BYTEA PRIMARY KEY NOT NULL,
    code_hash       TEXT NOT NULL UNIQUE,
    max_uses        INTEGER NOT NULL,
    uses            INTEGER NOT NULL DEFAULT 0,
    expires_at_ms   BIGINT NOT NULL,
    created_at_ms   BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS conversation_members (
    conversation_id BYTEA NOT NULL,
    account_id      BYTEA NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    joined_at_ms    BIGINT NOT NULL,
    PRIMARY KEY (conversation_id, account_id)
);
CREATE INDEX IF NOT EXISTS idx_conv_members_account ON conversation_members(account_id);

CREATE TABLE IF NOT EXISTS mailbox_seq_counters (
    device_id       BYTEA PRIMARY KEY NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    last_seq        BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS mailbox (
    device_id       BYTEA NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    mailbox_seq     BIGINT NOT NULL,
    client_msg_id   BYTEA NOT NULL,
    conversation_id BYTEA NOT NULL,
    sender_account  BYTEA NOT NULL,
    sender_device   BYTEA NOT NULL,
    ciphertext      BYTEA NOT NULL, -- Opaque to the server.
    retention_class INTEGER NOT NULL, -- 0 = application, 1 = handshake
    server_ts_ms    BIGINT NOT NULL,
    expires_at_ms   BIGINT NOT NULL,
    PRIMARY KEY (device_id, mailbox_seq)
);
CREATE INDEX IF NOT EXISTS idx_mailbox_expires ON mailbox(expires_at_ms);
CREATE INDEX IF NOT EXISTS idx_mailbox_conv ON mailbox(conversation_id);

CREATE TABLE IF NOT EXISTS idempotency_keys (
    sender_account  BYTEA NOT NULL,
    sender_device   BYTEA NOT NULL,
    client_msg_id   BYTEA NOT NULL,
    server_ts_ms    BIGINT NOT NULL,
    PRIMARY KEY (sender_account, sender_device, client_msg_id)
);

-- CAS anchor for MLS group commit ordering (Phase 3/4).
CREATE TABLE IF NOT EXISTS group_epochs (
    group_id        BYTEA PRIMARY KEY NOT NULL,
    current_epoch   BIGINT NOT NULL DEFAULT 0,
    updated_at_ms   BIGINT NOT NULL
);
