-- Phase 9: Content-free push registration tokens (PostgreSQL DDL).
-- Mirrors SQLite migrations/0005_push.sql for Phase 10 PostgreSQL backend rollout.

CREATE TABLE IF NOT EXISTS push_registrations (
    device_id        BYTEA PRIMARY KEY NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    account_id       BYTEA NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    provider         TEXT NOT NULL,
    endpoint_payload BYTEA NOT NULL,
    updated_at_ms    BIGINT NOT NULL,
    created_at_ms    BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_push_registrations_account ON push_registrations(account_id);
