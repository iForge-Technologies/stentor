-- Phase 9: Content-free push registration tokens (SQLite portable schema).
-- Stores ONLY opaque provider endpoints/tokens; NEVER plaintext content or metadata.

CREATE TABLE IF NOT EXISTS push_registrations (
    device_id        BLOB PRIMARY KEY NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    account_id       BLOB NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    provider         TEXT NOT NULL,
    endpoint_payload BLOB NOT NULL,
    updated_at_ms    INTEGER NOT NULL,
    created_at_ms    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_push_registrations_account ON push_registrations(account_id);
