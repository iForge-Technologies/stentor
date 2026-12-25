-- Phase 10: Tamper-evident metadata-only audit log (SQLite portable schema).
-- Blind server invariant: NEVER store message plaintext, passwords, bearer tokens,
-- or E2EE private keys in this table. Entries are SHA-256 hash-chained.

CREATE TABLE IF NOT EXISTS audit_log (
    id            BLOB PRIMARY KEY NOT NULL,
    actor_kind    TEXT NOT NULL,
    actor_id      TEXT NOT NULL,
    action        TEXT NOT NULL,
    target_kind   TEXT NOT NULL,
    target_id     TEXT NOT NULL,
    detail_json   TEXT NOT NULL DEFAULT '{}',
    prev_hash     TEXT NOT NULL,
    entry_hash    TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_log_created ON audit_log(created_at_ms);
