-- Performance & composite indexes (v7 — optimization pass, PostgreSQL DDL).
-- Mirrors SQLite migrations/0007_perf_indexes.sql; all statements are idempotent.

-- Active-device lookups and KeyPackage claiming by account.
CREATE INDEX IF NOT EXISTS idx_devices_account_revoked
    ON devices(account_id, revoked, created_at_ms);

-- Token expiry/revocation lookups by account and device.
CREATE INDEX IF NOT EXISTS idx_tokens_account_active
    ON tokens(account_id, revoked, expires_at_ms);
CREATE INDEX IF NOT EXISTS idx_tokens_device_revoked
    ON tokens(device_id, revoked);

-- Per-device mailbox expiry and retention-class scans.
CREATE INDEX IF NOT EXISTS idx_mailbox_device_expires
    ON mailbox(device_id, expires_at_ms);
CREATE INDEX IF NOT EXISTS idx_mailbox_device_retention_seq
    ON mailbox(device_id, retention_class, mailbox_seq);

-- Reusable last-resort KeyPackage lookup (ORDER BY created_at_ms DESC LIMIT 1).
CREATE INDEX IF NOT EXISTS idx_kp_device_last_resort
    ON key_packages(device_id, created_at_ms DESC)
    WHERE is_last_resort = 1;

-- Latest GroupInfo lookup without scanning commits lacking GroupInfo.
CREATE INDEX IF NOT EXISTS idx_group_commits_group_info
    ON group_commits(group_id, epoch DESC)
    WHERE group_info_bytes IS NOT NULL;

-- Ordered pending join-request listing without sorting.
CREATE INDEX IF NOT EXISTS idx_group_join_reqs_group_status_created
    ON group_join_requests(group_id, status, created_at_ms);

-- Blob usage aggregation and GC expiry scans.
CREATE INDEX IF NOT EXISTS idx_blobs_owner_finalized
    ON blobs(owner_account, finalized);
CREATE INDEX IF NOT EXISTS idx_blobs_expires
    ON blobs(expires_at_ms, created_at_ms);

-- Account + provider push registration lookup.
CREATE INDEX IF NOT EXISTS idx_push_registrations_account_provider
    ON push_registrations(account_id, provider);

-- Ordered audit log pagination and chain-tail lookup.
CREATE INDEX IF NOT EXISTS idx_audit_log_created_id
    ON audit_log(created_at_ms DESC, id DESC);
