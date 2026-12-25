-- Stentor Phase 5 Media & encrypted blob metadata schema (v4, PostgreSQL DDL)
-- Blind server invariant: NO filename, mime_type, thumbnail, or plaintext
-- metadata is ever stored here. Only opaque blob identifiers, byte sizes,
-- optional ciphertext root hash, reference counts, and TTL timestamps.

CREATE TABLE IF NOT EXISTS blobs (
    id                 BYTEA PRIMARY KEY NOT NULL,
    owner_account      BYTEA NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    expected_size      BIGINT NOT NULL,
    uploaded_size      BIGINT NOT NULL DEFAULT 0,
    finalized          INTEGER NOT NULL DEFAULT 0,
    sha256_root        BYTEA,
    ref_count          BIGINT NOT NULL DEFAULT 0,
    soft_deleted_at_ms BIGINT,
    expires_at_ms      BIGINT NOT NULL,
    created_at_ms      BIGINT NOT NULL,
    updated_at_ms      BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_blobs_owner ON blobs(owner_account);
CREATE INDEX IF NOT EXISTS idx_blobs_gc
    ON blobs(finalized, ref_count, soft_deleted_at_ms, expires_at_ms);

CREATE TABLE IF NOT EXISTS blob_refs (
    blob_id         BYTEA NOT NULL REFERENCES blobs(id) ON DELETE CASCADE,
    ref_id          BYTEA NOT NULL,
    conversation_id BYTEA,
    account_id      BYTEA NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    created_at_ms   BIGINT NOT NULL,
    PRIMARY KEY (blob_id, ref_id)
);
CREATE INDEX IF NOT EXISTS idx_blob_refs_blob ON blob_refs(blob_id);
CREATE INDEX IF NOT EXISTS idx_blob_refs_account ON blob_refs(account_id);
