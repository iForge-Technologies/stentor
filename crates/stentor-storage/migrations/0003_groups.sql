-- Stentor Phase 4 Groups Delivery Service schema (v3)
-- Blind server invariant: NO plaintext group name, description, or avatar
-- is ever stored here. Only opaque RatchetTree snapshots, hashed invite
-- tokens, and pending join requests (containing public KeyPackages).

CREATE TABLE IF NOT EXISTS ratchet_trees (
    group_id       BLOB NOT NULL,
    epoch          INTEGER NOT NULL,
    tree_bytes     BLOB NOT NULL,
    tree_hash      BLOB NOT NULL,
    created_at_ms  INTEGER NOT NULL,
    PRIMARY KEY (group_id, epoch)
);

CREATE TABLE IF NOT EXISTS group_invite_links (
    id                  BLOB PRIMARY KEY NOT NULL,
    group_id            BLOB NOT NULL,
    token_hash          TEXT NOT NULL UNIQUE,
    created_by_account  BLOB NOT NULL,
    requires_approval   INTEGER NOT NULL DEFAULT 0,
    expires_at_ms       INTEGER NOT NULL,
    max_uses            INTEGER NOT NULL,
    uses                INTEGER NOT NULL DEFAULT 0,
    revoked             INTEGER NOT NULL DEFAULT 0,
    created_at_ms       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_group_invites_group ON group_invite_links(group_id);

CREATE TABLE IF NOT EXISTS group_join_requests (
    id                 BLOB PRIMARY KEY NOT NULL,
    group_id           BLOB NOT NULL,
    invite_id          BLOB NOT NULL REFERENCES group_invite_links(id) ON DELETE CASCADE,
    applicant_account  BLOB NOT NULL,
    applicant_device   BLOB NOT NULL,
    key_package_bytes  BLOB NOT NULL,
    status             TEXT NOT NULL DEFAULT 'pending',
    created_at_ms      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_group_join_reqs_group_status
    ON group_join_requests(group_id, status);
