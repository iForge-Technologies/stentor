# ADR-0013: MLS Handshake Retention and Epoch-Gap Recovery

- Status: Accepted
- Date: 2026-12-22

## Context

`plan.md` v0.1 applied a single 30-day TTL to unacknowledged mailbox entries. In MLS (RFC 9420), purging commits while a device is offline permanently wedges that device because epoch `e + k` cannot be decrypted without intermediate commits `e..e+k-1`.

## Decision

1. **Separate retention classes:** `application` messages use `message_ttl_days` (default 30), while `handshake` commits/welcomes are stored in `group_commits` indexed by `(group_id, epoch)` with an independent `handshake_ttl_days` window (default 180).
2. **Gap detection (`truncated_groups`):** when a returning device requests commits after `after_epoch` and the server no longer holds `after_epoch + 1`, the server sets `truncated_gap = true` and returns the latest `GroupInfo`.
3. **External Commit recovery:** the returning device verifies group membership/authorization and executes an RFC 9420 **External Commit** against the latest `GroupInfo` to rejoin the current epoch cleanly. Historical messages from the gap remain undecryptable unless transferred via device-to-device history sync.

## Consequences

Returning offline devices cannot permanently stall a group. Operators control storage growth via `handshake_ttl_days` with explicit, tested recovery semantics.
