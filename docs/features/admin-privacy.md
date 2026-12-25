# Admin API, Web Console & Privacy Hardening (Phase 10)

## 1. Admin API (`/v1/admin/*`)

The Admin API is **off by default** (`admin.admin_enabled = false`, returning `404`). Authentication uses constant-time comparison (`subtle::ConstantTimeEq`) against domain-separated SHA-256 bearer token hashes (`stentor_crypto::hash_opaque_token`).

| Role | Config Key | Allowed Actions |
|---|---|---|
| `Admin` | `admin.admin_token_hash` | All endpoints including user suspend/delete and invite delete |
| `Operator` | `admin.admin_operator_token_hash` | Read-only stats/users/audit/quotas + listing/creating invites (`403` on destructive mutations) |

**Blind-server invariant:** `/v1/admin/*` never exposes message plaintext, password hashes, TOTP secrets, bearer tokens, recovery blobs, or E2EE keys.

- `GET /v1/admin/stats` — health, active WS connections, storage backend name, aggregate `StorageStats`, SFU room count, active call count.
- `GET /v1/admin/users` — `id`, `username`, `disabled`, `created_at_ms`, device count.
- `POST /v1/admin/users/{id}/suspend` — `{ "disabled": true | false }` (`Admin` only; audited).
- `DELETE /v1/admin/users/{id}` — cascade delete + best-effort blob cleanup (`Admin` only; audited).
- `GET /v1/admin/invites`, `POST /v1/admin/invites`, `DELETE /v1/admin/invites/{id}` (`DELETE` is `Admin` only; audited).
- `GET /v1/admin/audit?limit=...&before_ms=...` — paginated hash-chained metadata-only audit entries.
- `GET /v1/admin/quotas` — configured server caps and rate limits.

## 2. Admin Web Console (`apps/admin-web/`)

Lightweight React + Vite + TypeScript console reusing `@stentor/ui` dark obsidian-emerald design tokens (`--st-*`), with zero external font/icon CDNs. The bearer token is held strictly in `sessionStorage` (never `localStorage` or query parameters).

```bash
cd apps/admin-web
npm run build
```

## 3. Self-Service Account Export & Deletion (`/v1/account/*`)

- `GET /v1/account/export` (Bearer auth): returns `AccountExportRecord` JSON containing non-secret account metadata (username, creation time, device summaries, conversation UUIDs, push provider names, owned blob count/bytes). Zero passwords, token hashes, private keys, or message plaintext.
- `DELETE /v1/account` (Bearer auth + confirmation header `X-Stentor-Confirm-Delete: DELETE` or body `{"confirm":"DELETE"}`): calls `storage.delete_account_cascade(account_id)`, attempts best-effort physical deletion of unreferenced owned blobs, logs metadata-only `account.delete` audit entry, and returns `AccountDeletionSummary`.

## 4. Privacy Hardening (`crates/stentor/src/server/privacy.rs`)

### Sealed Sender (`privacy.sealed_sender_enabled`)
When enabled on the server and requested by the sender (`SendRequest.sealed_sender = true`), `apply_sealed_sender` strips `sender_device` (and optionally `sender_account`) from `Deliver` frames, and `redacted_routing_sender` replaces sender IDs in routing logs. Note: the MLS Delivery Service still requires membership/epoch authorization metadata to prevent forged-commit DoS (`plan.md` §6.5).

### Message Franking (`privacy.franking_enabled`)
Optional HMAC-SHA256 binding tags computed from sender commitment, `conversation_id`, and `server_ts_ms` (`FrankingKey` implements `ZeroizeOnDrop`, redacted `Debug`). `verify_franking_tag` and `verify_abuse_report` use constant-time `subtle::ConstantTimeEq`.

> **Trade-off note:** Message franking is opt-in because verifying plaintext reports inherently reveals reported message plaintext to moderators and is in tension with disappearing messages, view-once media, and full sender anonymity.

### Tamper-Evident Audit Log (`audit_log`)
Every admin/lifecycle action is chained via `SHA-256(prev_hash || "|" || canonical_fields)`. `validate_audit_detail_json` rejects secret-looking keys (`password`, `token`, `plaintext`, `private_key`, `secret`) defensively. `verify_audit_chain` detects any tampered, reordered, or deleted row.
