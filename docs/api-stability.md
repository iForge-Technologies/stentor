# Stentor API, CLI, Config & Wire Stability Policy (`1.0-rc`)

> **Status & Honesty Note:** This document defines the stability contract targeted for Stentor **1.0-rc (audit-ready)**. It does **not** assert that Stentor has completed an external third-party cryptographic audit or production certification. Current workspace crate versions are `0.1.0` pending external audit sign-off and promotion to `1.0.0`.

## 1. SemVer Guarantees

Once `1.0.0` is tagged after the `1.0-rc` audit window:

- **MAJOR (`X.0.0`)**: Breaking changes to stable Rust public APIs, CLI flags/subcommands, TOML/env config keys, HTTP `/v1/*` request/response contracts, UniFFI exported symbols, `@stentor/web` / `@stentor/ui` exports, or wire-incompatible `stentor.v1` changes.
- **MINOR (`1.Y.0`)**: Backwards-compatible additions (new optional config keys with defaults, new HTTP endpoints, new additive Protobuf fields, new CLI flags, new exported SDK functions/components).
- **PATCH (`1.Y.Z`)**: Bug fixes, security patches, dependency updates, and internal performance improvements with zero breaking surface changes.

While in **`1.0-rc`**, breaking fixes discovered during security audits are allowed with a documented ADR and changelog entry.

## 2. Frozen Surface Matrix

| Surface | Path / Scope | Stability Target | Compatibility Rule |
|---|---|---|---|
| **Rust Server Facade** | `stentor` (`crates/stentor`) | Stable (`1.0-rc`) | `Stentor::builder()`, `Stentor`, `StentorHandle`, `ServerError`, `prelude::*` |
| **Rust Core Types** | `stentor-core` (`crates/stentor-core`) | Stable (`1.0-rc`) | IDs (`AccountId`, `ConversationId`, `DeviceId`, `MessageId`, `CallId`, `InviteId`, `RequestId`), `Clock`, `RngSource`, `Redacted`, `CoreError`, `StentorConfig` |
| **Protobuf Wire Protocol** | `stentor-proto` (`proto/stentor/v1/stentor.proto`) | Stable (`1.0-rc`) | Package `stentor.v1` (`PROTOCOL_VERSION = 1`), `encode_envelope`, `decode_envelope`; **N-1 backward compatibility** enforced via `buf breaking` |
| **Rust Client Engine** | `stentor-client-core` (`crates/stentor-client-core`) | Stable (`1.0-rc`) | `LocalStore`, `OutboxItem`, `EncryptedLocalStore`, `RichTimelineEngine`, `LocalSearchIndex`, `CallStateMachine`, `GroupCallStateMachine`, `StentorWsClient` |
| **HTTP REST API** | `/healthz`, `/readyz`, `/metrics`, `/v1/*` | Stable (`1.0-rc`) | See §3 route inventory; additive JSON fields must be ignored by clients |
| **CLI Subcommands & Flags** | `stentor` binary (`crates/stentor/src/main.rs`) | Stable (`1.0-rc`) | See §4 command table; exit codes and `--config` global flag |
| **Config Schema** | `stentor.toml` & `STENTOR__*` env vars | Stable (`1.0-rc`) | Figment `STENTOR__` prefix split on `__`; missing sections default cleanly |
| **Web SDK** | `@stentor/web` (`sdks/web`) | Stable (`1.0-rc`) | `StentorClient`, `acquireStoreLock`, media, calls, group calls, rich messaging, channels, communities, call links, WASM loaders |
| **UI Kit** | `@stentor/ui` (`ui`) | Stable (`1.0-rc`) | Layer 1 primitives, Layer 2 screens/overlays, `StentorProvider`, themes, icons, i18n, CSS exports (`./tokens.css`, `./styles.css`, etc.) |
| **Mobile FFI (UniFFI)** | `stentor-client-ffi` (`crates/stentor-client-ffi`) | Stable (`1.0-rc`) | UniFFI `0.33.0` exported functions/objects/errors backing `sdks/android` and `sdks/ios` |

## 3. HTTP REST & WebSocket Route Inventory (`/v1/*`)

| Group | Method & Path | Notes |
|---|---|---|
| Health & Metrics | `GET /healthz`, `GET /readyz`, `GET /metrics` | `/metrics` gated by `observability.metrics_enabled` |
| Gateway | `GET /v1/ws` | Binary `stentor.v1.Envelope` frames over WebSocket |
| Auth & Accounts | `POST /v1/auth/register`, `POST /v1/auth/login`, `POST /v1/auth/devices/rotate`, `GET /v1/auth/devices`, `DELETE /v1/auth/devices/{id}`, `POST /v1/auth/totp/setup`, `GET /v1/accounts/{username}` | Bearer device tokens, Argon2id, optional TOTP |
| Account Lifecycle | `GET /v1/account/export`, `DELETE /v1/account/` | Self-service data export and confirmed deletion |
| E2EE Keys & Recovery | `POST /v1/keys/packages`, `GET /v1/keys/packages/count`, `GET /v1/keys/packages/{account_id}`, `POST /v1/keys/device-cert`, `GET /v1/keys/devices/{account_id}`, `PUT/GET /v1/keys/recovery` | Blind ciphertext blobs only |
| Groups & MLS | `POST /v1/groups/{group_id}/commit`, `GET /v1/groups/{group_id}/commits`, `GET /v1/groups/{group_id}/group-info`, `PUT/GET /v1/groups/{group_id}/ratchet-tree`, `POST /v1/groups/{group_id}/invites`, `POST /v1/groups/invites/{token}/join`, `GET /v1/groups/{group_id}/join-requests`, `POST /v1/groups/{group_id}/join-requests/{req_id}/approve` | Serialized MLS epoch commits & invites |
| Encrypted Blobs | `POST /v1/blobs`, `HEAD/PATCH/GET /v1/blobs/{id}`, `POST /v1/blobs/{id}/finalize`, `POST /v1/blobs/{id}/refs`, `DELETE /v1/blobs/{id}/refs/{ref_id}`, `POST /v1/blobs/{id}/cap` | Chunked upload/download + short-lived capabilities |
| Calls & Push | `POST /v1/calls/turn-credentials`, `POST/DELETE /v1/push/tokens` | Ephemeral TURN creds & content-free push wake tokens |
| Admin (opt-in) | `GET /v1/admin/stats`, `GET /v1/admin/quotas`, `GET /v1/admin/users`, `POST /v1/admin/users/{id}/suspend`, `DELETE /v1/admin/users/{id}`, `GET/POST /v1/admin/invites`, `DELETE /v1/admin/invites/{id}`, `GET /v1/admin/audit` | Off by default (`admin.admin_enabled = false`); metadata only |

## 4. CLI Subcommand & Flag Inventory

Global flag: `-c, --config <PATH>` (defaults to `./stentor.toml` when present).

| Command | Subcommands / Flags |
|---|---|
| `stentor init [path] [--force]` | Create default `stentor.toml` and `data/` |
| `stentor serve` | Run HTTP/WS server, optional TURN/SFU/admin |
| `stentor doctor` | Check config, DB reachability, clock, TLS & calls posture |
| `stentor migrate` | Run forward-only database migrations |
| `stentor user` | `add <username> --password <pw>`, `list`, `disable <username>` |
| `stentor invite` | `create [--max-uses <n>] [--ttl-hours <h>]` |
| `stentor keys` | `info`, `verify` |
| `stentor chat` | `--url <ws-url> --token <token> --peer-account <uuid>` |
| `stentor backup` | `--output <path> --passphrase <pw\|STENTOR_BACKUP_PASSPHRASE> [--overwrite]` |
| `stentor restore` | `--input <path> --db-path <path> --blob-dir <path> --passphrase <pw\|STENTOR_BACKUP_PASSPHRASE> [--overwrite]` |
| `stentor backup-verify` | `--input <path> --passphrase <pw\|STENTOR_BACKUP_PASSPHRASE>` |

## 5. Configuration Schema (`stentor.toml` / `STENTOR__*`)

Top-level sections defined in `crates/stentor-core/src/config.rs`:
`server`, `tls`, `storage`, `mailbox`, `auth`, `gateway`, `limits`, `blobs`, `calls`, `sfu`, `push`, `admin`, `privacy`, `backup`, `plugins`, `observability`.

- Environment overrides use prefix `STENTOR__` with `__` nesting (e.g., `STENTOR__STORAGE__BACKEND=postgres`, `STENTOR__SERVER__LISTEN=0.0.0.0:8443`).
- Secrets (`calls.turn_shared_secret`, `blobs.s3_access_key`, `blobs.s3_secret_key`, `push.*` keys/tokens, `admin.*` hashes, `privacy.franking_key_hex`, `plugins.webhooks[].secret`) MUST be supplied via environment variables or protected files and are redacted in `Debug` output.

## 6. Wire Protocol Compatibility (`stentor.v1`)

- All WebSocket messages are binary `stentor.v1.Envelope` frames capped by `gateway.max_frame_bytes` (default 256 KiB).
- Unknown protobuf fields are ignored; capabilities are negotiated in `Hello`.
- **N-1 compatibility**: servers MUST accept clients from the immediately preceding minor release, and clients MUST gracefully ignore unknown optional fields/enum values.
- Breaking wire changes require a new package (`stentor.v2`), an incremented `PROTOCOL_VERSION`, and an ADR.

## 7. Experimental, Unstable & Opt-In Boundaries

The following capabilities are **opt-in**, **off by default**, or **outside the frozen core stability promise** until further hardening and external review:

- **Metadata-only Plugins & Webhooks** (`plugins.enabled = false`, `crates/stentor-core/src/plugins.rs`, `crates/stentor/src/server/plugins.rs`, `webhooks.rs`) — trait signatures may evolve across `1.x-rc`.
- **Sealed Sender** (`privacy.sealed_sender_enabled = false`) — opt-in sender identifier stripping; metadata resistance has not yet been externally audited.
- **Message Franking** (`privacy.franking_enabled = false`) — opt-in HMAC commitment tags.
- **Optional External Adapters**:
  - S3-protocol blob store (`blobs.backend = "s3"` — defaults to `"disk"`).
  - FCM HTTP v1 push adapter (`push.push_fcm_enabled = false`).
  - APNs push adapter (`push.push_apns_enabled = false`).
- **Admin HTTP API** (`admin.admin_enabled = false`) — disabled by default.
- **Internal Crates / Harnesses**: `stentor-testkit`, `xtask`, and `insecure-test-cipher` (which is **compile-banned in release builds**).

## 8. Deprecation Window & Breaking-Change ADR Policy

1. **Proposal**: Any change breaking a frozen surface requires a new ADR under `docs/adr/` documenting options, migration path, and security/wire impact.
2. **Deprecation Notice**: Deprecated APIs, CLI flags, config keys, or routes are marked with `#[deprecated]` / `@deprecated` / structured warning logs and documented in `CHANGELOG.md`.
3. **Window**: Minimum **2 minor releases** or **6 months** (whichever is longer) before removal in the next major release (`2.0.0`), except for critical security defects.
4. **Automated Enforcement**: CI runs `buf breaking` against the base branch for `proto/`, and `.github/workflows/release.yml` runs `cargo-semver-checks` against the previous `v*` tag when one exists.
