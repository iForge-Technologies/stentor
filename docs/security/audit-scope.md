# External Security Audit & Penetration Test Scope Pack

- **Target version:** Stentor `1.0-rc` (`main`, Rust toolchain `1.100.1`, edition `2024`, MSRV `1.98`)
- **Status:** Prepared for third-party cryptographic audit & penetration test. **No external audit has been completed yet.**
- **Companion documents:** [`SECURITY.md`](../../SECURITY.md), [`docs/threat-model.md`](../threat-model.md)

---

## 1. Engagement objectives

1. Validate cryptographic composition and protocol glue (MLS/OpenMLS, Ed25519 identity certs, STREAM AEAD, RFC 9605 SFrame, HKDF/HMAC domains, Argon2id, backup envelope).
2. Attempt to break Stentor's **blind-server**, **auth-vs-identity separation**, **epoch-conflict CAS**, **RBAC**, and **SSRF** invariants.
3. Review memory safety, FFI boundary (`stentor-client-ffi`), constant-time comparisons, secret zeroization, and untrusted input parsing (`turn.rs`, `sfu.rs`, `backup.rs`, `media.rs`, `webhooks.rs`, `push_providers/`).
4. Review configuration defaults, secret redaction, browser storage isolation (`opfs-sahpool` + Web Locks), and Tauri desktop CSP.

---

## 2. In-scope crates, files & line counts

All line counts were measured directly on `main` during Phase 12 (`wc`-equivalent line count of `.rs` files, including inline `#[cfg(test)]` modules where present).

### 2.1 Cryptography & key management (`stentor-crypto`)

| File | Lines | Key entrypoints / review focus |
| --- | ---: | --- |
| `crates/stentor-crypto/src/lib.rs` | 88 | `#![forbid(unsafe_code)]`, `insecure-test-cipher` release compile-ban |
| `crates/stentor-crypto/src/mls.rs` | 981 | `MlsClient`, OpenMLS `0.9.2` glue, `last_resort` KeyPackages, External Commit, Welcome/Commit processing |
| `crates/stentor-crypto/src/mls_storage.rs` | 158 | `MlsStateSnapshot`, `MLS_STATE_AAD`, encrypted snapshot persistence |
| `crates/stentor-crypto/src/identity.rs` | 403 | `AccountIdentity`, `DeviceCertificate`, `SafetyNumber`, `IdentityPinStore`, recovery backup KDF/AEAD (ADR-0014) |
| `crates/stentor-crypto/src/keystore.rs` | 152 | `StorageKey`, `KeyStoreCipher` (`XChaCha20-Poly1305`) |
| `crates/stentor-crypto/src/linking.rs` | 198 | `LinkingSession` (X25519 + HKDF-SHA256), `LinkingQrPayload` (redacted `Debug`), `seal_link_transfer` / `open_link_transfer` |
| `crates/stentor-crypto/src/stream.rs` | 830 | `StreamEncryptor` / `StreamDecryptor`, nonce/AAD layout, empty final frame, `map_plaintext_range_to_ciphertext` |
| `crates/stentor-crypto/src/sframe.rs` | 944 | `SframeSession`, `export_mls_sframe_secret`, `derive_encryption_key`, 2-epoch grace window, replay protection (ADR-0015) |
| `crates/stentor-crypto/src/groups.rs` | 186 | `GroupMetadata`, `GroupPermissions`, `GroupRole`, `should_emit_group_receipt` |
| `crates/stentor-crypto/src/padding.rs` | 103 | `pad_payload`, `unpad_payload` (bucket padding) |
| `crates/stentor-crypto/src/password.rs` | 59 | `hash_password`, `verify_password` (Argon2id + zeroized salt) |
| `crates/stentor-crypto/src/token.rs` | 79 | `OpaqueToken`, `generate_opaque_token`, `hash_opaque_token`, `verify_opaque_token`, `constant_time_eq` |
| `crates/stentor-crypto/src/cipher.rs` | 90 | `Cipher` trait, `NullCipher` (gated behind `insecure-test-cipher`) |

### 2.2 Server security surface (`stentor`)

| File | Lines | Key entrypoints / review focus |
| --- | ---: | --- |
| `crates/stentor/src/server/auth.rs` | 607 | Registration/login, Argon2id, bearer extraction, TOTP setup/verify, invite redemption, redacted request/response `Debug` |
| `crates/stentor/src/server/e2ee.rs` | 643 | KeyPackage upload/claim (`last_resort` fallback), device certs, group commit CAS, recovery blobs |
| `crates/stentor/src/server/groups.rs` | 539 | `RatchetTree` snapshots, group invite links (hashed tokens), join requests, `GroupCommitLimiter` |
| `crates/stentor/src/server/gateway.rs` | 333 | WS upgrade, frame caps, outbound backpressure, idle/heartbeat timeouts |
| `crates/stentor/src/server/messaging.rs` | 296 | Envelope routing, idempotency, mailbox enqueue/sync/ack, retention classes |
| `crates/stentor/src/server/ratelimit.rs` | 54 | Per-IP `governor` rate limiting |
| `crates/stentor/src/server/media.rs` | 1447 | `BlobStore`, `validate_blob_id`, chunked upload, range download, short-lived cap tokens (`StoredBlobCap`), GC |
| `crates/stentor/src/server/s3_blob.rs` | 1057 | `S3ProtocolBlobStore`, SigV4 signing, SSRF validation & DNS pinning, ciphertext-only headers, `Zeroizing` creds |
| `crates/stentor/src/server/calls.rs` | 936 | 1:1 call signaling, ring timeouts, TURN credential minting, redacted `TurnCredentialsResponse` `Debug` |
| `crates/stentor/src/server/turn.rs` | 2301 | Embedded STUN/TURN/TURNS parser & relay, `MESSAGE-INTEGRITY` / nonce CT checks, `is_forbidden_peer_ip`, quotas, bandwidth/PPS limits |
| `crates/stentor/src/server/sfu.rs` | 3343 | Sans-I/O `str0m` SFU, RFC 9626 / draft-07 / AV1 DD header extension parsers, opaque SFrame forwarding, `last-N` |
| `crates/stentor/src/server/backup.rs` | 702 | Encrypted backup archive format, Argon2id + STREAM AEAD, CT SHA-256 check, `UnsafePath` traversal checks |
| `crates/stentor/src/server/privacy.rs` | 411 | `compute_audit_entry_hash`, `hash_audit_record`, `verify_audit_chain`, `validate_audit_detail_json`, `apply_sealed_sender`, `FrankingKey`, `verify_abuse_report` |
| `crates/stentor/src/server/admin.rs` | 736 | `authenticate_admin` (non-short-circuiting CT RBAC), `require_admin_role`, `/v1/admin/*` handlers |
| `crates/stentor/src/server/account_lifecycle.rs` | 184 | Self-service metadata export, cascading deletion, `X-Stentor-Confirm-Delete` gate |
| `crates/stentor/src/server/push.rs` | 568 | Content-free push dispatcher, coalescing, provider selection |
| `crates/stentor/src/server/push_providers/http_client.rs` | 553 | SSRF-hardened `HttpPushClient` (DNS-once, IP pinning, no redirects, bounded body) |
| `crates/stentor/src/server/push_providers/webpush.rs` | 323 | VAPID ES256 JWT signing & verification, `Zeroizing` private scalar bytes |
| `crates/stentor/src/server/push_providers/unifiedpush.rs` | 100 | UnifiedPush HTTP POST adapter |
| `crates/stentor/src/server/push_providers/fcm.rs` | 182 | Optional FCM HTTP v1 adapter (`Zeroizing` bearer token) |
| `crates/stentor/src/server/push_providers/apns.rs` | 273 | Optional APNs ES256 JWT adapter (`Zeroizing` bearer token) |
| `crates/stentor/src/server/plugins.rs` | 510 | `PluginRegistry`, `validate_metadata_only` gate, audit integration |
| `crates/stentor/src/server/webhooks.rs` | 1147 | `is_forbidden_webhook_ip` (+ CGNAT), DNS pinning, redirect refusal, `sign_webhook_payload`, `verify_webhook_signature`, retry/dead-letter ring |

### 2.3 Core, storage, client & FFI boundaries

| File | Lines | Key entrypoints / review focus |
| --- | ---: | --- |
| `crates/stentor-core/src/config.rs` | 1296 | `StentorConfig`, validation invariants, redacted `Debug` impls on secret configs |
| `crates/stentor-core/src/redact.rs` | 49 | `Redacted` domain-separated SHA-256 fingerprint formatter |
| `crates/stentor-core/src/plugins.rs` | 248 | `PluginEvent`, `validate_metadata_only` forbidden-key scan |
| `crates/stentor-core/src/push.rs` | 314 | `PushProvider` trait, content-free wake event schema |
| `crates/stentor-storage/src/models.rs` | 504 | `AccountRecord` (redacted `Debug`), `TokenRecord`, `AuditLogRecord` |
| `crates/stentor-storage/src/sqlite.rs` | 2191 | Parameterized SQLite queries, CAS epoch transactions, WAL mode, audit persistence |
| `crates/stentor-storage/src/postgres.rs` | 2050 | Parameterized PostgreSQL queries, CAS epoch transactions, LISTEN/NOTIFY |
| `crates/stentor-client-core/src/store.rs` | 408 | Local encrypted/SQLite persistence |
| `crates/stentor-client-core/src/calls.rs` | 1690 | Client 1:1 call signaling & deterministic glare handling |
| `crates/stentor-client-core/src/group_calls.rs` | 1034 | Client SFU/SFrame lifecycle & epoch rotation |
| `crates/stentor-client-core/src/call_links.rs` | 466 | `CallLinkManager`, hashed link tokens, `GeneratedCallLink` redacted `Debug` |
| `crates/stentor-client-core/src/history_sync.rs` | 536 | Chunked history transfer integrity checks |
| `crates/stentor-client-core/src/profile.rs` | 374 | Privacy settings, `AbuseReport` (redacted `Debug`) |
| `crates/stentor-client-wasm/src/lib.rs` | 515 | Browser WASM bindings (crypto + client core) |
| `crates/stentor-client-ffi/src/lib.rs` | 69 | UniFFI crate root (`unsafe_code = "allow"` for scaffolding proc-macros only) |
| `crates/stentor-client-ffi/src/mls.rs` | 341 | `FfiMlsSession`, `FfiSframeExporterSecret` (**note:** derives `Debug`) |
| `crates/stentor-client-ffi/src/identity.rs` | 317 | `FfiAccountIdentity`, `verify_safety_number` (CT) |
| `crates/stentor-client-ffi/src/calls.rs` | 461 | `FfiCallStateMachine`, `FfiSframeKey` |
| `crates/stentor-client-ffi/src/media.rs` | 182 | STREAM encryption/decryption/range FFI |
| `crates/stentor-client-ffi/src/push_wake.rs` | 225 | Background content-free push wake processing |
| `crates/stentor-client-ffi/src/rich_messaging.rs` | 182 | Safe markdown JSON parser & preview URL validator |
| `crates/stentor-client-ffi/src/search.rs` | 88 | Local client-only search index FFI |
| `apps/desktop/src-tauri/tauri.conf.json` | 59 | Desktop CSP, `withGlobalTauri: false`, updater disabled |

---

## 3. Out-of-scope items

- Third-party cryptographic libraries themselves (`openmls`, `ed25519-dalek`, `x25519-dalek`, `chacha20poly1305`, `argon2`, `sframe`, `str0m`, `dimpl`, `aws-lc-rs`, `rustls`) — only Stentor's **integration, parameters, state machines, and glue** are in scope (known upstream advisories are tracked separately via `cargo-audit` / `cargo-deny`).
- Volumetric L3/L4 DDoS against hosting networks.
- Physical compromise or rooted/jailbroken client OSes.
- External push relay vendors (Apple APNs, Google FCM) beyond verifying Stentor sends strictly content-free payloads and disables adapters by default.
- UI visual styling, themes, marketing docs, benchmarks (`deep_traffic_benchmark.rs`, `phase6_benchmark.rs`, `phase7_benchmark.rs`, `v0_3_benchmark.rs`), and scaffolding templates.
- Key Transparency (explicitly post-1.0).

---

## 4. Explicit invariants auditors should try to break

1. **Blind server:** Can any HTTP/WS/SFU/TURN/push/webhook/plugin/admin/backup endpoint be coerced into logging, persisting, returning, or emitting message plaintext, attachment filenames/MIME types, passwords, TOTP secrets, bearer tokens, or private keys?
2. **Auth vs. E2EE identity separation:** Can compromise of login auth credentials, password-reset paths, or admin tokens forge an Ed25519 `DeviceCertificate` or decrypt MLS history without the root identity key / recovery backup?
3. **Epoch-conflict CAS & External Commit:** Can concurrent writers race `commit_group_epoch` to fork an MLS group, replay stale `KeyPackage`s (except legitimate `last_resort`), or bypass `GroupCommitLimiter`?
4. **SFrame & STREAM AEAD:** Can an attacker cause nonce reuse, accept frames from `epoch - 2`, bypass replay protection, truncate a STREAM file (including 0-byte files), or forge a range slice?
5. **SSRF & DNS rebinding:** Can any URL accepted by `S3ProtocolBlobStore`, `HttpPushClient`, `WebPushProvider`, `UnifiedPush`, `WebhookDispatcher`, or TURN `CREATE_PERMISSION`/`CHANNEL_BIND` reach `127.0.0.1`, `::1`, RFC 1918, `169.254.169.254`, `100.64.0.0/10` (webhooks), `::ffff:127.0.0.1`, or redirect to an internal address?
6. **Constant-time verification:** Are there timing side channels in bearer/admin/operator token checks, TURN `MESSAGE-INTEGRITY`/nonce checks, webhook HMAC verification, franking tag/commitment checks, call-link token verification, or audit chain verification?
7. **Memory safety & FFI:** Confirm `#![forbid(unsafe_code)]` holds outside `stentor-client-ffi` and inspect UniFFI scaffolding plus handwritten code in `stentor-client-ffi` for zero `unsafe` blocks and safe error handling (no panics across FFI).
8. **Untrusted input panics:** Fuzz and craft malformed inputs for STUN/TURN (`turn.rs`), RTP extensions (`sfu.rs`), protobuf (`stentor-proto`), backup archives (`backup.rs`), MLS handshakes (`mls.rs`), and range headers (`media.rs`).
9. **Audit chain integrity:** Can any sequence of admin, lifecycle, plugin, or webhook operations break, bypass, or silently tamper with `audit_log` without `verify_audit_chain` returning `Err(idx)`?

---

## 5. Phase 12 internal hardening findings & status

Static checks executed internally on `main` prior to external review:

- **Unsafe code scan:** Zero `unsafe` blocks in handwritten code across the entire workspace (including `stentor-client-ffi/src/*.rs`). Only `stentor-client-ffi/Cargo.toml` sets `unsafe_code = "allow"` for UniFFI proc-macro scaffolding.
- **`todo!()` / `unimplemented!()` scan:** Zero occurrences across `crates/`.
- **Non-test panic/unwrap/expect scan:** Zero occurrences in server/crypto/client/storage production code paths (remaining hits were solely inside `crates/stentor-storage/src/conformance.rs`, `crates/stentor-testkit/src/lib.rs`, and one inline `#[cfg(test)]` block in `crates/stentor-client-core/src/store.rs`).
- **Fixes applied in Phase 12:**
  1. `crates/stentor/src/server/auth.rs`: Redacted `Debug` on `RegisterRequest`, `LoginRequest`, `AuthResponse`, and `TotpSetupResponse`; zeroized stack `secret_bytes` in `totp_setup_handler`.
  2. `crates/stentor/src/server/turn.rs`: Redacted `Debug` on `TurnCredentials` (`password`); added RFC 6598 CGNAT (`100.64.0.0/10` and `::ffff:100.64.x.x`) blocking to `is_forbidden_peer_ip` so TURN, S3 blob storage, push providers, and webhooks share uniform SSRF blocking (catch flagged by `agent-a-fuzz-chaos`).
  3. `crates/stentor/src/server/calls.rs`: Redacted `Debug` on `TurnCredentialsResponse` (`password`).
  4. `crates/stentor/src/server/push_providers/webpush.rs`: Wrapped decoded VAPID private scalar `priv_bytes` in `zeroize::Zeroizing`.
  5. `crates/stentor-crypto/src/linking.rs`: Redacted `Debug` on `LinkingQrPayload` (`pairing_token`).
  6. `crates/stentor-storage/src/models.rs`: Redacted `Debug` on `AccountRecord` (`password_hash`, `totp_secret`).
  7. `crates/stentor-client-core/src/profile.rs`: Redacted `Debug` on `AbuseReport` (`note`, `franking_revealed_plaintext`).
- **Deferred / noted for external auditor attention:**
  - `FfiSframeExporterSecret` (`crates/stentor-client-ffi/src/mls.rs`) is a `uniffi::Record` that derives `Debug` over raw exporter secret bytes.
  - `dimpl 0.9.0` transitive DTLS dependency under `str0m`.
  - Tauri desktop CSP uses `style-src 'unsafe-inline'` and broad `connect-src` schemes (`http: https: ws: wss:`).

---

## 6. Reproducible build, test & fuzz commands

Pin the toolchain from `rust-toolchain.toml` (`1.100.1`):

```bash
# Formatting, lints, docs, dependency policy
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo deny check

# Full test suite & Phase 12 security hardening test
cargo nextest run --workspace
cargo test -p stentor-testkit --test security_hardening_phase12

# Verify unencrypted test cipher fails to compile in release mode (must fail!)
! cargo check --release -p stentor-crypto --features insecure-test-cipher

# Verify WASM target compiles
cargo check -p stentor-client-wasm --target wasm32-unknown-unknown

# Existing fuzz targets (requires nightly + cargo-fuzz)
cargo +nightly fuzz run decode_envelope -- -max_total_time=300
cargo +nightly fuzz run mls_decrypt_and_pad -- -max_total_time=300
```

PowerShell 5.1 (Windows host):

```powershell
$env:RUSTUP_TOOLCHAIN = "1.100.1-x86_64-pc-windows-gnu"
$env:CARGO_BUILD_JOBS = "2"
cargo test -p stentor-testkit --test security_hardening_phase12
cargo clippy -p stentor-testkit --test security_hardening_phase12 -- -D warnings
cargo check --release -p stentor-crypto --features insecure-test-cipher # expected to FAIL
```
