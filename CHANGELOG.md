# Changelog

All notable changes to Stentor are documented here. Format follows [Keep a Changelog](https://keepachangelog.com/) and Semantic Versioning.

## [Unreleased]

### Full-Codebase Audit, Fix-All & Optimization Pass (`docs/reports/optimization-pass.md`)
- **Security & redaction:** Fixed `FfiSframeExporterSecret` to redact `secret` in `Debug` output and zeroize on `Drop` (preserving UniFFI record ABI via `FfiSframeExporterSecretWire`); redacted `Debug` and added `Zeroizing` on error paths across `FfiMlsIncoming`, `FfiPushWakeResult`, `MlsIncoming::Application`, `HistoryEntry`, `MediaAttachment`, `mls_storage.rs`, `identity.rs`, and `linking.rs`; fixed expired-ring privacy leak in `calls.rs`; changed `padding.rs` trailing-zero check to non-short-circuiting; switched `history_sync.rs` to `stentor_crypto::constant_time_eq`.
- **Server & storage:** Added additive `0007_perf_indexes.sql` (12 composite/partial indexes for SQLite and PostgreSQL); switched SQLite RMW transactions to `BEGIN IMMEDIATE`; eliminated N+1 queries across `enqueue_message`, `storage_stats`, `list_push_registrations_for_devices`, `messaging.rs`, `e2ee.rs`, and `admin.rs`; switched `/readyz` to `Storage::ping()`; optimized `turn.rs` (sync `RwLock`, `AtomicU64`, `ChannelTable`, allocation drop/abort, incremental HMAC-SHA1) and `sfu.rs` (allocation-free `last-N`, removed dead `ext_cache`); fixed `hub.rs` churn leak, `media.rs`/`ratelimit.rs`/`groups.rs` saturation DoS clears, and sharded `s3_blob.rs` write locks.
- **Crypto & WASM:** Removed redundant `.to_vec()` frame copies in `mls.rs`, switched `sframe.rs` to stack `Zeroizing<[u8; 32]>` + borrowed exporter, switched `stream.rs` to `AeadInPlace`, stack-allocated AAD in `encrypted.rs`, and shrank `stentor_client_wasm_bg.wasm` from `982,748 B` → `721,771 B` (`-26.6%` raw, `-26.0%` gzip).
- **Web, `@stentor/ui` & PWA:** Added off-main-thread `storageWorker.ts` + `storageBridge.ts` (OPFS → IndexedDB → memory fallback) and `draftsRef` in `apps/reference-web`; wrapped leaf/row/shell components in `React.memo`, windowed `ChatTimeline.tsx` (120 initial, step 60) with stable delegated callbacks, trimmed redundant per-row `backdrop-filter`, and code-split `reference-web` (14 lazy chunks; initial JS `-13.3%` raw / `-9.8%` gzip, entry `-68.1%`) and `admin-web` (4 lazy chunks; entry `-93.3%`).

### Phase 0 — Foundations
- Initialized dual-licensed (`Apache-2.0 OR MIT`) lean 10-crate workspace layout (`docs/adr/0012-workspace-layout-and-msrv.md`).
- Added `AGENTS.md`, `CLAUDE.md`, ADRs `0001`, `0002`, `0012`, and `docs/threat-model.md` v0.
- Added `proto/stentor/v1/stentor.proto` contract v0 compiled via `protox` and `stentor-proto` crate.
- Added `stentor-core` (UUIDv7 IDs, injectable `Clock`/`RngSource`, `Redacted`, errors, TOML+env config).
- Added `stentor` facade library + binary CLI (`init`, `serve`, `doctor`) with `/healthz`, `/readyz`, `/metrics`.
- Added `stentor-testkit` in-process harness, `justfile`, `deny.toml`, and GitHub Actions CI workflow.

### Phase 1 — Accounts, devices, gateway
- Added `stentor-storage` repository traits with cross-backend CAS/locking contracts, SQLite WAL backend, `0001_init.sql` migration, and shared conformance suite.
- Added HTTP auth endpoints (`register`, `login` with Argon2id + TOTP, `devices/rotate`, `devices` list/revoke, `totp/setup`, `accounts/{username}`).
- Added WebSocket protobuf gateway (`/v1/ws`) with handshake deadline, heartbeats, bounded outbound queues, explicit backpressure metrics, graceful shutdown, and per-IP rate limiting.
- Added CLI subcommands `user add|list|disable`, `invite create`, `keys info|verify`, `migrate`, plus `fuzz/fuzz_targets/decode_envelope.rs`.

### Phase 2 — 1:1 messaging with opaque payloads
- Added mailbox retention classes (`application`, `handshake`, `ephemeral`), idempotency keys, monotonic sequence allocation, ack deletion, TTL purge, paginated sync, receipts, and ephemeral typing/presence relay.
- Added ADR-0004 (`LocalStore` sync/async + Dedicated Web Worker + OPFS `SyncAccessHandle` + W3C Web Locks).
- Added `stentor-crypto` `Cipher` trait and debug-only `NullCipher` (compile-time rejected in release builds).
- Added `stentor-client-core`, `stentor-client-wasm` (`wasm32-unknown-unknown`), `@stentor/web` v0, `apps/reference-web` PWA v0, and `stentor chat` CLI demo.
- Verified 10,000-message burst test with zero loss, zero duplicates, exact order (`36.53s`), and restart survival test.

### Phase 3 — E2EE and multi-device
- Added ADRs `0003` (MLS via `openmls 0.9.2`), `0013` (independent handshake retention + External Commit recovery), and `0014` (auth vs. E2EE identity separation).
- Added `stentor-crypto` modules: `mls.rs`, `identity.rs`, `padding.rs`, `keystore.rs`, `linking.rs` (zeroized secrets, `proptest` padding, tamper rejection, 2/3-member + removal + External Commit + conflict rollback tests).
- Added `stentor-storage` migration `0002_e2ee.sql`, `E2eeStore` trait, SQLite impl, and extended conformance suite.
- Added blind-server E2EE Delivery Service HTTP endpoints (`server/e2ee.rs`): KeyPackages (single-use + `last_resort`), device certificates, encrypted recovery backup, CAS group commits (`409 epoch_conflict`), commit sync (`truncated_gap`), and `GroupInfo`.
- Added `EncryptedLocalStore` and prioritized `DeviceLinkQueue` in `stentor-client-core`, plus `fuzz/fuzz_targets/mls_decrypt_and_pad.rs`.
- Passed 3×2 multi-device MLS + conflict + External Commit + auth-reset isolation + QR linking + blind-server DB/metrics scan test (`e2ee_phase3.rs`).

### Phase 4 — Groups
- Replaced ephemeral-only OpenMLS memory state with encrypted snapshot persistence (`MlsStateSnapshot`, `MlsClient::export_encrypted_state` / `from_encrypted_state`, `XChaCha20-Poly1305` with zeroized plaintext JSON buffers).
- Added `stentor-crypto::groups` with E2EE `GroupMetadata`, RBAC `GroupRole` / `GroupPermissions`, and `GROUP_RECEIPT_CAP = 64` (`should_emit_group_receipt`).
- Added out-of-band `RatchetTree` snapshot helpers (`create_group_with_options`, `export_ratchet_tree`, `join_from_welcome_with_tree` with constant-time SHA-256 pre-check + OpenMLS RFC 9420 tree-hash verification).
- Added `stentor-storage` migration `0003_groups.sql` (`ratchet_trees`, `group_invite_links`, `group_join_requests`), `GroupStore` trait, SQLite WAL implementation, and extended conformance tests.
- Added blind-server group DS endpoints (`server/groups.rs`): `PUT/GET /v1/groups/{group_id}/ratchet-tree` (`PUT` member-gated when non-empty), `POST /v1/groups/{group_id}/invites`, `POST /v1/groups/invites/{token}/join`, `GET /v1/groups/{group_id}/join-requests`, `POST /v1/groups/{group_id}/join-requests/{req_id}/approve`.
- Added per-group `GroupCommitLimiter` (`429 Too Many Requests`), `max_group_size` enforcement, and `HashSet` fan-out deduplication in `server/e2ee.rs`.
- Passed Phase 4 integration & 1,000-member benchmark suite (`groups_phase4.rs`) including compact Welcome sizing (`378` B vs `203,668` B tree), removed-member forward secrecy, concurrent commit CAS resolution, receipt cap `64`, and blind-server DB + `/metrics` scan.

### Phase 5 — Media & files
- Added `stentor-crypto::stream`: STREAM chunked AEAD (`XChaCha20-Poly1305`, 64 KiB default chunks, 24 B nonce `[prefix(15) || idx_be(8) || is_final(1)]`, 30 B AAD, 16 B empty-file final frame, rolling SHA-256 root hash, chunk-aligned `Range` mapping, constant-time root-hash verification).
- Added `stentor-client-core::media`: `MediaKind`, `MediaAttachment` (`forward_by_reference`), `TransferProgress`, `TransferControl`, `ResumableUploadState`, and `ResumableDownloader`.
- Added `BlobsConfig` in `stentor-core`, migration `0004_media.sql` (`blobs`, `blob_refs`), `BlobMetaStore` trait + SQLite WAL implementation (using `BEGIN IMMEDIATE` for concurrent forward/delete safety), and extended conformance tests.
- Added `stentor::server::media`: `BlobStore` trait, `DiskBlobStore` (2-level hex sharding, `.part` offset writes, atomic rename, configurable `fsync`), `BlobCapStore` (scoped opaque capability tokens), `run_blob_gc` (dry-run + live), and HTTP endpoints (`POST`, `HEAD`, `PATCH` with `409` offset resync, `finalize`, ranged `GET` `206`/`416`, `refs` add/delete, `cap`; no listing endpoint).
- Added Web ranged playback bridge (`sdks/web/src/media.ts`, `apps/reference-web/public/media-sw.js`, `apps/reference-web/src/mediaBridge.ts`).
- Passed `media_phase5.rs`: 2 GiB sparse kill/resume/range seek, HTTP resumable + tamper rejection (bit-flip, truncation, reorder, hash mismatch), concurrent forward/delete soak + GC leaving zero orphan files, and blind-server DB/disk/`/metrics` scan.

### Phase 6 — 1:1 Calls
- Recorded ADR-0005 (`str0m 0.26.0` + `sframe 2.1.1` for Phase 7; audited `hmac`/`sha1`/`md-5`/`crc32fast` already in `Cargo.lock` for Phase 6 STUN/TURN) and ADR-0016 (two-stage ringing, deterministic `(account_id, device_id)` glare tie-break, `TurnsMode` topology).
- Extended `CallSignal` in `proto/stentor/v1/stentor.proto` with `CallSignalKind kind = 4` and `bytes target_account = 5`.
- Added `CallsConfig` + `TurnsMode` and content-free `PushProvider` / `CallWakeNotifier` traits (`NoopPushProvider`) in `stentor-core`.
- Added shared 1:1 `CallStateMachine`, `resolve_glare`, and `InProcessCallWakeNotifier` in `stentor-client-core::calls`.
- Added embedded STUN/TURN UDP/TCP server (`server/turn.rs`), blind `CallRegistry` + WS `CallSignal` routing + `POST /v1/calls/turn-credentials` (`server/calls.rs`), and STUN/TURN checks in `stentor doctor`.
- Added browser `RTCPeerConnection` manager (`sdks/web/src/calls.ts`), 1:1 call UI in `apps/reference-web/src/App.tsx`, `calls_phase6.rs` integration tests, and Playwright two-browser fake-media E2E tests (`direct P2P` `1.1s` + live embedded `TURN-TCP relay` `934ms`).

### Optimization & Hardening (Post-Phase 7)
- Configured `[profile.release]` in `Cargo.toml` with `opt-level = 3`, `lto = "thin"`, `strip = "symbols"`, and `debug = false`.
- Tuned WebSocket gateway per-connection buffers (`ws_read_buffer_bytes` and `ws_write_buffer_bytes`, defaulting to `8 KiB`, with `max_write_buffer_size = write_buf + max_frame_bytes`) in `GatewayConfig` and `server/gateway.rs`.
- Applied SQLite WAL production PRAGMAs (`cache_size = -64000`, `mmap_size = 268435456`, keeping `synchronous = NORMAL` and `busy_timeout = 5000`) in `stentor-storage/src/sqlite.rs`.
- Changed `DiskBlobStore` to `sync_all()` on `finalize()` by default, adding an optional backward-compatible `fsync_per_chunk` config flag (default `false`) and `DiskBlobStore::with_fsync_per_chunk`.
- Hardened `server/turn.rs`: enforced RFC 8489 `FINGERPRINT` validation and strict STUN framing checks (`bad_fp_dropped=true`), added SSRF peer-IP blocking (loopback, unspecified, RFC 1918, link-local, multicast/broadcast, IPv6 ULA/link-local, IPv4-mapped IPv6) unless `turn_allow_private_peers = true` or `public_ip` is loopback, added configurable per-account/per-IP allocation caps (`64` default) and lock-free per-allocation bandwidth/PPS limits (`16 MiB/s`, `5,000 pps`).
- Added `*.log` and `*.tmp` to `.gitignore` and removed one dead `SystemTime::UNIX_EPOCH` statement in `server/media.rs`.

### Phase 7 — Group Calls & Screen Share (Single-Node SFU + SFrame E2EE)
- Recorded ADR-0015 (`docs/adr/0015-sframe-key-derivation-and-rtp-headers.md`) covering RFC 9605 SFrame key derivation from MLS exporter secrets, `epoch`/`epoch - 1` grace window, `FrameValidation` replay protection, RFC 9626 Frame Marking + AV1 DD headers, and the upstream `dimpl 0.9.0` `rcgen -> aws-lc-rs` caveat.
- Pinned `str0m = "=0.26.0"` (`rust-crypto`) and `sframe = "=2.1.1"` (`rust-crypto`, `wasm32-unknown-unknown` clean).
- Extended `proto/stentor/v1/stentor.proto` with `GroupCallJoin`, `GroupCallLeave`, `GroupCallSignal`, `TrackPublish`, `SubscriptionUpdate`, `RoomRoster`, and `MemberEvicted`.
- Added `SfuConfig` and `MediaEngine` trait in `stentor-core`, `MlsClient::export_secret` in `stentor-crypto`, and `MailboxStore::remove_conversation_member` in `stentor-storage`.
- Added `stentor-crypto::sframe` (`SframeSession`, `EpochSecretExporter`, zeroization, grace window, replay protection), `stentor-client-core::group_calls` (`GroupCallStateMachine`), and `stentor-client-wasm::SframeContext`.
- Added `stentor::server::sfu` (`Rfc9626FrameMarkingSerializer`, `Str0mMediaEngine` opaque forwarding, `SfuRoomManager` with MLS membership admission, simulcast layer switching, PLI cooldown, `last-N` + active speaker, screen-share priority, NACK cache, instant eviction to both evicted & remaining peers, content-free metrics), wired into `gateway.rs` and `e2ee.rs`.
- Added `GroupCallClient` (`sdks/web/src/group_calls.ts`), Group Call + Screen Share view in `apps/reference-web/src/App.tsx`, `sfu_phase7.rs` integration + blind-server test (`0.94s`, `0` leaks), `phase7_benchmark.rs` 25-peer release benchmark (`33,241.4 pps` / `61.53 Mbps` / `0.00%` loss / `p99 0.0551 ms` / `2.0%` CPU / `39.86 MB` RSS), and 3-browser Playwright E2E (`1 passed`, `1.8s`).

### Phase 8 — Rich Messaging, `@stentor/ui` Kit & Reference PWA
- Extended `Ephemeral` in `proto/stentor/v1/stentor.proto` with optional `last_seen_ms = 7` for privacy-controlled last-seen presence (all rich messaging payloads stay E2EE inside `SendRequest.ciphertext`).
- Added `stentor-client-core::{rich_messaging, search, profile, history_sync}`: causal conflict engine (§6.5 LWW reactions, sender-only 15m edits, `delete_for_me` & signed `delete_for_everyone` tombstone override, poll vote deduplication, disappearing TTL, view-once state machine, `GROUP_RECEIPT_CAP = 64`, `MediaRefCountLedger`, LWW account-data sync, broadcasts, 24h stories, safe markdown AST parser, SSRF URL validator), client-only inverted full-text search index, encrypted profile/privacy/block/report hooks, and resumable SHA-256 history sync.
- Exposed rich messaging/search/profile WASM bindings in `stentor-client-wasm`, built `wasm-pack --target web` bundle into `sdks/web/pkg/`, and added `sdks/web/src/rich_messaging.ts`, `sdks/web/src/wasm.ts`, and live WS group-call signaling bridge in `sdks/web/src/group_calls.ts`.
- Built `@stentor/ui` (`ui/`) following the **Quiet Craft / Precision Messenger** spec (`docs/design/phase-8-ui-spec.md`): semantic `--st-*` dark/light tokens, accessible keyboard-first components, safe React AST markdown renderer (fixed recursive `/g` RegExp `lastIndex` bug caught in Playwright QA), encrypted media viewer, and 1:1/SFU call overlays.
- Upgraded `apps/reference-web` to an installable daily-driver PWA (`manifest.webmanifest`, flat SVG icons, `offline.html`, SW keeping `/__stentor_media__/` Range bridge intact + content-free push wake listener) and added `crates/stentor/src/server/static_ui.rs` serving `dist/` with `application/wasm` and SPA fallback.
- Added feature docs (`docs/features/rich-messaging.md`, `docs/features/ui-kit.md`), Playwright E2E + anti-slop DOM audit (`apps/reference-web/tests/pwa_phase8.spec.ts`), and `docs/reports/phase-8.md`.

### Post-Phase-8 — `@stentor/ui` 7-Theme Liquid Glass Kit & Docs (`8854ccd`..`98aabe7`)
- Rebuilt `@stentor/ui` (`ui/`) into a 2027 Spatial Messenger UI Kit (`docs/design/DESIGN.md`) and thinned `apps/reference-web` to a shell strictly composed from `@stentor/ui`; zero Rust backend, crypto, `proto/`, or `@stentor/web` protocol files modified.
- Unified Desktop `WorkspaceRail` (`76px` labeled rail) and `MobileBottomNav` to a single 4-tab layout (**Chats**, **Calls**, **Broadcast**, **Settings**) with auto-dismissing `Tooltip`s and zero debug chrome.
- Added brandable split-pane `AuthGate` (password show/hide, strength meter, invite toggle, Phone/Email/Passkey secondary flows, `allowServerOverride = false` hiding internal URLs), `BroadcastHub`, `NewChatModal`, and 2-column `SettingsView` (embedding `<EncryptedVaultView embedded />` and `<DeviceManager />`).
- Added true frosted Liquid Glass (`ui/src/glass.css`) with specular rims and solid fallbacks under `[data-reduce-glass="true"]` and `prefers-reduced-transparency: reduce`.
- Replaced binary dark/light mode with **7 refined, eye-comfortable Liquid Glass color themes** (`ui/src/themes.ts`, `ui/src/tokens.css`): `midnight-emerald` *(default)*, `blood-moon`, `cyber-abyss`, `toxic-fallout`, `abyssal-teal`, `velvet-plum`, and `daylight-mint`, plus `IconPalette` / `cycleTheme` and `Cmd+K` theme commands.
- Removed `docs/features/ui-gallery.md` and consolidated into `docs/features/ui-kit.md` with **17** Desktop (`1440×900`) and Mobile (`390×844`) PNGs in `docs/features/assets/ui-kit/`, rebranding instructions, and custom-UI build guide on `@stentor/web`.

### Phase 9 — Content-Free Push Notifications, Mobile UniFFI SDKs & Tauri v2 Desktop App
- Extended `proto/stentor/v1/stentor.proto` with `PushUnregister`, `PushRegisterAck`, `PushWakeKind`, `PushWakeSignal`, and `PushRegister.app_id`.
- Added `PushConfig` (off by default, redacted secrets, coalescing window, SSRF flag) and `PushPayload::to_content_free_wake_json` / `validate_content_free` in `stentor-core`, plus SQLite `0005_push.sql`, PostgreSQL DDL `migrations/postgres/0005_push.sql`, `PushRegistrationRecord`, and `PushStore` trait + SQLite implementation in `stentor-storage`.
- Added `stentor::server::{push, push_providers}`: SSRF-hardened HTTP/1.1 POST client (`hyper` + `tokio-rustls` + `webpki-roots`, pinned DNS via `turn::is_forbidden_peer_ip`), Web Push (RFC 8030/8292 ES256 VAPID), UnifiedPush, optional FCM HTTP v1 & APNs (off by default), per-device `MessageWake` coalescing (`CallRing`/`CallCancel` bypass), automatic `404`/`410` invalid-token pruning, Prometheus metrics (`stentor_push_sent_total`, `stentor_push_failed_total`, `stentor_push_coalesced_total`), `POST/DELETE /v1/push/tokens`, offline wake dispatch in `messaging.rs`, and `apps/reference-web/public/media-sw.js` wake sanitization + `pushsubscriptionchange`.
- Added `crates/stentor-testkit/tests/push_phase9.rs` (4 integration tests verifying auth, SSRF, all 4 providers, ES256 VAPID signatures, burst coalescing, `410`/`404` cleanup, and blind-server `0` leaks).
- Implemented `crates/stentor-client-ffi` (`uniffi 0.33.0`, 0 handwritten `unsafe`) covering identity/safety numbers, MLS 1:1 & group E2EE + state snapshots + SFrame exporter secrets, rich messaging, local search, STREAM media chunking, call FSM/glare, and background push-wake validation/decryption (`8` round-trip tests); generated real Kotlin bindings (`sdks/android/`) and Swift bindings (`sdks/ios/`) with platform integration helpers and READMEs.
- Built standalone Tauri v2 desktop app (`apps/desktop/src-tauri`, `tauri 2.13.1`, `#![forbid(unsafe_code)]`) wrapping `apps/reference-web/dist` with system tray hide-to-tray, single-instance lock, window bounds persistence, decrypted-only native OS notifications, `SecretStore` adapter hook with `ZeroizeOnDrop`, tight CSP, disabled updater, valid PNG/ICO icons, and 19 smoke/unit tests.

### Phase 11 — Extensibility & Ecosystem
- Unified audit hash-chain across `admin.rs`, `privacy.rs`, `account_lifecycle.rs`, and `plugins.rs` onto `privacy::hash_audit_record` / `privacy::append_audit_event` (renaming `push_tokens_deleted` in admin audit `detail_json` to `push_registrations_deleted`).
- Extended `proto/stentor/v1/stentor.proto` with additive `PluginEventKind`, `PluginEventMetadata`, `CommunityRole`, `ChannelInfo`, `ChannelPost`, `CommunityInfo`, and `CallLinkInfo` (`buf lint proto` exit `0`).
- Added `stentor-core::plugins` metadata-only contracts (`PluginEvent`, `PluginHook`, `NoopPlugin`, `WebhookDeliveryStatus`, `WebhookDeadLetter`) and `PluginsConfig` / `WebhookEndpointConfig` (redacted secrets, off by default).
- Added `stentor::server::{plugins,webhooks}`: metadata-only `PluginRegistry` + SSRF-hardened `WebhookDispatcher` (`hyper` + `tokio-rustls` + `webpki-roots`, pinned DNS, RFC 6598 CGNAT + `is_forbidden_peer_ip`, redirect rejection, HMAC-SHA256 signing + constant-time verification, exponential backoff retries, bounded dead-letter ring buffer, Prometheus metrics) and `stentor-testkit/tests/plugins_phase11.rs` (`5/5` passed).
- Added Channels (broadcast), Communities (RBAC roles), and Shareable Call Links (SHA-256 token hashing, guest join policy, expiry/revocation) across `stentor-client-core`, `stentor-client-wasm`, `@stentor/web`, and `@stentor/ui` (`ChannelsHub`, `CommunitiesHub`, `CallLinksPanel`, expanded 5-tab rail/mobile nav).
- Added `ui/src/i18n/` (`I18nProvider`, `useI18n`, `MESSAGES_EN`, `MESSAGES_AR` RTL mirroring with logical CSS properties) and passed WCAG 2.2 AA contrast verification (`63/63` pairs `≥ 4.5:1` across all 7 themes).
- Completed Nano Banana visual-UI loop with 7 verified Desktop/Mobile/RTL PNGs in `docs/features/assets/ui-kit/`, updated `docs/features/ui-kit.md` and `docs/design/DESIGN.md`, and added `docs/features/{plugins-webhooks,channels-communities}.md`.
- Added `docs/book/` (`mdBook` docs site, 14 chapters, `56/56` links verified) and `packages/create-stentor-app/` (zero-dep CLI + `ui-kit` & `headless` templates + passing smoke test).

### Phase 12 — Hardening, Fuzzing, Audit Prep, CI/SBOM & 1.0-rc Readiness
- Expanded `fuzz/` to 4 `cargo-fuzz` targets (`decode_envelope`, `mls_decrypt_and_pad`, `media_sframe_rtp`, `ssrf_urls`) with `fuzz/README.md`, added deterministic Windows-runnable `stentor-testkit/tests/fuzz_corpus_phase12.rs` (`4/4` passed), and added Linux chaos/soak harnesses under `scripts/soak/` (`tc_netem_chaos.sh`, `soak_50k_rolling_restart.sh`, `pg_listen_notify_stress.sh`).
- Completed internal security hardening audit across `crates/` with 7 targeted fixes (redacted `Debug` on auth/TURN/linking/account/abuse-report structs, zeroized TOTP setup buffer & VAPID private scalar, added RFC 6598 CGNAT `100.64.0.0/10` blocking to `turn::is_forbidden_peer_ip`) and added `stentor-testkit/tests/security_hardening_phase12.rs` (`5/5` passed).
- Updated `docs/threat-model.md` (Phases 0–11, 15 attack surfaces) and `SECURITY.md`, and created `docs/security/audit-scope.md` for external cryptographic audit & pentest scoping.
- Froze `1.0-rc` API/wire/CLI/config contracts in `docs/api-stability.md`, documented release steps in `docs/ops/release-process.md`, added zero-dep CycloneDX 1.5 SBOM generator `scripts/generate-sbom.mjs` (`732` components), and upgraded/added `.github/workflows/{ci,release,fuzz-soak}.yml`.
- Updated `apps/reference-web/tests/pwa_phase8.spec.ts` assertions from 4 → 5 nav tabs and verified Playwright (`pwa_phase8.spec.ts` + `phase11_ui.spec.ts`, `4/4` passed against live `stentor.exe`).
- Added `docs/features/push-notifications.md`, `docs/features/mobile-desktop.md`, and `docs/reports/phase-9.md`.

### Phase 10 — Scale, Operations & Privacy Hardening
- Extended `proto/stentor/v1/stentor.proto` with additive `SealedSenderEnvelope` and `FrankingMetadata` messages (preserving `SendRequest` compatibility).
- Extended `StorageConfig` and `BlobsConfig` (S3, WAL checkpoint interval, `LISTEN/NOTIFY`), and added `AdminConfig`, `PrivacyConfig`, and `BackupConfig` (redacted secrets) in `stentor-core`.
- Implemented full PostgreSQL `stentor-storage` backend (`postgres.rs`, `migrations/postgres/0001..0006.sql`), `AuditStore` + `migrations/0006_audit.sql`, periodic SQLite `PRAGMA wal_checkpoint(PASSIVE)`, and `PostgresBus` (`LISTEN/NOTIFY`) in `server/bus_postgres.rs`. Verified live against **PostgreSQL 19.0** (`stentor-storage` **4/4**, `postgres_phase10` **2/2**).
- Added optional SigV4 `S3ProtocolBlobStore` (`server/s3_blob.rs`), Argon2id + STREAM encrypted backup/restore (`server/backup.rs` + `stentor backup` / `restore` / `backup-verify` CLI with WAL checkpointing), self-service `GET /v1/account/export` & `DELETE /v1/account` (`server/account_lifecycle.rs`), and sealed-sender, opt-in HMAC-SHA256 message franking & SHA-256 hash-chained `audit_log` (`server/privacy.rs`).
- Added RBAC `/v1/admin/*` API (`server/admin.rs`), React/Vite Admin Web Console (`apps/admin-web/`), and production ops packaging under `deploy/` (hardened multi-stage `Dockerfile`, `docker-compose.yml`, `Caddyfile`, `prometheus.yml`, `systemd/stentor.service`, Helm v3 chart, 3 Grafana dashboards, and Prometheus `alerts.yml`).
- Added `docs/ops/deployment.md`, `docs/ops/postgres-s3-backup.md`, `docs/features/admin-privacy.md`, and `docs/reports/phase-10.md`.
