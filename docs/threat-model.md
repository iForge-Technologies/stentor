# Stentor Threat Model (Phases 0–11)

- **Status:** Living document — updated for Phase 12 internal hardening (`1.0-rc` / audit-ready pending third-party review)
- **Last updated:** 2026-12-25
- **Notice:** Stentor has **not** undergone an external cryptographic audit or penetration test. This document describes implemented defenses, explicit assumptions, and known open risks.

---

## 1. Assets to protect

| # | Asset | Security property | Primary location |
| --- | --- | --- | --- |
| 1 | Message, reaction, edit, story & media plaintext | Confidentiality, integrity, forward secrecy, PCS | Client devices only (never server) |
| 2 | Group & 1:1 call audio/video/screen-share frames | Confidentiality, integrity, replay resistance | Client devices only (DTLS-SRTP + SFrame) |
| 3 | Root E2EE account identity keys & recovery backups | Confidentiality, integrity, authenticity | Client devices / user-held recovery archive |
| 4 | Per-device MLS leaf signing keys & epoch secrets | Confidentiality, integrity, forward secrecy | Encrypted client local store (`KeyStoreCipher`) |
| 5 | Login passwords (Argon2id), TOTP secrets, opaque bearer tokens, admin/operator tokens | Confidentiality, integrity | Server DB holds hashes (tokens/passwords) or TOTP secret; raw secrets redacted in `Debug` |
| 6 | Server infrastructure secrets (TURN HMAC secret, S3 creds, VAPID/APNs/FCM keys, franking key, webhook HMAC secrets) | Confidentiality | Env/files only; `Zeroizing` / `ZeroizeOnDrop`; redacted `Debug` |
| 7 | Operational audit log integrity | Tamper-evidence, completeness (metadata-only) | DB hash-chained `audit_log` table |
| 8 | Social graph & communication metadata | Minimization (best-effort) | Server DB, WS routing, push endpoints |
| 9 | Availability & resource bounds | Bounded memory, CPU, disk, ports, queues | Gateway, TURN, SFU, DB, blob store |

---

## 2. Adversaries

| Adversary | Capabilities | Out of scope (v1) |
| --- | --- | --- |
| Passive/active network eavesdropper (MITM) | Sniff, modify, drop, reorder, or replay TLS/WS/TURN/DTLS/RTP traffic | Breaking modern TLS 1.3 / AEAD / Curve25519; post-quantum attacks |
| Malicious or compromised client | Forged/oversized protobuf frames, invalid MLS commits, replay, spam, unauthorized group/call ops, malicious media range requests, SSRF URL injection | Compromised local OS / hardware key extraction |
| Curious or compromised server operator | Full read access to DB (SQLite/PostgreSQL), blob store (disk/S3), logs, Prometheus metrics, memory snapshots of server processes | Actively replacing client binaries/WASM served to users |
| Malicious federated/external push, S3, or webhook peer | Slowloris, huge HTTP responses, HTTP redirects to internal IPs (`169.254.169.254`), DNS rebinding | Compromise of Apple/Google push infrastructure itself |
| Anonymous Internet abuser | Registration floods, WS connection exhaustion, TURN relay amplification/abuse, unauthenticated API probing | Volumetric L3/L4 DDoS |
| Disgruntled or compromised operator token holder | Attempt to delete/suspend users or inspect plaintext using limited RBAC role | Compromised full-admin host root |

---

## 3. Trust boundaries

```mermaid
flowchart LR
    subgraph Client["Trusted Client Endpoint"]
        UI["PWA / Tauri Desktop / Mobile"]
        Crypto["stentor-crypto / WASM / UniFFI"]
        LocalDB["OPFS-SAHPool / SQLite (encrypted)"]
        UI <--> Crypto
        Crypto <--> LocalDB
    end

    subgraph Edge["Untrusted Network"]
        TLS["HTTPS / WSS / TURNS / DTLS-SRTP"]
    end

    subgraph Server["Blind Self-Hosted Server"]
        GW["HTTP/WS Gateway + Auth + Admin"]
        DS["MLS Delivery Service + Groups"]
        Media["Blob Store / S3 Adapter"]
        RTC["Embedded STUN/TURN + SFU"]
        Jobs["Push / Plugins / Webhooks"]
        DB["SQLite WAL or PostgreSQL"]
        GW <--> DB
        DS <--> DB
        Media <--> DB
        Jobs <--> DB
    end

    subgraph External["Optional External Targets (Off by Default)"]
        S3["Self-hosted S3 (Garage/MinIO)"]
        Push["Web Push / UnifiedPush / FCM / APNs"]
        Hook["Webhook Receivers"]
    end

    Client <--> TLS <--> Server
    Media -. "ciphertext only, SSRF-guarded" .-> S3
    Jobs -. "content-free wake, SSRF-guarded" .-> Push
    Jobs -. "metadata only + HMAC-SHA256, SSRF-guarded" .-> Hook
```

---

## 4. Attack surfaces & implemented controls (Phases 0–11)

| Surface | Key threats | Implemented mitigations | Primary files / ADRs |
| --- | --- | --- | --- |
| **WS Gateway & Framing** | OOM/CPU exhaustion, malformed protobuf, slowloris, connection floods | `max_frame_bytes`, bounded outbound queues (`max_outbound_window`), `max_connections`, per-IP `governor` rate limiting, heartbeats & idle timeouts, `#![forbid(unsafe_code)]`, fuzz target `decode_envelope` | `gateway.rs`, `ratelimit.rs`, `stentor-proto` |
| **Auth vs. E2EE Identity Separation** | Password reuse exposing E2EE keys; DB dump leaking tokens; timing attacks | Argon2id password hashing; SHA-256 domain-separated opaque device tokens (`stentor:token:v1:`) verified via `subtle::ConstantTimeEq`; TOTP support with redacted `Debug` & zeroized setup bytes; independent Ed25519 root account identity + signed `DeviceCertificate` + safety numbers + Argon2id-sealed recovery backup | `auth.rs`, `token.rs`, `password.rs`, `identity.rs`, **ADR-0014** |
| **MLS E2EE & Groups** | Epoch fork/race, missed commits after long offline period, unauthorized group edits, length leakage, unencrypted release builds | OpenMLS (`0.9.2`, RustCrypto) with `last_resort` KeyPackage fallback; independent 180-day handshake retention; server CAS epoch conflict check (`commit_group_epoch`); External Commit + `RatchetTree` snapshots; bucket payload padding; `insecure-test-cipher` compile error when `not(debug_assertions)`; fuzz target `mls_decrypt_and_pad` | `mls.rs`, `mls_storage.rs`, `e2ee.rs`, `groups.rs`, `padding.rs`, **ADR-0003**, **ADR-0013** |
| **Local Client Storage & Browser Concurrency** | Multi-tab OPFS corruption, plaintext MLS/key material at rest | Dedicated Web Worker + OPFS `SyncAccessHandle` + W3C Web Locks; `KeyStoreCipher` (`XChaCha20-Poly1305`) for encrypted MLS state snapshots; zeroized `StorageKey` | `keystore.rs`, `stentor-client-wasm`, `store.rs`, **ADR-0004** |
| **STREAM Media & Range Playback** | Chunk reordering, truncation, extension tampering, path traversal, quota exhaustion, SSRF to S3 | `XChaCha20-Poly1305` chunked STREAM AEAD with chunk-index + `is_final` nonce/AAD binding and empty final frame on 0-byte plaintexts; O(1) authenticated range mapping; strict 32-char lowercase hex blob IDs; short-lived SHA-256-hashed capability tokens; per-account quotas; ciphertext-only S3 SigV4 adapter with SSRF DNS pinning & `Zeroizing` credentials | `stream.rs`, `media.rs`, `s3_blob.rs` |
| **1:1 Calls, STUN/TURN & Glare** | Open relay / SSRF to internal networks, credential forgery, call glare races | Ephemeral `draft-uberti-behave-turn-rest-00` HMAC-SHA1 credentials (constant-time `MESSAGE-INTEGRITY` & nonce checks, zeroized key/password, redacted `Debug`); global/per-account/per-IP allocation caps; bandwidth & PPS limits; `is_forbidden_peer_ip` blocking loopback/private/link-local/RFC 6598 CGNAT (`100.64.0.0/10`)/mapped-IPv6 peers by default; deterministic call glare resolution; TURNS topology options | `turn.rs`, `calls.rs`, `call_links.rs`, **ADR-0016** |
| **SFU & SFrame Group Calls** | Server inspecting media, epoch-transition drops, replay attacks, key lingering | Sans-I/O `str0m` SFU forwards opaque encrypted RTP payloads using only cleartext header extensions (RFC 9626 Frame Marking, draft-07, AV1 DD, RFC 6464 Audio Level); RFC 9605 `sframe` (`2.1.1`) keys derived from MLS-Exporter (`"SFrame 1.0 MLS"`); strict 2-epoch grace window (`epoch`, `epoch - 1`); sliding-window replay protection (`screen -> decrypt -> record`); zeroized retired keys | `sfu.rs`, `sframe.rs`, `group_calls.rs`, **ADR-0005**, **ADR-0015** |
| **Content-Free Push** | Plaintext/sender leakage to Apple/Google/distributors; SSRF via user-supplied push endpoints | Strictly content-free opaque wake payloads (never body, sender, or group names); optional FCM/APNs adapters off by default behind `PushProvider` trait; `Zeroizing` tokens & VAPID private key bytes; SSRF-hardened `HttpPushClient` (DNS-once validation, IP pinning, no redirects, bounded response size); per-device coalescing | `push.rs`, `push_providers/*`, `stentor-core/src/push.rs` |
| **Plugins & Webhooks** | Plaintext exfiltration, SSRF/DNS rebinding, forged webhook callbacks, unbounded retry queues | `PluginEvent::validate_metadata_only` enforced before serialization/dispatch; off by default; SSRF validation reusing `is_forbidden_peer_ip` + RFC 6598 CGNAT (`100.64.0.0/10`); single-resolution IP pinning; redirect rejection; `HMAC-SHA256` signing over `{timestamp}.{event_id}.{body}` with constant-time verification; bounded dead-letter ring buffer; redacted `WebhookEndpointConfig` `Debug` | `plugins.rs`, `webhooks.rs`, `stentor-core/src/plugins.rs` |
| **Sealed Sender & Message Franking** | Server correlating sender on delivery; forged abuse reports; secret leakage in audit JSON | Opt-in `sealed_sender_enabled` strips `sender_device` (and optionally `sender_account`) from `Deliver` frames and formats routing logs as `[sealed]`; opt-in `franking_enabled` uses hiding SHA-256 commitment + server `HMAC-SHA256` tag (`FrankingKey` zeroized/redacted) verified in constant time without short-circuiting; `validate_audit_detail_json` rejects secret-looking keys | `privacy.rs`, `profile.rs` |
| **Unified Audit Hash-Chain** | Silent DB tampering, entry deletion/reordering | Single canonical `compute_audit_entry_hash` / `hash_audit_record` across `privacy`, `admin`, `account_lifecycle`, `plugins`, and `webhooks`; SHA-256 chain starting at `"genesis"`; `verify_audit_chain` / `verify_audit_chain_newest_first` compare `prev_hash` and `entry_hash` with `ConstantTimeEq`; pipe-delimiter rejection | `privacy.rs`, `admin.rs`, `account_lifecycle.rs` |
| **Admin RBAC & Lifecycle** | Unauthorized admin ops, secret leakage in admin responses, GDPR deletion leftovers | Off by default (`admin_enabled = false`); separate SHA-256-hashed `admin` and `operator` tokens verified without short-circuiting via `ConstantTimeEq`; `AdminUserSummary` omits `password_hash`/`totp_secret`; account deletion cascades DB rows and removes unreferenced blobs; explicit `X-Stentor-Confirm-Delete: DELETE` confirmation | `admin.rs`, `account_lifecycle.rs` |
| **Encrypted Backups** | Unencrypted backups, archive tampering, zip-slip path traversal | Zero external tar/zip crate; Argon2id KDF + `XChaCha20-Poly1305` STREAM AEAD + outer SHA-256 constant-time checksum; strict relative path validation (`UnsafePath`); refuses overwrite by default; zeroized derived keys | `backup.rs` |
| **Desktop (Tauri v2)** | XSS / remote script execution, unauthorized auto-updates | `withGlobalTauri: false`; strict CSP (`default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'`); auto-updater disabled (`active: false`, empty `pubkey`/`endpoints`) | `apps/desktop/src-tauri/tauri.conf.json` |
| **Mobile FFI (UniFFI)** | Memory unsafety across Kotlin/Swift boundary | `stentor-client-ffi` is the sole crate allowing `unsafe_code` (strictly for UniFFI proc-macro scaffolding); handwritten code contains zero `unsafe` blocks; explicit error mapping (`StentorFfiError`); `zeroize` on key parameters | `crates/stentor-client-ffi/src/*.rs` |

---

## 5. Honest open risks & pre-1.0.0 limitations

1. **No external security audit yet:** All reviews to date (including Phase 12) are internal. Independent cryptographic and penetration testing (see [`docs/security/audit-scope.md`](security/audit-scope.md)) is required before calling Stentor audited or suitable for high-stakes use.
2. **Key Transparency is post-1.0:** Clients verify identity via TOFU pinning and out-of-band 60-digit safety numbers / QR codes. Automated auditable Key Transparency (e.g., CONIKS/SEEMless) is not yet implemented.
3. **Transitive DTLS stack (`dimpl 0.9.0`):** `str0m` brings in `dimpl 0.9.0` in `Cargo.lock`; long-term roadmap monitors upstream migration / alignment with `rcgen` / `aws-lc-rs` and tracks advisories continuously via `cargo-deny` / `cargo-audit`.
4. **Push vendor metadata & OS constraints:** iOS background wake without Apple APNs and Android background wake without Google FCM (when UnifiedPush is unavailable) are platform-restricted. Even with content-free payloads, APNs/FCM/Web Push operators still observe device token, IP/timestamp, and wake frequency.
5. **Message franking inherent tensions (opt-in, off by default):**
   - *Deniability:* A valid server-signed franking tag proves a commitment transited the server at `server_ts_ms`.
   - *Disappearing / view-once messages:* A recipient can retain a franked plaintext and opening nonce beyond local expiry.
   - *Sealed sender:* Attributing a franked abuse report conflicts with sender-identity stripping.
6. **Sealed sender metadata bounds:** Stripping `sender_device` / `sender_account` at the envelope layer does not hide IP addresses, WebSocket connection timing, packet sizes beyond bucket padding, or database recipient mailboxes from a network or global passive adversary.
7. **Tauri Desktop CSP `style-src 'unsafe-inline'` & `connect-src`:** `tauri.conf.json` currently permits `'unsafe-inline'` for styles and broad `http:` / `https:` / `ws:` / `wss:` for self-hosted server connections. Tightening `style-src` with hashes/nonces is recommended post-1.0.
8. **Single-node SFU & in-memory state:** SFU rooms, TURN allocations, blob capability tokens (`StoredBlobCap`), and webhook dead-letter ring buffers live in process memory; process restarts drop active calls/capabilities and rely on clients reconnecting/re-minting.
9. **In-code `Debug` residual items:** `FfiSframeExporterSecret` (`stentor-client-ffi/src/mls.rs`) is a `uniffi::Record` that still derives `Debug` over raw 32-byte exporter secret bytes; callers should avoid debug-formatting it and zeroize after deriving frame keys.
