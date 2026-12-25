# Security Policy

> **Status notice:** Stentor is currently **1.0-rc / pre-1.0** and has **not** undergone an external third-party cryptographic audit or penetration test. Treat it as **audit-ready pending third-party review** — do not deploy it for high-stakes, life-safety, or regulated production use until external audit findings are published and resolved.

## Supported versions

| Version | Supported | Notes |
| --- | --- | --- |
| `main` (1.0-rc pre-release) | Yes | Active hardening and audit preparation |
| Older commits / tags | No | Upgrade to the latest `main` / release candidate |

## Reporting a vulnerability

Please do **not** open public GitHub issues, discussions, or pull requests for suspected security vulnerabilities.

Use coordinated private disclosure via the repository Security Advisory channel (or the private maintainer security contact configured when publishing a public fork/instance). Please include:

- Affected commit/version and deployment shape (`solo` SQLite vs. scale-out PostgreSQL + S3, embedded SFU/TURN vs. external)
- Clear reproduction steps or a minimal proof of concept
- Impact assessment (confidentiality, integrity, availability, metadata exposure, or blind-server violation)
- Whether any non-default features or adapters are enabled (e.g., `franking_enabled`, `sealed_sender_enabled`, `plugins`, FCM/APNs, S3)

We aim to acknowledge reports within 72 hours, provide triage status updates as fixes are prepared, and coordinate disclosure once a patch and regression test are available.

## Core security invariants

1. **Blind server:** Message plaintext, attachment plaintext, private E2EE keys, and recovery secrets must never be stored, logged, metered, or forwarded to webhooks/plugins on the server.
2. **Auth vs. E2EE identity separation (ADR-0014):** Login passwords (Argon2id), TOTP secrets, and opaque device bearer tokens authenticate API/WS sessions only; they are cryptographically separate from Ed25519 root E2EE identity keys and per-device MLS leaf signing keys.
3. **No custom cryptographic primitives:** Only audited workspace crates listed in `Cargo.toml` are used (`openmls`, `ed25519-dalek`, `x25519-dalek`, `chacha20poly1305`, `hkdf`, `hmac`, `sha2`, `argon2`, `sframe`, `p256`, `subtle`, `zeroize`).
4. **Memory safety & FFI boundary:** `#![forbid(unsafe_code)]` is enforced across all workspace crates except `stentor-client-ffi` (which allows `unsafe_code` solely for UniFFI `extern "C"` proc-macro scaffolding; handwritten code in `stentor-client-ffi` contains zero `unsafe` blocks).
5. **No unencrypted release builds:** Feature `insecure-test-cipher` fails to compile whenever `not(debug_assertions)` is set (release builds).
6. **Constant-time secret verification:** Bearer token digests, admin/operator tokens, TURN `MESSAGE-INTEGRITY` / nonces, webhook `HMAC-SHA256` signatures, message franking commitments/tags, backup archive checksums, safety numbers, and audit chain hashes are compared with `subtle::ConstantTimeEq`.
7. **SSRF-hardened outbound fetchers:** S3 blob storage, push providers, TURN peer validation, and webhook dispatchers validate URLs, resolve DNS once, reject private/loopback/link-local/RFC 6598 CGNAT (`100.64.0.0/10`)/unspecified/multicast/mapped-IPv6 targets by default, pin the resolved `SocketAddr`, and refuse redirects.
8. **Zero plaintext or secret `Debug` leaks:** Secret-bearing configuration, auth, TURN, QR pairing, storage, and abuse-report structs implement redacted `Debug` output; transient key material is cleared via `zeroize`.
9. **Self-hosted by default:** Third-party push providers (FCM, APNs) and S3-compatible blob adapters are optional, off by default, and sit behind traits.

## Self-hoster hardening checklist

- Terminate **TLS 1.2/1.3** (HTTPS/WSS) and configure **TURNS** (`port_5349`, `dedicated_ip_443`, or `external_sni_mux`) with valid certificates; avoid exposing plaintext WS/HTTP outside localhost or a trusted reverse proxy.
- Load all secrets from environment variables (`STENTOR__*`) or protected secret files — never commit them to TOML files in version control:
  - `STENTOR__CALLS__TURN_SHARED_SECRET`
  - `STENTOR__ADMIN__ADMIN_TOKEN_HASH` / `STENTOR__ADMIN__ADMIN_OPERATOR_TOKEN_HASH` (store SHA-256 hex digests, not raw tokens)
  - `STENTOR__BLOBS__S3_ACCESS_KEY` / `STENTOR__BLOBS__S3_SECRET_KEY`
  - `STENTOR__PUSH__PUSH_VAPID_PRIVATE_KEY` / `STENTOR__PUSH__PUSH_FCM_BEARER_TOKEN` / `STENTOR__PUSH__PUSH_APNS_PRIVATE_KEY_PEM`
  - `STENTOR__PRIVACY__FRANKING_KEY_HEX`
  - Webhook HMAC signing secrets in `plugins.webhooks[].secret`
- Keep `auth.registration = "invite-only"` or `"closed"` unless public sign-up is explicitly intended.
- Keep `allow_private_endpoints = false` for `blobs`, `push`, and `plugins`, and keep `calls.turn_allow_private_peers = false` in production networks.
- Keep `admin.admin_enabled = false` unless needed; when enabled, bind/proxy `/v1/admin/*` behind network ACLs or VPN and issue separate read/invite `operator` vs. full `admin` tokens.
- Keep `privacy.franking_enabled = false` unless your moderation policy specifically requires cryptographic abuse reporting (see trade-offs in [`docs/threat-model.md`](docs/threat-model.md)).
- Do not expose `/metrics` publicly without network restriction or reverse-proxy auth.
- Run `stentor doctor`, encrypt backups with a high-entropy passphrase via `stentor backup`, and test restores periodically with `stentor backup-verify`.
- Build release binaries with default features (never enable `insecure-test-cipher`) and verify checksums/SBOMs before deploying.

## Audit scope

For independent security researchers and auditors, see [`docs/security/audit-scope.md`](docs/security/audit-scope.md) and [`docs/threat-model.md`](docs/threat-model.md).
