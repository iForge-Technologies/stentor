# Security, Threat Model & ADRs

## The Blind-Server Invariant

Stentor is engineered so the server never needs plaintext:

- **Messages & rich payloads** (replies, reactions, edits, deletes, polls, stories, profile updates) are encrypted end-to-end with MLS (RFC 9420) inside `SendRequest.ciphertext`.
- **Media blobs** are encrypted client-side with STREAM chunked AEAD (`XChaCha20-Poly1305`) before upload.
- **Group calls** forward opaque SFrame-encrypted frames (RFC 9605) through the Rust SFU.
- **Push notifications** emit strictly content-free wake signals (`message_wake`, `call_ring`, `call_cancel`).
- **Plugins & webhooks** receive strictly metadata-only events — forbidden plaintext and secret keys are rejected before dispatch.
- **Search** runs exclusively inside a client-side encrypted inverted index.

Automated blind-server tests scan SQLite/PostgreSQL tables, disk blob paths, Prometheus `/metrics`, and debug logs for planted plaintext canaries.

## Threat Model

The living threat model lives in [docs/threat-model.md](../../threat-model.md). It tracks assets, adversaries (network eavesdropper, compromised client, curious server operator, anonymous abuser), mitigations, and open risks.

## Non-Negotiable Engineering Safeguards

- `#![forbid(unsafe_code)]` in every workspace crate except `stentor-client-ffi` (UniFFI scaffolding only).
- Audited cryptography only — no custom primitives; `insecure-test-cipher` fails to compile in release builds.
- Constant-time comparisons (`subtle::ConstantTimeEq`) for MACs, tokens, and HMAC signatures; `zeroize` for secret buffers.
- SSRF-hardened outbound HTTP clients (push, webhooks, S3, link-preview validation) check every resolved IP via `turn::is_forbidden_peer_ip`, pin resolved `SocketAddr` against DNS rebinding, and block/re-validate redirects.
- Tamper-evident hash-chained `audit_log` verified by `privacy::verify_audit_chain` / `verify_audit_chain_newest_first`.

## Architecture Decision Records (ADRs)

| ADR | Topic |
|---|---|
| [ADR-0001](../../adr/0001-record-architecture-decisions.md) | Record architecture decisions |
| [ADR-0002](../../adr/0002-license.md) | Dual license (Apache-2.0 OR MIT) |
| [ADR-0003](../../adr/0003-e2ee-protocol-mls.md) | E2EE protocol — MLS (RFC 9420) via `openmls` |
| [ADR-0004](../../adr/0004-client-local-storage-and-wasm.md) | Client local storage & WASM Worker / OPFS / Web Locks |
| [ADR-0005](../../adr/0005-webrtc-server-stack-and-sframe.md) | WebRTC server stack (`str0m`) & SFrame |
| [ADR-0012](../../adr/0012-workspace-layout-and-msrv.md) | Workspace layout, crate naming & MSRV |
| [ADR-0013](../../adr/0013-mls-handshake-retention-and-epoch-recovery.md) | MLS handshake retention & External Commit recovery |
| [ADR-0014](../../adr/0014-account-identity-key-custody-and-recovery.md) | Account identity key custody, recovery & auth separation |
| [ADR-0015](../../adr/0015-sframe-key-derivation-and-rtp-headers.md) | SFrame key derivation, grace window & RTP header extensions |
| [ADR-0016](../../adr/0016-call-signaling-glare-and-turns-topology.md) | 1:1 call signaling, glare tie-breaking & TURNS port topology |

To propose a new decision, copy [ADR-0000](../../adr/0000-template.md).
