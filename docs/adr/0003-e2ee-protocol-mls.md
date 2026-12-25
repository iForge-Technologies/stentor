# ADR-0003: End-to-End Encryption Protocol (MLS via OpenMLS)

- Status: Accepted (Phase 3 spike verified against `openmls 0.9.2`)
- Date: 2026-12-22

## Context

Stentor requires end-to-end encryption with forward secrecy (FS) and post-compromise security (PCS) across 1:1 chats, multi-device accounts, and large groups (up to 1,024 members), without AGPL-3.0 licensing constraints (ruling out `libsignal`).

## Options considered

1. **MLS (RFC 9420) via `openmls 0.9.2` + `openmls_rust_crypto 0.6.0`** — permissive licensing, O(log n) tree updates, single unified protocol for 1:1, multi-device (each device is a leaf client), and groups, native exporter secret for Phase 7 SFrame (RFC 9605).
2. **Signal-style Double Ratchet + Sender Keys** — battle-tested for 1:1, but requires two separate protocols, custom Sender Key rotation on group membership change, and lacks a single standardized group exporter for SFrame.

## Decision

Adopt **MLS (RFC 9420)** via `openmls 0.9.2` with ciphersuite `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`.
- **Single-use KeyPackages + `last_resort` fallback:** servers hand out single-use KeyPackages atomically; when exhausted, a `last_resort` KeyPackage avoids add deadlocks, with clients required to perform a leaf-node update on wake to restore forward secrecy.
- **Padding:** all application payloads are bucket-padded (`stentor_crypto::padding`) prior to MLS framing.
- **At-rest state:** serialized OpenMLS state is encrypted with XChaCha20-Poly1305 (`stentor_crypto::keystore`) before persistence.
- **Server role:** Delivery Service only — orders commits via atomic CAS on `(group_id, expected_epoch)`, stores/relays ciphertext, KeyPackages, and `GroupInfo`, and never holds private keys or plaintext.

## Consequences

`openmls` is pre-1.0, so versions are pinned in `Cargo.toml` and wrapped inside `stentor-crypto`. Revisit if external audit or interop testing surfaces blocking issues.
