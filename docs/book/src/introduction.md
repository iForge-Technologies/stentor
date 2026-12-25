# Introduction

**Stentor** is a self-hosted, Rust-native framework for building end-to-end encrypted messengers — 1:1 and group chat, voice/video calls, screen sharing, encrypted media, multi-device linking, push wakes, and extensibility — with **no required third-party cloud services**.

> **Status:** Pre-1.0 development framework. Stentor has not yet undergone an external security audit and must not be described as "secure" or "production-ready" until Phase 12 completes.

## Core Design Goals

- **Self-hosted first:** SQLite + local disk out of the box; optional PostgreSQL, `LISTEN/NOTIFY` bus, and self-hosted S3-compatible blob store for scale-out.
- **Blind server:** The server stores and routes ciphertext plus minimal metadata. It never needs message plaintext, attachment bytes, or search queries.
- **Auth ≠ E2EE identity:** Account authentication grants mailbox/transport access only; resetting a password cannot mint a trusted E2EE device.
- **Shared Rust client engine:** `stentor-client-core` powers Web (WASM), Android (Kotlin/UniFFI), iOS (Swift/UniFFI), and Desktop (Tauri v2).
- **Composable DX:** Run the single `stentor` binary with one TOML file, embed the Rust crate, use `@stentor/ui` as a drop-in theme kit, or build a custom frontend with `@stentor/web`.

## Key Repository References

- Project overview: [README.md](../../../README.md)
- Threat model & security invariants: [docs/threat-model.md](../../threat-model.md)
- API stability & SemVer freeze: [docs/api-stability.md](../../api-stability.md)
- Security policy: [SECURITY.md](../../../SECURITY.md)
- Changelog: [CHANGELOG.md](../../../CHANGELOG.md)
