# Architecture

Stentor separates transport, routing, and storage from client-side cryptography using a ports-and-adapters layout.

## System Topology

```text
Clients (Web/WASM · Android/Kotlin · iOS/Swift · Desktop/Tauri)
        │  WSS (Protobuf v1)   HTTPS (blobs/admin)   UDP/TCP/TLS (ICE/RTP)
        ▼
Edge (rustls TLS · rate limits · WebSocket gateway & resume)
        │
Server Modules (auth · messaging · e2ee/MLS DS · groups · media · calls ·
                push · SFU · TURN/STUN · admin · privacy · plugins · webhooks)
        │
Storage Traits (SQLite WAL | PostgreSQL)   BlobStore (Disk | S3-protocol)
Bus (in-process | Postgres LISTEN/NOTIFY)
```

## Workspace Crates

See [ADR-0012](../../adr/0012-workspace-layout-and-msrv.md) for the workspace rationale and MSRV policy.

| Crate | Responsibility |
|---|---|
| `crates/stentor-proto` | Protobuf v1 wire contract (`stentor.v1`) |
| `crates/stentor-core` | UUIDv7 IDs, `Clock`/`Rng` traits, config structs, `PushProvider`, `PluginHook`, observability |
| `crates/stentor-crypto` | Audited crypto wrappers (MLS via `openmls`, STREAM AEAD, SFrame, Argon2id, `zeroize`) |
| `crates/stentor-storage` | Storage traits, CAS/locking contracts, SQLite WAL + optional PostgreSQL backends |
| `crates/stentor` | Library facade (`stentor::prelude::*`), server modules, and `stentor` CLI/server binary |
| `crates/stentor-client-core` | Shared headless client engine (sync, outbox, rich messaging, local search, channels, communities, call links) |
| `crates/stentor-client-wasm` | `wasm-bindgen` bindings for `@stentor/web` |
| `crates/stentor-client-ffi` | UniFFI bindings for Android (Kotlin) and iOS (Swift) — only crate permitted `unsafe` |
| `crates/stentor-testkit` | In-process harness, integration tests, blind-server scans, benchmarks |
| `xtask` | Workspace automation |

## Deployment Shapes

- **Solo (default):** Single `stentor` binary, SQLite WAL with periodic passive checkpointing, local content-addressed disk blob store, embedded TURN/STUN and SFU.
- **Scale-out:** Stateless gateway/API nodes backed by PostgreSQL + `LISTEN/NOTIFY` bus, self-hosted S3-protocol blob store (Garage, SeaweedFS, MinIO, Ceph), and dedicated TURN/SFU capacity.

## Wire Protocol Highlights

- Binary WebSocket frames encoded with Protobuf v1 (`Envelope { version, request_id, body }`).
- Three traffic lanes: `reliable`, `ephemeral` (droppable), and `priority` (call signaling).
- Independent retention classes: `ephemeral`, `application` (default 30d unacked TTL), and `handshake` (MLS `Commit`/`Proposal`/`Welcome` retained independently for epoch recovery — see [ADR-0013](../../adr/0013-mls-handshake-retention-and-epoch-recovery.md)).
