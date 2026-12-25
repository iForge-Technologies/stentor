# ADR-0012: Two-Stage Workspace Layout, Package Naming, and MSRV

- Status: Accepted
- Date: 2026-12-22

## Context

`plan.md` v0.1 proposed 25 crates upfront while advertising `cargo install stentor` with `stentor` as a library-only facade. That caused slow initial builds, circular-dependency friction, and a broken `cargo install stentor` story. Additionally, `sqlx 0.9` requires Rust 1.94+, and our local toolchain is `rustc 1.100.1`.

## Decision

1. **Two-stage workspace (Stage A: 10 crates):**
   - `stentor-proto`, `stentor-core`, `stentor-crypto`, `stentor-storage`, `stentor`, `stentor-client-core`, `stentor-client-wasm`, `stentor-client-ffi`, `stentor-testkit`, `xtask`.
   - Server modules (`auth`, `gateway`, `messaging`, `presence`, `observability`, etc.) live as cohesive modules inside `crates/stentor/src/server/`.
   - Stage B extracts heavy/optional crates (`stentor-sfu`, `stentor-turn`, `stentor-media`, `stentor-admin`, `stentor-plugins`) only when dependency weight or external reuse justifies the split.
2. **Facade + binary in `stentor`:** `crates/stentor` ships both `src/lib.rs` (`stentor::prelude::*`) and `[[bin]] name = "stentor"` behind default features `["server", "cli"]` so `cargo install stentor` works directly while embedders can disable default features.
3. **Edition & MSRV:** Rust edition `2024`, pinned toolchain `1.100.1` in `rust-toolchain.toml`, workspace `rust-version = "1.98"` (`stable - 2`, verified above `sqlx 0.9.1`'s MSRV of `1.94.0`).

## Consequences

Faster Phase 0–4 iteration and clean `cargo install stentor` UX. Re-evaluate Stage B splits during Phases 5–7.
