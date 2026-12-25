# ADR-0004: Client Local Storage and WASM Execution Model

- Status: Accepted
- Date: 2026-12-22

## Context

`openmls` (adopted for Phase 3) requires a **synchronous** `StorageProvider` trait. Browser storage APIs (`IndexedDB`, async OPFS) are asynchronous, and OPFS `FileSystemSyncAccessHandle` is only available inside a **Dedicated Web Worker** and holds an exclusive file lock per tab.

## Options considered

1. **Native SQLite + SQLCipher; Web Dedicated Worker + OPFS `SyncAccessHandle` (`opfs-sahpool`) + W3C Web Locks** — matches `openmls`'s sync trait directly, keeps crypto and storage off the UI thread, prevents multi-tab corruption.
2. **In-memory mirror + debounced async IndexedDB flushes on the main thread** — simpler worker setup, risks losing recent MLS ratchet state on sudden tab kill unless carefully flushed before send.

## Decision

Adopt Option 1 as primary with Option 2 only as a single-tab-locked fallback when OPFS sync handles are unavailable:
- **`stentor-client-core::LocalStore`** is a synchronous trait shared by native (`rusqlite`, migrated to SQLCipher in Phase 3) and Web Worker WASM backends.
- **`@stentor/web`** runs `stentor-client-wasm` inside a **Dedicated Web Worker** and acquires a named `navigator.locks.request("stentor-store-lock", ...)` lease so two browser tabs never corrupt or double-open the OPFS store (secondary tabs communicate via `BroadcastChannel` or prompt takeover).

## Consequences

Phase 2 ships the synchronous `LocalStore` trait, `SqliteLocalStore` (native), `InMemoryLocalStore` (tests), and the Dedicated Worker + Web Locks wiring in `@stentor/web`. Phase 3 plugs `openmls` storage and encrypted SQLCipher/OPFS AEAD directly onto this boundary.
