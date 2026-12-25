# Rich Messaging & Privacy-Preserving Client Engine

Phase 8 adds WhatsApp-class rich messaging features strictly inside end-to-end encrypted (`SendRequest.ciphertext` / `Deliver.ciphertext`) payloads. The server remains **blind** to message content, reactions, edits, deletes, polls, profiles, drafts, and search queries.

## Architecture & Modules

| Layer | Location | Responsibility |
|---|---|---|
| Wire hook | `proto/stentor/v1/stentor.proto` | Optional `Ephemeral.last_seen_ms = 7` (omitted/`0` when privacy hides last-seen) |
| Client engine | `crates/stentor-client-core/src/rich_messaging.rs` | Tagged `RichPayload`/`RichEnvelope` schemas, safe markdown parser, SSRF URL validator, `RichTimelineEngine` conflict resolution, `MediaRefCountLedger`, `ViewOnceTracker`, `AccountDataState`, `BroadcastList`, `StoryStore`, `build_message_info` |
| Local search | `crates/stentor-client-core/src/search.rs` | Client-only inverted full-text search index with edit upsert, tombstone/expiry removal, JSON snapshot persistence |
| Profile & privacy | `crates/stentor-client-core/src/profile.rs` | `EncryptedProfile`, `PrivacySettings`, `should_share_last_seen`, `effective_last_seen_ms`, `BlockList`, `AbuseReport` |
| History sync | `crates/stentor-client-core/src/history_sync.rs` | Resumable multi-device archive exporter/receiver with SHA-256 checks, out-of-order chunk assembly, cursor resume, size/TTL caps |
| WASM bindings | `crates/stentor-client-wasm/src/lib.rs` | `WasmRichTimelineEngine`, `WasmLocalSearchIndex`, stateless codecs, `SframeContext` (built via `wasm-pack --target web` into `sdks/web/pkg/`) |
| Web SDK | `sdks/web/src/rich_messaging.ts`, `sdks/web/src/wasm.ts`, `sdks/web/src/group_calls.ts` | TypeScript types/helpers, lazy WASM loader + `createLoadedWasmSframeAdapter`, live WS group-call signaling bridge |

## Causal Conflict Rules (`plan.md` §6.5)

All mutations carry a sender identity, monotonically increasing `sender_seq`, and advisory `client_ts_ms`:

- **Reactions:** Last-write-wins (LWW) per `(sender_account, target_msg_id, emoji)` ordered by `(sender_seq, client_ts_ms)`.
- **Edits:** Accepted only from the original sender within `edit_window_ms` (default **15 minutes**). Concurrent races resolve to the highest `sender_seq` (tie-break `client_ts_ms`).
- **Delete for me / Delete for everyone:** `delete_for_me` hides locally only. `delete_for_everyone` emits a signed tombstone that **always overrides** subsequent edits or forwards of the target message.
- **Forwards:** Preserve `forwarded = true`; media attachments reuse `blob_id` via atomic refcount increment (`MediaRefCountLedger` / `MediaAttachment::forward_by_reference`).
- **Polls:** Votes deduplicate per `sender_account`; the latest `(sender_seq, client_ts_ms)` vote wins.
- **Account-data sync:** Pins, stars, archive, mute, labels, and drafts merge via LWW inside encrypted self-addressed envelopes.

## Disappearing Messages, View-Once & Franking Limits

- **Disappearing messages** and **view-once media** are enforced strictly on the client (honor system).
- **Honest limitations:** A recipient can still photograph the screen, capture OS screenshots, or export decrypted bytes outside Stentor. Disappearing/view-once content also sits in fundamental tension with server-side message franking (since deleted/ephemeral plaintext cannot be verified later unless retained locally in an abuse report).
- **Group receipts (`GROUP_RECEIPT_CAP = 64`):** Per-account delivery/read info is surfaced only for groups with `<= 64` members. Above `64`, individual receipts default off to prevent O(N²) mailbox amplification.

## Safe Markdown & Link Preview SSRF Hardening

- Safe markdown subset (`bold`, `italic`, `strikethrough`, inline `code`, fenced code blocks, lists, blockquotes, `@mentions`, and `http`/`https` links) parses into a typed AST with **zero raw HTML pass-through** and renders strictly as React nodes (never `dangerouslySetInnerHTML`).
- Link previews default to **sender-side fetch**. Any optional proxy using `validate_preview_url` blocks loopback, RFC 1918, link-local (`169.254.0.0/16`), cloud metadata (`169.254.169.254`), CGNAT (`100.64.0.0/10`), IPv6 ULA/link-local/NAT64, IPv4-mapped IPv6 (`::ffff:...`), obfuscated decimal/hex/octal IPv4 literals, userinfo, and non-80/443 ports. Server-side fetchers must also pin resolved IPs against DNS rebinding and re-validate every HTTP redirect.

## Full Resumable Multi-Device History Sync

- `HistorySyncExporter` chunks encrypted archives with per-chunk and full-archive SHA-256 checksums (verified in constant time).
- `HistorySyncReceiver` handles out-of-order chunks, idempotent duplicates, cursor resume, size/chunk/TTL caps, and explicit cancellation.

## Running Tests

```powershell
$env:RUSTUP_TOOLCHAIN="1.100.1-x86_64-pc-windows-gnu"
$env:CARGO_BUILD_JOBS="2"
cargo test -p stentor-client-core
cargo check -p stentor-client-wasm --target wasm32-unknown-unknown
wasm-pack build crates/stentor-client-wasm --target web --out-dir ../../sdks/web/pkg
cd sdks/web; npm run build
```
