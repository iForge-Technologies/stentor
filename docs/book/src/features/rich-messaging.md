# Rich Messaging & Local Search

All rich messaging features travel strictly inside E2EE payloads (`SendRequest.ciphertext` / `Deliver.ciphertext`). The server remains blind to message bodies, reactions, edits, polls, profiles, drafts, and search queries.

## Key Capabilities

- **Causal conflict rules:** LWW reactions, 15-minute sender-only edits, delete-for-me / delete-for-everyone tombstones, deduplicated poll votes, and LWW account-data sync.
- **Safe markdown & link previews:** Typed AST with zero raw HTML pass-through; sender-side previews with SSRF URL validation.
- **Media reuse & ephemeral modes:** Forward-by-reference refcount ledger, disappearing messages, and view-once media (with documented client-side honor-system limits).
- **Local encrypted search:** Client-only inverted full-text index with JSON snapshot persistence.
- **History sync:** Resumable multi-device archive transfer with constant-time SHA-256 verification.

Read the full specification: [docs/features/rich-messaging.md](../../../features/rich-messaging.md).
