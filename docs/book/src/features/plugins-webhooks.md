# Plugins & Webhooks

Phase 11 introduces an extensible metadata-only plugin registry and an SSRF-hardened outbound webhook dispatcher.

## Key Capabilities

- **Blind-Server Plugin Invariant:** Plugins and webhooks receive only opaque IDs, event kinds, timestamps, aggregate counts, and machine-readable reason codes — forbidden keys (`plaintext`, `content`, `body`, `token`, `secret`, `private_key`, etc.) are rejected prior to dispatch.
- **`PluginHook` trait & `PluginRegistry`:** Bounded registration, event-kind filtering, Prometheus counters, and unified audit hash-chain logging.
- **SSRF-hardened webhooks:** Pinned DNS validation via `turn::is_forbidden_peer_ip`, redirect blocking/validation, response-size caps, HMAC-SHA256 `X-Stentor-Signature-256` signing, exponential backoff retries, and a bounded dead-letter ring buffer.

Read the full developer guide with TypeScript and Rust signature verification snippets: [docs/features/plugins-webhooks.md](../../../features/plugins-webhooks.md).
