# Push Notifications

Stentor dispatches **strictly content-free wake signals** so offline devices reconnect and decrypt ciphertext over the authenticated WebSocket/MLS channel.

## Key Capabilities

- **Default self-hosted providers:** Web Push (RFC 8030 / 8292 ES256 VAPID) and UnifiedPush.
- **Optional third-party adapters (off by default):** FCM HTTP v1 and APNs (`content-available: 1` / VoIP).
- **Reliability & safety:** Per-device `MessageWake` coalescing (`CallRing`/`CallCancel` bypass), automatic pruning on HTTP `404`/`410`, SSRF-hardened HTTP client with pinned DNS, and content-free Prometheus metrics.
- **Web Service Worker:** `apps/reference-web/public/media-sw.js` sanitizes wakes alongside the `/__stentor_media__/` Range decryption bridge.

Read the full configuration and wire-format guide: [docs/features/push-notifications.md](../../../features/push-notifications.md).
