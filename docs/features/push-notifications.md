# Content-Free Push Notifications (Phase 9)

Stentor dispatches **strictly content-free wake signals** so offline devices know to reconnect and fetch ciphertext over the authenticated WebSocket/MLS channel. No message plaintext, sender name, group name, or conversation metadata ever leaves the server via a push distributor.

## Content-Free Push Invariant

Every outgoing push payload is serialized through `PushPayload::to_content_free_wake_json()` and contains only:

```json
{
  "type": "wake",
  "kind": "message_wake",
  "expires_in_secs": 86400,
  "high_priority": false
}
```

For incoming call rings and cancellations, `kind` is `"call_ring"` or `"call_cancel"` and `call_id` (UUIDv7) is included alongside `"high_priority": true`. `PushPayload::validate_content_free()` rejects any `message_wake` carrying a `call_id`, any call wake missing a `call_id`, or any zero TTL.

## Supported Providers

| Provider | Config Key | Default | Wire Format & Auth |
|---|---|---|---|
| **Web Push** (RFC 8030 / 8292) | `push.providers = ["webpush"]` | Enabled when `push.enabled = true` | ES256 VAPID JWT (`Authorization: vapid t=..., k=...`) signed with `p256::ecdsa`, `TTL`, `Urgency`, JSON wake body |
| **UnifiedPush** (self-hosted) | `push.push_unifiedpush_enabled` | `true` (when `push.enabled = true`) | Direct HTTP POST with `TTL`, `Urgency`, JSON wake body; SSRF-guarded via `turn::is_forbidden_peer_ip` |
| **FCM HTTP v1** (optional) | `push.push_fcm_enabled` | `false` | `POST .../v1/projects/{project}/messages:send` with `Authorization: Bearer <token>`, `data` only (no `notification` block) |
| **APNs** (optional) | `push.push_apns_enabled` | `false` | ES256 JWT (`iss`, `iat`, `kid`), `apns-topic`, `apns-push-type` (`background` / `voip`), `aps.content-available: 1` + `stentor` wake |

> Third-party providers (APNs, FCM) remain **optional and off by default**. See `plan.md` §4 for OS-level reality checks (iOS requires APNs for background delivery and VoIP ringing; Web Push routes through the browser vendor's push service).

## Configuration (`stentor.toml`)

```toml
[push]
enabled = false                         # opt-in at runtime
providers = ["webpush", "unifiedpush"]  # add "fcm" / "apns" only if desired
coalesce_window_ms = 2000               # per-device wake coalescing for MessageWake
default_ttl_secs = 86400
http_timeout_secs = 10
max_retries = 2
allow_private_endpoints = false         # SSRF guard; true only for local mock tests

# Web Push (VAPID, RFC 8292)
# push_vapid_public_key  = "<base64url uncompressed P-256 point>"
# push_vapid_private_key = "<base64url P-256 scalar; prefer env STENTOR__PUSH__PUSH_VAPID_PRIVATE_KEY>"
# push_vapid_subject     = "mailto:admin@example.com"

# UnifiedPush
push_unifiedpush_enabled = true
push_unifiedpush_max_endpoint_bytes = 2048

# Optional FCM HTTP v1 (off by default)
push_fcm_enabled = false
# push_fcm_project_id = "my-project"
# Prefer env: STENTOR__PUSH__PUSH_FCM_BEARER_TOKEN

# Optional APNs (off by default)
push_apns_enabled = false
push_apns_sandbox = true
# push_apns_topic   = "app.stentor.ios"
# push_apns_team_id = "TEAMID1234"
# push_apns_key_id  = "KEYID12345"
# Prefer env: STENTOR__PUSH__PUSH_APNS_PRIVATE_KEY_PEM
```

All secret fields (`push_vapid_private_key`, `push_fcm_bearer_token`, `push_apns_private_key_pem`, `push_apns_bearer_token`) are redacted as `[REDACTED]` in `Debug` output.

## HTTP Endpoints

- `POST /v1/push/tokens` (Bearer auth required): validates provider name, payload size cap, and SSRF endpoint rules (for `webpush`/`unifiedpush` when `allow_private_endpoints = false`), then upserts into `push_registrations` keyed by `device_id`.
- `DELETE /v1/push/tokens` (Bearer auth required): removes the authenticated device's push registration.

## Reliability, Coalescing & SSRF Hardening

- **SSRF protection (`server/push_providers/http_client.rs`):** resolves DNS once, checks every resolved IP against `turn::is_forbidden_peer_ip` (blocking loopback, RFC 1918, link-local, unspecified, multicast, broadcast, IPv6 ULA/link-local, and IPv4-mapped IPv6), pins the validated `SocketAddr` directly to `TcpStream::connect` to block DNS rebinding, and rejects/re-validates redirects.
- **Burst coalescing:** `MessageWake` events for the same `device_id` within `coalesce_window_ms` are coalesced and counted under `stentor_push_coalesced_total`. `CallRing` and `CallCancel` always bypass coalescing for immediate ringing/cancellation.
- **Invalid-token pruning:** upstream HTTP `404` / `410` responses trigger `PushError::EndpointGone` and automatic deletion from `push_registrations`.
- **Rate limits & retries:** HTTP `429` parses `Retry-After`; transient `5xx`/transport failures retry up to `max_retries`.

## Prometheus Metrics

All labels are bounded and content-free (never account/device IDs or plaintext):

- `stentor_push_sent_total{provider, kind}`
- `stentor_push_failed_total{provider, kind, reason}`
- `stentor_push_coalesced_total{provider}`

## Web Service Worker (`apps/reference-web/public/media-sw.js`)

The Service Worker handles `push` events alongside the `/__stentor_media__/` Range decryption bridge:

1. Parses wake JSON strictly and discards any unexpected plaintext fields.
2. Forwards `{ type: "stentor-push-wake" }` to open tabs so they sync and decrypt via MLS.
3. Shows a generic fallback notification only when no tab is visible (and dismisses on `call_cancel`).
4. Listens for `pushsubscriptionchange` to prompt open clients to re-register their push endpoint.

## Storage Migrations

- SQLite: `crates/stentor-storage/migrations/0005_push.sql`
- PostgreSQL DDL (ready for Phase 10): `crates/stentor-storage/migrations/postgres/0005_push.sql`
