# Feature Overview

Stentor organizes its WhatsApp-class feature set across dedicated guides in `docs/features/`:

| Area | Guide | Highlights |
|---|---|---|
| Rich Messaging & Search | [Rich Messaging](rich-messaging.md) | Replies, reactions, edits, tombstones, polls, stories, local search, history sync |
| Push Notifications | [Push Notifications](push-notifications.md) | Content-free wakes via Web Push (VAPID), UnifiedPush, optional FCM/APNs |
| Mobile & Desktop | [Mobile & Desktop](mobile-desktop.md) | UniFFI Kotlin/Swift SDKs, Tauri v2 desktop app with tray & native notifications |
| Admin & Privacy | [Admin API & Privacy](admin-privacy.md) | RBAC Admin API, Admin Web Console, sealed sender, franking, audit log |
| UI Kit | [UI Kit (`@stentor/ui`)](ui-kit.md) | 7 Liquid Glass themes, drop-in React components, responsive desktop/mobile |
| Plugins & Webhooks | [Plugins & Webhooks](plugins-webhooks.md) | Metadata-only `PluginHook` API, SSRF-hardened HMAC-SHA256 webhooks |
| Channels & Communities | [Channels, Communities & Call Links](channels-communities.md) | Broadcast channels, RBAC communities, guest call links, i18n/RTL, WCAG 2.2 AA |

See [API Stability](../../../api-stability.md) for the `1.0-rc` contract surface and feature boundaries.
