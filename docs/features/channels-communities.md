# Channels, Communities & Shareable Call Links (Phase 11)

Phase 11 extends Stentor's shared client engine (`stentor-client-core`), WebAssembly/`@stentor/web` surface, and `@stentor/ui` component kit with broadcast Channels, grouped Communities, shareable guest Call Links, internationalization (including RTL), and WCAG 2.2 AA accessibility support.

> **Note:** Server-side metadata notifications for these objects use the existing metadata-only `PluginEventKind` variants (`channel_created`, `community_created`, `call_link_created`).

## 1. Broadcast Channels

One-to-many publishing spaces for announcements, release notes, and public updates.

- **Data model & manager (`crates/stentor-client-core/src/channels.rs`):** `Channel`, `ChannelRole`, `ChannelPost`, and `ChannelManager`.
- **Capabilities:**
  - Create channels with validated handle slugs.
  - Subscribe, unsubscribe, and mute per channel.
  - Admin-only publishing enforcement (subscribers read and react; non-admins cannot publish).
  - Emoji reactions on channel posts.
- **UI component:** `ChannelsHub` (`ui/src/channels/ChannelsHub.tsx`) built with existing `@stentor/ui` primitives, `--st-*` theme tokens, and Liquid Glass surfaces.

## 2. Communities

Hierarchical containers that group related rooms under a shared umbrella and a dedicated announcement channel.

- **Data model & manager (`crates/stentor-client-core/src/communities.rs`):** `Community`, `CommunityRole`, `CommunityRoomRef`, and `CommunityManager`.
- **Role-based access control (RBAC):**
  - `Owner` — full community governance and role assignment.
  - `Admin` — manage rooms, announcement channel, and subordinate roles.
  - `Moderator` — room moderation privileges within assigned limits.
  - `Member` — participate in member rooms and read announcements.
- **Capabilities:** Create communities, attach or remove rooms and an announcement channel, and promote/demote roles with RBAC validation.
- **UI component:** `CommunitiesHub` (`ui/src/communities/CommunitiesHub.tsx`) featuring an expandable sidebar tree, community header card, announcements card, rooms grid with unread badges and E2EE lock icons, and a members/roles panel.

## 3. Shareable Call Links

Time-bounded links allowing participants (including guests without an account) to join encrypted voice or video calls.

- **Data model & manager (`crates/stentor-client-core/src/call_links.rs`):** `CallLink`, `CallLinkPolicy`, and `CallLinkManager`.
- **Policy controls:**
  - `allow_guests` — permit joining without a registered account.
  - `require_approval` — gate entry behind host approval.
  - `expires_at_ms` — automatic expiry enforcement.
  - `max_participants` — bounded room capacity.
  - `video` — audio-only or video call preset.
- **Token hygiene:** Raw opaque call-link tokens are returned only at creation time; stored records retain only the **SHA-256 hash** of the token.
- **Lifecycle:** Validate tokens against expiry, revocation, and guest policy; revoke active links cleanly.
- **E2EE media framing:** Group calls and linked rooms continue to use SFrame (RFC 9605) end-to-end encryption over the Rust SFU (see [ADR-0015](../adr/0015-sframe-key-derivation-and-rtp-headers.md)).
- **UI component:** `CallLinksPanel` (`ui/src/calls/CallLinksPanel.tsx`) providing link creation, policy toggles, expiry/participant controls, active link management (copy/revoke), and a guest-join entry strip.

## 4. Internationalization (i18n) & RTL Support

- **Module:** `ui/src/i18n/` (`I18nProvider`, `useI18n`, `MESSAGES_EN`, and `MESSAGES_AR` RTL verification catalog).
- **Document direction:** Automatically updates `lang` and `dir="ltr" | "rtl"` on locale changes.
- **Logical CSS properties:** New Phase 11 styles use logical properties (`margin-inline-start`, `padding-inline`, `inset-inline-end`, etc.) instead of hardcoded `left`/`right` offsets so mirrored RTL layouts reflow cleanly without clipping.
- **Zero hardcoded copy:** Phase 11 views pull labels and headings from the translation catalog.

## 5. WCAG 2.2 AA Accessibility

Accessibility checks applied across `@stentor/ui` Phase 11 screens and all 7 color themes (`ui/src/tokens.css`):

- **Keyboard navigation:** All interactive controls operate via keyboard (`Enter` / `Space` activation, `Escape` dismissal) with visible `:focus-visible` outlines.
- **Semantic ARIA:** Navigation landmarks (`aria-label`), active tab states (`aria-pressed`), and descriptive button labels.
- **Theme contrast:** Primary and muted text ink tokens are designed and audited against the `≥ 4.5:1` WCAG 2.2 AA contrast threshold across all 7 themes (`midnight-emerald`, `blood-moon`, `cyber-abyss`, `toxic-fallout`, `abyssal-teal`, `velvet-plum`, `daylight-mint`).
- **Reduced visual load:** Respects the user-controllable Reduce Glass toggle (`data-reduce-glass="true"`).

For component previews and Desktop/Mobile screenshots, see [docs/features/ui-kit.md](./ui-kit.md). For design tokens and Liquid Glass rules, see [docs/design/DESIGN.md](../design/DESIGN.md).
