# Channels, Communities & Call Links

Phase 11 extends Stentor's client engine and `@stentor/ui` kit with one-to-many broadcast flows, grouped communities, guest call links, internationalization (including RTL), and WCAG 2.2 AA accessibility support.

## Key Capabilities

- **Broadcast Channels:** Role-gated publishing, subscriber management, muting, reactions, and slug validation.
- **Communities:** Grouped rooms with a dedicated announcement channel and `Owner`/`Admin`/`Moderator`/`Member` RBAC.
- **Shareable Call Links:** Guest join without an account, expiry/max-participant policies, revocation, SHA-256 token hashing, and SFrame E2EE media framing.
- **i18n/RTL & WCAG 2.2 AA:** Locale provider (`en` + `ar` RTL catalog), logical CSS properties, keyboard navigation, and verified contrast across all 7 themes.

Read the full guide: [docs/features/channels-communities.md](../../../features/channels-communities.md).
