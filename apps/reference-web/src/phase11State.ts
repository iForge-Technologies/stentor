/**
 * Seed data for Phase 11 Broadcast Channels, Communities & Shareable Call Links
 * inside the Stentor Reference PWA shell.
 */
import type { UiCallLink, UiChannel, UiChannelPost, UiCommunity } from "@stentor/ui";

export function createInitialChannels(): UiChannel[] {
  return [
    {
      id: "ch-eng",
      handle: "eng-updates",
      title: "Engineering Updates",
      description: "Core protocol releases, benchmarks, and architecture decisions.",
      verified: true,
      subscriberCount: 1200,
      unreadCount: 0,
      muted: false,
      subscribed: true,
      lastPostAtLabel: "10:42 AM",
      canPublish: true,
      iconKind: "engineering",
    },
    {
      id: "ch-rel",
      handle: "release-notes",
      title: "Release Notes",
      description: "Changelogs across server, web PWA, desktop, and mobile SDKs.",
      verified: true,
      subscriberCount: 840,
      unreadCount: 3,
      muted: false,
      subscribed: true,
      canPublish: true,
      iconKind: "release",
    },
    {
      id: "ch-design",
      handle: "design-system",
      title: "Design System",
      description: "Liquid Glass token updates, WCAG contrast checks, and RTL polish.",
      verified: true,
      subscriberCount: 420,
      unreadCount: 0,
      muted: false,
      subscribed: true,
      canPublish: true,
      iconKind: "design",
    },
    {
      id: "ch-sec",
      handle: "security-advisories",
      title: "Security Advisories",
      description: "Signed advisories and cryptographic audit status notes.",
      verified: true,
      subscriberCount: 2100,
      unreadCount: 1,
      muted: false,
      subscribed: true,
      canPublish: false,
      iconKind: "security",
    },
  ];
}

export function createInitialChannelPosts(
  now = Date.now()
): Record<string, UiChannelPost[]> {
  return {
    "ch-eng": [
      {
        id: "post-1",
        channelId: "ch-eng",
        authorHandle: "@eng-updates",
        title: "End-to-End Media Streaming v2.4",
        body: "Encrypted voice notes and video attachments now stream progressively with zero temporary disk caching across desktop clients.",
        publishedAtLabel: "Yesterday, 4:15 PM",
        publishedAtMs: now - 18 * 3_600_000,
        viewCount: 942,
        reactions: [
          { label: "🚀", count: 24, reactedByMe: false },
          { label: "🔒", count: 19, reactedByMe: true },
        ],
      },
      {
        id: "post-2",
        channelId: "ch-eng",
        authorHandle: "@eng-updates",
        title: "Desktop Latency & Memory Pass",
        body: "Reduced idle RAM footprint by 34% and improved channel feed scroll frame pacing on macOS and Windows.",
        publishedAtLabel: "Today, 9:10 AM",
        publishedAtMs: now - 90 * 60_000,
        viewCount: 1100,
        reactions: [
          { label: "👍", count: 38, reactedByMe: false },
          { label: "⚡", count: 14, reactedByMe: false },
        ],
      },
      {
        id: "post-3",
        channelId: "ch-eng",
        authorHandle: "@eng-updates",
        title: "Stentor Protocol v4.2 Rollout",
        body: "Key ratcheting updates are now live for all Broadcast Channels and verified community feeds. Verify your safety number in Settings.",
        publishedAtLabel: "10:42 AM",
        publishedAtMs: now - 12 * 60_000,
        viewCount: 1200,
        isLatest: true,
        reactions: [
          { label: "🔒", count: 64, reactedByMe: true },
          { label: "💚", count: 41, reactedByMe: false },
          { label: "🎉", count: 22, reactedByMe: false },
        ],
      },
    ],
    "ch-rel": [
      {
        id: "post-rel-1",
        channelId: "ch-rel",
        authorHandle: "@release-notes",
        title: "Phase 11 Extensibility SDK Preview",
        body: "Typed broadcast channels, communities RBAC helpers, and hash-only shareable call link helpers are now available in @stentor/web.",
        publishedAtLabel: "Today, 8:20 AM",
        publishedAtMs: now - 2 * 3_600_000,
        viewCount: 618,
        isLatest: true,
        reactions: [
          { label: "✨", count: 17, reactedByMe: false },
          { label: "👍", count: 29, reactedByMe: true },
        ],
      },
    ],
    "ch-design": [
      {
        id: "post-ds-1",
        channelId: "ch-design",
        authorHandle: "@design-system",
        title: "7-Theme WCAG 2.2 AA & Arabic RTL Pass",
        body: "Logical CSS properties now mirror all Phase 11 screens seamlessly in right-to-left locales without hardcoded palette colors.",
        publishedAtLabel: "Yesterday, 2:00 PM",
        publishedAtMs: now - 22 * 3_600_000,
        viewCount: 384,
        isLatest: true,
        reactions: [{ label: "💚", count: 19, reactedByMe: true }],
      },
    ],
    "ch-sec": [
      {
        id: "post-sec-1",
        channelId: "ch-sec",
        authorHandle: "@security-advisories",
        title: "Shareable Call Links Token Storage",
        body: "Opaque call link tokens are returned exactly once upon generation and stored solely as domain-separated SHA-256 hashes.",
        publishedAtLabel: "Today, 7:05 AM",
        publishedAtMs: now - 3 * 3_600_000,
        viewCount: 1840,
        isLatest: true,
        reactions: [{ label: "🛡️", count: 72, reactedByMe: true }],
      },
    ],
  };
}

export function createInitialCommunities(): UiCommunity[] {
  return [
    {
      id: "com-os",
      name: "Stentor Open Source",
      description: "Decentralized E2EE protocol, Rust core & open desktop client.",
      memberCount: 418,
      myRole: "admin",
      announcementChannelName: "Announcements",
      announcementSubtitle: "Read-only official release notes and security advisories",
      announcementUnreadCount: 2,
      announcementLastLabel: "10m ago",
      rooms: [
        {
          id: "room-general",
          name: "general",
          description: "General discussion & community chat",
          unreadCount: 5,
          memberCount: 184,
          activeCount: 12,
          encrypted: true,
        },
        {
          id: "room-rust",
          name: "rust-engine",
          description: "Core Rust protocol & architecture",
          unreadCount: 12,
          memberCount: 92,
          activeCount: 8,
          encrypted: true,
        },
        {
          id: "room-ui",
          name: "ui-kit",
          description: "Desktop client & design system",
          unreadCount: 3,
          memberCount: 45,
          encrypted: true,
        },
        {
          id: "room-hosting",
          name: "self-hosting",
          description: "Guides, docker, & federated nodes",
          unreadCount: 0,
          memberCount: 67,
          activeCount: 4,
          encrypted: true,
        },
      ],
      members: [
        { accountId: "elena", displayName: "Elena V.", handle: "@elena", role: "owner" },
        { accountId: "aris", displayName: "Aris K.", handle: "@aris", role: "admin" },
        { accountId: "marcus", displayName: "Marcus Chen", handle: "@marcus", role: "admin" },
        { accountId: "sofia", displayName: "Sofia Rostova", handle: "@sofia", role: "moderator" },
        { accountId: "devon", displayName: "Devon Miller", handle: "@devon", role: "member" },
        { accountId: "clara", displayName: "Clara Wood", handle: "@clara", role: "member" },
      ],
    },
    {
      id: "com-mesh",
      name: "Local Mesh Club",
      description: "Off-grid relays, LAN discovery, and self-hosted node experiments.",
      memberCount: 126,
      myRole: "member",
      announcementChannelName: "Announcements",
      announcementSubtitle: "Weekend relay tests and node status notes",
      announcementUnreadCount: 0,
      announcementLastLabel: "2h ago",
      rooms: [
        {
          id: "mesh-relays",
          name: "relay-nodes",
          description: "Bandwidth tuning & TURN configs",
          unreadCount: 1,
          memberCount: 64,
          activeCount: 5,
          encrypted: true,
        },
      ],
      members: [
        { accountId: "maya", displayName: "Maya Lin", handle: "@maya", role: "owner" },
        { accountId: "sam", displayName: "Sam Taylor", handle: "@sam", role: "member" },
      ],
    },
    {
      id: "com-design",
      name: "Design Collective",
      description: "Typography, accessibility, RTL localization, and Liquid Glass studies.",
      memberCount: 89,
      myRole: "moderator",
      announcementChannelName: "Announcements",
      announcementSubtitle: "Design critiques and token releases",
      announcementUnreadCount: 1,
      announcementLastLabel: "Yesterday",
      rooms: [
        {
          id: "ds-critique",
          name: "critique",
          description: "Share screenshots and UI reviews",
          unreadCount: 2,
          memberCount: 58,
          activeCount: 6,
          encrypted: true,
        },
      ],
      members: [
        { accountId: "clara2", displayName: "Clara Wood", handle: "@clara", role: "owner" },
        { accountId: "priya", displayName: "Priya Nair", handle: "@priya", role: "moderator" },
      ],
    },
  ];
}

export function createInitialCallLinks(): UiCallLink[] {
  return [
    {
      id: "lk-weekly",
      label: "Weekly Architecture Sync",
      shortCode: "k9f2-x8mq",
      shareUrl: "https://chat.example.com/call/k9f2-x8mq",
      video: true,
      allowGuests: true,
      requireApproval: true,
      expiry: "24h",
      expiresLabel: "23h 41m",
      maxParticipants: 25,
      activeParticipants: 3,
    },
    {
      id: "lk-audit",
      label: "External Audit Review",
      shortCode: "m4p9-t2nw",
      shareUrl: "https://chat.example.com/call/m4p9-t2nw",
      video: false,
      allowGuests: true,
      requireApproval: true,
      expiry: "7d",
      expiresLabel: "6d 14h",
      maxParticipants: 8,
      activeParticipants: 0,
    },
  ];
}
