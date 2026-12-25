/**
 * Realistic workspace seed data & client-side rich-messaging helpers for
 * the Stentor Reference PWA shell (`apps/reference-web`).
 */
import type {
  UiBroadcastList,
  UiBroadcastMessage,
  UiCallHistoryItem,
  UiContact,
  UiConversation,
  UiGroupMember,
  UiGroupPermissions,
  UiMessage,
  UiPrivacySettings,
  UiProfile,
  UiScheduledCall,
  UiSearchResult,
  UiStory,
  UiVaultItem,
} from "@stentor/ui";

export const EDIT_WINDOW_MS = 15 * 60 * 1000;
export const GROUP_RECEIPT_CAP = 64;

export const DEFAULT_PROFILE: UiProfile = {
  displayName: "",
  about: "Available",
};

export const DEFAULT_PRIVACY: UiPrivacySettings = {
  lastSeen: "contacts",
  avatar: "everyone",
  readReceipts: true,
  whoCanAddToGroups: "contacts",
  whoCanCall: "contacts",
  disappearingDefaultSecs: 0,
  turnRelayOnly: false,
  reduceGlass: false,
};

export const DEFAULT_GROUP_PERMISSIONS: UiGroupPermissions = {
  onlyAdminsCanAdd: true,
  autoRekeyOnChange: true,
  epochRetentionDays: 180,
};

export const INITIAL_CONTACTS: UiContact[] = [
  { accountId: "maya", username: "maya", displayName: "Maya Lin", about: "Product & Design", online: true, verified: true },
  { accountId: "alex", username: "alex", displayName: "Alex Chen", about: "San Francisco", online: true, verified: true },
  { accountId: "sam", username: "sam", displayName: "Sam Taylor", about: "On the road", online: false, verified: true },
  { accountId: "priya", username: "priya", displayName: "Priya Nair", about: "Coffee & cycling", online: true, verified: true },
];

export function createInitialConversations(now = Date.now()): UiConversation[] {
  return [
    {
      id: "conv-infra",
      kind: "group",
      title: "Product Launch",
      handle: "product-launch",
      lastMessagePreview: "Saturday release window works for everyone.",
      lastMessageAtMs: now - 2 * 60_000,
      unreadCount: 1,
      labels: ["Team"],
      memberCount: 4,
      mlsEpoch: 14,
      verified: true,
      inviteLink: "stentor.app/g/product-launch",
    },
    {
      id: "conv-notes",
      kind: "direct",
      title: "Saved notes",
      handle: "@self",
      lastMessagePreview: "Travel checklist & flight confirmation",
      lastMessageAtMs: now - 8 * 60_000,
      unreadCount: 0,
      online: true,
      labels: ["Personal"],
      memberCount: 1,
      mlsEpoch: 1,
      verified: true,
    },
    {
      id: "conv-secret",
      kind: "direct",
      title: "Maya Lin",
      handle: "@maya",
      lastMessagePreview: "Tap to View · View once photo",
      lastMessageAtMs: now - 12 * 60_000,
      unreadCount: 0,
      online: true,
      secretMode: true,
      disappearingTtlSecs: 3600,
      labels: ["Private"],
      memberCount: 2,
      mlsEpoch: 9,
      verified: true,
    },
    {
      id: "conv-sync",
      kind: "group",
      title: "Design Critique",
      handle: "design-critique",
      lastMessagePreview: "Love the cleaner light theme contrast!",
      lastMessageAtMs: now - 35 * 60_000,
      unreadCount: 2,
      labels: ["Team"],
      memberCount: 6,
      mlsEpoch: 7,
      verified: true,
    },
    {
      id: "conv-alex",
      kind: "direct",
      title: "Alex Chen",
      handle: "@alex",
      lastMessagePreview: "Are we still on for lunch at 12:30?",
      lastMessageAtMs: now - 90 * 60_000,
      unreadCount: 0,
      online: true,
      labels: [],
      memberCount: 2,
      mlsEpoch: 5,
      verified: true,
    },
    {
      id: "conv-sam",
      kind: "direct",
      title: "Sam Taylor",
      handle: "@sam",
      lastMessagePreview: "Sent over the weekend cabin directions",
      lastMessageAtMs: now - 3 * 60 * 60_000,
      unreadCount: 0,
      muted: true,
      labels: ["Personal"],
      memberCount: 2,
      mlsEpoch: 4,
      verified: true,
    },
  ];
}

export function createInitialMessages(
  myAccountId: string,
  myUsername: string,
  now = Date.now()
): Record<string, UiMessage[]> {
  return {
    "conv-infra": [
      {
        id: "seed-infra-1",
        conversationId: "conv-infra",
        senderAccount: "maya",
        senderHandle: "maya",
        senderDisplayName: "Maya Lin",
        senderSeq: 1,
        sentAtMs: now - 14 * 60_000,
        text: "Final builds are ready for QA. Let's pick our Saturday release slot.",
        delivery: "read",
        reactions: [],
        mlsEpoch: 14,
      },
      {
        id: "seed-infra-2",
        conversationId: "conv-infra",
        senderAccount: "maya",
        senderHandle: "maya",
        senderDisplayName: "Maya Lin",
        senderSeq: 2,
        sentAtMs: now - 12 * 60_000,
        text: "",
        delivery: "read",
        reactions: [],
        mlsEpoch: 14,
        poll: {
          question: "Release window on Saturday?",
          options: [
            { id: "sat-02", label: "09:00 AM", voterAccounts: ["maya"] },
            { id: "sat-10", label: "02:00 PM", voterAccounts: [] },
          ],
          multiSelect: false,
          closesInLabel: "Closes in 18h",
        },
      },
      {
        id: "seed-infra-3",
        conversationId: "conv-infra",
        senderAccount: myAccountId,
        senderHandle: myUsername,
        senderSeq: 3,
        sentAtMs: now - 4 * 60_000,
        text: "Sounds great — **09:00 AM** works well on my end. Shared a quick voice recap too.",
        delivery: "read",
        reactions: [],
        mlsEpoch: 14,
      },
      {
        id: "seed-infra-4",
        conversationId: "conv-infra",
        senderAccount: myAccountId,
        senderHandle: myUsername,
        senderSeq: 4,
        sentAtMs: now - 2 * 60_000,
        text: "",
        delivery: "read",
        reactions: [],
        mlsEpoch: 14,
        media: {
          blobId: "voice-seed-1",
          kind: "voice_note",
          mimeType: "audio/ogg",
          fileName: "launch-recap.ogg",
          plaintextLen: 148_220,
          durationMs: 42_000,
        },
      },
    ],
    "conv-secret": [
      {
        id: "seed-sec-1",
        conversationId: "conv-secret",
        senderAccount: "maya",
        senderHandle: "maya",
        senderDisplayName: "Maya Lin",
        senderSeq: 1,
        sentAtMs: now - 18 * 60_000,
        text: "Sending the door code here so it clears automatically after an hour.",
        delivery: "read",
        ephemeralLabel: "42m remaining",
        reactions: [],
      },
      {
        id: "seed-sec-2",
        conversationId: "conv-secret",
        senderAccount: myAccountId,
        senderHandle: myUsername,
        senderSeq: 2,
        sentAtMs: now - 14 * 60_000,
        text: "Got it, thanks! I'll check the view-once photo before heading out.",
        delivery: "read",
        ephemeralLabel: "42m remaining",
        reactions: [],
      },
      {
        id: "seed-sec-3",
        conversationId: "conv-secret",
        senderAccount: "maya",
        senderHandle: "maya",
        senderDisplayName: "Maya Lin",
        senderSeq: 3,
        sentAtMs: now - 12 * 60_000,
        text: "",
        delivery: "delivered",
        ephemeralLabel: "42m remaining",
        reactions: [],
        media: {
          blobId: "viewonce-seed-1",
          kind: "image",
          mimeType: "image/png",
          fileName: "pass-photo.png",
          plaintextLen: 84_110,
          viewOnce: true,
          viewed: false,
        },
      },
    ],
    "conv-notes": [
      {
        id: "seed-notes-1",
        conversationId: "conv-notes",
        senderAccount: myAccountId,
        senderHandle: myUsername,
        senderSeq: 1,
        sentAtMs: now - 8 * 60_000,
        text: "Travel checklist: passport, charger, boarding pass, headphones.",
        delivery: "read",
        reactions: [],
      },
    ],
    "conv-sync": [
      {
        id: "seed-sync-1",
        conversationId: "conv-sync",
        senderAccount: "alex",
        senderHandle: "alex",
        senderDisplayName: "Alex Chen",
        senderSeq: 1,
        sentAtMs: now - 35 * 60_000,
        text: "Love the cleaner light theme contrast and floating navigation!",
        delivery: "read",
        reactions: [{ emoji: "👍", senderAccounts: ["maya"], reactedByMe: false }],
      },
    ],
    "conv-alex": [
      {
        id: "seed-alex-1",
        conversationId: "conv-alex",
        senderAccount: "alex",
        senderHandle: "alex",
        senderDisplayName: "Alex Chen",
        senderSeq: 1,
        sentAtMs: now - 90 * 60_000,
        text: "Are we still on for lunch at 12:30?",
        delivery: "read",
        reactions: [],
      },
    ],
    "conv-sam": [
      {
        id: "seed-sam-1",
        conversationId: "conv-sam",
        senderAccount: "sam",
        senderHandle: "sam",
        senderDisplayName: "Sam Taylor",
        senderSeq: 1,
        sentAtMs: now - 3 * 60 * 60_000,
        text: "Sent over the weekend cabin directions.",
        delivery: "read",
        reactions: [],
      },
    ],
  };
}

export function createInitialMembers(
  myAccountId: string,
  myUsername: string
): Record<string, UiGroupMember[]> {
  return {
    "conv-infra": [
      { accountId: "maya", username: "maya", displayName: "Maya Lin", role: "admin", online: true, verified: true },
      { accountId: "alex", username: "alex", displayName: "Alex Chen", role: "member", online: true, verified: true },
      { accountId: "sam", username: "sam", displayName: "Sam Taylor", role: "member", online: false, verified: true },
      { accountId: myAccountId, username: myUsername, role: "owner", online: true, verified: true },
    ],
  };
}

export function createInitialStories(
  myAccountId: string,
  myUsername: string,
  now = Date.now()
): UiStory[] {
  return [
    {
      id: "story-1",
      authorAccount: "maya",
      authorHandle: "maya",
      authorDisplayName: "Maya Lin",
      text: "Morning coffee before the Saturday release call.",
      createdAtMs: now - 25 * 60_000,
      expiresAtMs: now + 24 * 60 * 60_000,
      viewed: false,
    },
    {
      id: "story-2",
      authorAccount: "alex",
      authorHandle: "alex",
      authorDisplayName: "Alex Chen",
      text: "Clear skies over Golden Gate today.",
      createdAtMs: now - 2 * 60 * 60_000,
      expiresAtMs: now + 22 * 60 * 60_000,
      viewed: false,
    },
    {
      id: "story-3",
      authorAccount: "priya",
      authorHandle: "priya",
      authorDisplayName: "Priya Nair",
      text: "18km bike ride wrapped before 8 AM.",
      createdAtMs: now - 4 * 60 * 60_000,
      expiresAtMs: now + 20 * 60 * 60_000,
      viewed: true,
    },
    {
      id: "story-4",
      authorAccount: myAccountId,
      authorHandle: myUsername,
      authorDisplayName: "You",
      text: "Heads down preparing for the weekend launch.",
      createdAtMs: now - 10 * 60_000,
      expiresAtMs: now + 24 * 60 * 60_000,
      viewed: true,
    },
  ];
}

export function createInitialBroadcastLists(now = Date.now()): UiBroadcastList[] {
  return [
    {
      id: "bc-release",
      name: "Release Updates",
      description: "Milestone updates delivered privately.",
      recipientAccounts: ["maya", "alex", "sam", "priya"],
      recipientHandles: ["maya", "alex", "sam", "priya"],
      lastMessagePreview: "v2.4 goes live Saturday at 09:00 AM.",
      lastSentAtMs: now - 45 * 60_000,
    },
    {
      id: "bc-design",
      name: "Design Team",
      description: "Weekly critiques and visual drops.",
      recipientAccounts: ["maya", "alex"],
      recipientHandles: ["maya", "alex"],
      lastMessagePreview: "Shared the updated Light mode previews.",
      lastSentAtMs: now - 3 * 60 * 60_000,
    },
    {
      id: "bc-family",
      name: "Family & Friends",
      description: "Photos and trip plans.",
      recipientAccounts: ["sam", "priya"],
      recipientHandles: ["sam", "priya"],
      lastMessagePreview: "Dinner this Sunday at 6 PM?",
      lastSentAtMs: now - 24 * 60 * 60_000,
    },
  ];
}

export function createInitialBroadcastMessages(
  now = Date.now()
): Record<string, UiBroadcastMessage[]> {
  return {
    "bc-release": [
      {
        id: "bcm-1",
        listId: "bc-release",
        text: "Final QA checklist is closed. Let me know if anything comes up before Saturday.",
        sentAtMs: now - 4 * 60 * 60_000,
        recipientCount: 4,
        deliveredCount: 4,
        readCount: 4,
      },
      {
        id: "bcm-2",
        listId: "bc-release",
        text: "v2.4 goes live Saturday at 09:00 AM. Release notes are ready in the shared folder.",
        sentAtMs: now - 45 * 60_000,
        recipientCount: 4,
        deliveredCount: 4,
        readCount: 3,
      },
    ],
    "bc-design": [
      {
        id: "bcm-3",
        listId: "bc-design",
        text: "Shared the updated Light mode previews ahead of tomorrow's walkthrough.",
        sentAtMs: now - 3 * 60 * 60_000,
        recipientCount: 2,
        deliveredCount: 2,
        readCount: 2,
      },
    ],
    "bc-family": [
      {
        id: "bcm-4",
        listId: "bc-family",
        text: "Dinner this Sunday at 6 PM? Reply directly to let me know what you're bringing.",
        sentAtMs: now - 24 * 60 * 60_000,
        recipientCount: 2,
        deliveredCount: 2,
        readCount: 1,
      },
    ],
  };
}

export function createInitialCallHistory(now = Date.now()): UiCallHistoryItem[] {
  return [
    { id: "ch-1", peerHandle: "maya", peerName: "Maya Lin", direction: "incoming", kind: "video", timestampMs: now - 30 * 60_000, durationSecs: 256 },
    { id: "ch-2", peerHandle: "alex", peerName: "Alex Chen", direction: "missed", kind: "audio", timestampMs: now - 2 * 60 * 60_000, durationSecs: 0 },
    { id: "ch-3", peerHandle: "sam", peerName: "Sam Taylor", direction: "outgoing", kind: "audio", timestampMs: now - 5 * 60 * 60_000, durationSecs: 115 },
    { id: "ch-4", peerHandle: "product-launch", peerName: "Product Launch", direction: "incoming", kind: "group", timestampMs: now - 24 * 60 * 60_000, durationSecs: 1840 },
  ];
}

export function createInitialScheduledCalls(now = Date.now()): UiScheduledCall[] {
  return [
    { id: "sc-1", title: "Weekly Team Sync", roomLink: "stentor.app/call/team-sync", startsAtMs: now + 2 * 60 * 60_000, participantCount: 6 },
    { id: "sc-2", title: "Design Walkthrough", roomLink: "stentor.app/call/design-review", startsAtMs: now + 24 * 60 * 60_000, participantCount: 4 },
  ];
}

export function createInitialVaultItems(now = Date.now()): UiVaultItem[] {
  return [
    { id: "v-1", name: "product-roadmap-q1.pdf", category: "signed_pdfs", sizeBytes: 1_840_220, updatedAtMs: now - 2 * 60 * 60_000, verified: true },
    { id: "v-2", name: "backup-recovery-attestation.key", category: "keys", sizeBytes: 4_096, updatedAtMs: now - 24 * 60 * 60_000, verified: true },
    { id: "v-3", name: "launch-recap-voice-memo.ogg", category: "audio", sizeBytes: 612_400, updatedAtMs: now - 48 * 60 * 60_000, verified: true },
    { id: "v-4", name: "weekend-travel-notes.md", category: "documents", sizeBytes: 48_920, updatedAtMs: now - 4 * 24 * 60 * 60_000, verified: true },
  ];
}

export function stripMarkdownPreview(text: string): string {
  return text
    .replace(/```[\s\S]*?```/g, "[code]")
    .replace(/\*\*([^*]+)\*\*/g, "$1")
    .replace(/~~([^~]+)~~/g, "$1")
    .replace(/\*([^*]+)\*/g, "$1")
    .replace(/`([^`]+)`/g, "$1")
    .replace(/\[([^\]]+)\]\([^)]+\)/g, "$1")
    .replace(/\s+/g, " ")
    .trim();
}

export function toggleReactionLww(
  msg: UiMessage,
  emoji: string,
  myAccountId: string
): UiMessage {
  const existing = msg.reactions.find((r) => r.emoji === emoji);
  if (!existing) {
    return {
      ...msg,
      reactions: [
        ...msg.reactions,
        { emoji, senderAccounts: [myAccountId], reactedByMe: true },
      ],
    };
  }
  if (existing.reactedByMe) {
    const nextSenders = existing.senderAccounts.filter((id) => id !== myAccountId);
    return {
      ...msg,
      reactions:
        nextSenders.length === 0
          ? msg.reactions.filter((r) => r.emoji !== emoji)
          : msg.reactions.map((r) =>
              r.emoji === emoji
                ? { ...r, senderAccounts: nextSenders, reactedByMe: false }
                : r
            ),
    };
  }
  return {
    ...msg,
    reactions: msg.reactions.map((r) =>
      r.emoji === emoji
        ? { ...r, senderAccounts: [...r.senderAccounts, myAccountId], reactedByMe: true }
        : r
    ),
  };
}

export function applyPollVote(
  msg: UiMessage,
  optionId: string,
  myAccountId: string
): UiMessage {
  if (!msg.poll) return msg;
  return {
    ...msg,
    poll: {
      ...msg.poll,
      options: msg.poll.options.map((opt) => {
        const cleaned = opt.voterAccounts.filter((id) => id !== myAccountId);
        if (opt.id === optionId) {
          return { ...opt, voterAccounts: [...cleaned, myAccountId] };
        }
        return msg.poll!.multiSelect ? opt : { ...opt, voterAccounts: cleaned };
      }),
    },
  };
}

export function searchLocalMessages(
  query: string,
  conversations: UiConversation[],
  messagesByConv: Record<string, UiMessage[]>
): UiSearchResult[] {
  const q = query.trim().toLowerCase();
  if (!q) return [];
  const convMap = new Map(conversations.map((c) => [c.id, c]));
  const results: UiSearchResult[] = [];
  for (const [convId, msgs] of Object.entries(messagesByConv)) {
    const conv = convMap.get(convId);
    if (!conv) continue;
    for (const msg of msgs) {
      if (msg.deletedForEveryone) continue;
      if (
        msg.text.toLowerCase().includes(q) ||
        msg.senderHandle.toLowerCase().includes(q) ||
        (msg.media?.fileName.toLowerCase().includes(q) ?? false)
      ) {
        results.push({
          messageId: msg.id,
          conversationId: convId,
          conversationTitle: conv.title,
          senderHandle: msg.senderHandle,
          snippet: stripMarkdownPreview(msg.text) || msg.media?.fileName || "",
          sentAtMs: msg.sentAtMs,
        });
      }
    }
  }
  return results.sort((a, b) => b.sentAtMs - a.sentAtMs);
}

export function deriveSafetyNumber(a: string, b: string): string {
  const seed = [a, b].sort().join(":");
  let h = 2166136261;
  const groups: string[] = [];
  for (let g = 0; g < 12; g += 1) {
    for (let i = 0; i < seed.length; i += 1) {
      h ^= seed.charCodeAt(i) + g;
      h = Math.imul(h, 16777619);
    }
    groups.push(String(Math.abs(h) % 100_000).padStart(5, "0"));
  }
  return groups.join(" ");
}
