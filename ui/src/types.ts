/**
 * Shared TypeScript domain models for `@stentor/ui` (2027 Spatial Messenger).
 *
 * Pure UI data contracts — zero crypto or network implementation leaks here.
 */

export type { StentorThemeId, StentorThemeSpec, ThemeMode } from "./themes";

export type AppSection =
  | "chats"
  | "calls"
  | "broadcast"
  | "communities"
  | "settings";

export interface StentorBranding {
  name: string;
  tagline?: string;
  logoUrl?: string;
}

export interface StentorAuthOptions {
  allowServerOverride?: boolean;
  methods?: ("account" | "phone" | "email" | "passkey")[];
  showRecoveryLink?: boolean;
  defaultMode?: "signin" | "register";
}

export type SyncStatus =
  | "synced"
  | "syncing"
  | "reconnecting"
  | "offline"
  | "error";

export type DeliveryState =
  | "sending"
  | "sent"
  | "delivered"
  | "read"
  | "failed";

export interface UiSession {
  accountId: string;
  username: string;
  deviceId: string;
  token: string;
  serverUrl: string;
}

export interface UiWorkspace {
  id: string;
  name: string;
  shortCode: string;
  unreadCount: number;
  icon: "engineering" | "leadership" | "design" | "dev" | "general";
}

export interface UiDevice {
  deviceId: string;
  label: string;
  createdAtMs: number;
  lastActiveMs: number;
  current: boolean;
  verified: boolean;
  primary?: boolean;
  platform?: "desktop" | "mobile" | "web";
}

export interface UiContact {
  accountId: string;
  username: string;
  displayName?: string;
  about?: string;
  avatarUrl?: string;
  online?: boolean;
  lastSeenMs?: number | null;
  verified?: boolean;
  blocked?: boolean;
}

export interface UiReaction {
  emoji: string;
  senderAccounts: string[];
  reactedByMe: boolean;
}

export interface UiLinkPreview {
  url: string;
  title: string;
  description?: string;
  domain: string;
}

export interface UiPollOption {
  id: string;
  label: string;
  voterAccounts: string[];
}

export interface UiPoll {
  question: string;
  options: UiPollOption[];
  multiSelect?: boolean;
  closed?: boolean;
  closesInLabel?: string;
}

export interface UiLocationPayload {
  latitude: number;
  longitude: number;
  label?: string;
  liveUntilMs?: number;
}

export interface UiContactCard {
  accountId: string;
  username: string;
  displayName: string;
}

export interface UiStickerPayload {
  id: string;
  pack: string;
  label: string;
  url?: string;
  kind: "sticker" | "gif";
}

export interface UiMediaAttachment {
  blobId: string;
  kind: "image" | "video" | "audio" | "voice_note" | "document";
  mimeType: string;
  fileName: string;
  plaintextLen: number;
  durationMs?: number;
  width?: number;
  height?: number;
  waveform?: number[];
  blurhash?: string;
  thumbnailUrl?: string;
  srcUrl?: string;
  forwarded?: boolean;
  viewOnce?: boolean;
  viewed?: boolean;
}

export interface UiReceiptInfo {
  accountId: string;
  username: string;
  deliveredAtMs?: number;
  readAtMs?: number;
}

export interface UiMessage {
  id: string;
  conversationId: string;
  senderAccount: string;
  senderHandle: string;
  senderDisplayName?: string;
  senderSeq: number;
  sentAtMs: number;
  text: string;
  delivery: DeliveryState;
  edited?: boolean;
  editedAtMs?: number;
  deletedForEveryone?: boolean;
  forwarded?: boolean;
  pinned?: boolean;
  starred?: boolean;
  replyTo?: {
    messageId: string;
    senderHandle: string;
    snippet: string;
  };
  mentions?: string[];
  reactions: UiReaction[];
  linkPreview?: UiLinkPreview;
  poll?: UiPoll;
  media?: UiMediaAttachment;
  location?: UiLocationPayload;
  contactCard?: UiContactCard;
  sticker?: UiStickerPayload;
  disappearsAtMs?: number;
  ephemeralLabel?: string;
  mlsEpoch?: number;
  receipts?: UiReceiptInfo[];
  decryptFailed?: boolean;
}

export interface UiConversation {
  id: string;
  workspaceId?: string;
  kind: "direct" | "group" | "broadcast";
  title: string;
  handle: string;
  avatarUrl?: string;
  lastMessagePreview: string;
  lastMessageAtMs: number;
  unreadCount: number;
  online?: boolean;
  lastSeenMs?: number | null;
  muted?: boolean;
  archived?: boolean;
  pinned?: boolean;
  labels: string[];
  draft?: string;
  mlsEpoch?: number;
  memberCount: number;
  disappearingTtlSecs?: number;
  secretMode?: boolean;
  verified?: boolean;
  inviteLink?: string;
}

export interface UiGroupMember {
  accountId: string;
  username: string;
  displayName?: string;
  role: "owner" | "admin" | "member";
  online?: boolean;
  verified?: boolean;
}

export interface UiGroupPermissions {
  onlyAdminsCanAdd: boolean;
  autoRekeyOnChange: boolean;
  epochRetentionDays: number;
}

export interface UiSearchResult {
  messageId: string;
  conversationId: string;
  conversationTitle: string;
  senderHandle: string;
  snippet: string;
  sentAtMs: number;
}

export interface UiUploadProgress {
  id: string;
  fileName: string;
  transferredBytes: number;
  totalBytes: number;
  status: "encrypting" | "uploading" | "done" | "error";
  error?: string;
}

export type PrivacyAudience = "everyone" | "contacts" | "nobody";

export interface UiProfile {
  displayName: string;
  about: string;
  avatarUrl?: string;
  avatarBlobId?: string;
}

export interface UiPrivacySettings {
  lastSeen: PrivacyAudience;
  avatar: PrivacyAudience;
  readReceipts: boolean;
  whoCanAddToGroups: PrivacyAudience;
  whoCanCall: PrivacyAudience;
  disappearingDefaultSecs?: number;
  turnRelayOnly?: boolean;
  reduceGlass?: boolean;
}

export interface UiStory {
  id: string;
  authorAccount: string;
  authorHandle: string;
  authorDisplayName?: string;
  text: string;
  createdAtMs: number;
  expiresAtMs: number;
  viewed: boolean;
}

export interface UiBroadcastList {
  id: string;
  name: string;
  description?: string;
  recipientAccounts: string[];
  recipientHandles?: string[];
  lastMessagePreview?: string;
  lastSentAtMs?: number;
}

export interface UiBroadcastMessage {
  id: string;
  listId: string;
  text: string;
  sentAtMs: number;
  recipientCount: number;
  deliveredCount: number;
  readCount: number;
}

export interface UiCallHistoryItem {
  id: string;
  peerHandle: string;
  peerName: string;
  direction: "incoming" | "outgoing" | "missed";
  kind: "audio" | "video" | "group";
  timestampMs: number;
  durationSecs: number;
}

export interface UiScheduledCall {
  id: string;
  title: string;
  roomLink: string;
  startsAtMs: number;
  participantCount: number;
}

export interface UiVaultItem {
  id: string;
  name: string;
  category: "documents" | "audio" | "keys" | "signed_pdfs";
  sizeBytes: number;
  updatedAtMs: number;
  verified: boolean;
}

export interface UiRemoteVideoTile {
  key: string;
  peerId: string;
  label?: string;
  kind: "audio" | "video" | "screen";
  contentHint: string;
  stream: MediaStream;
  trackId: string;
  speaking?: boolean;
  pinned?: boolean;
}

export interface UiCommandItem {
  id: string;
  group: "Jump To" | "Actions";
  label: string;
  subtitle?: string;
  shortcut?: string;
  icon?: string;
  onSelect: () => void;
}

/* ── Phase 11: Broadcast Channels, Communities & Shareable Call Links ───── */

export interface UiChannelReaction {
  label: string;
  count: number;
  reactedByMe: boolean;
}

export interface UiChannelPost {
  id: string;
  channelId: string;
  authorHandle: string;
  title: string;
  body: string;
  publishedAtLabel: string;
  publishedAtMs: number;
  viewCount: number;
  isLatest?: boolean;
  reactions: UiChannelReaction[];
}

export interface UiChannel {
  id: string;
  handle: string;
  title: string;
  description: string;
  verified?: boolean;
  subscriberCount: number;
  unreadCount: number;
  muted?: boolean;
  subscribed?: boolean;
  lastPostAtLabel?: string;
  canPublish?: boolean;
  iconKind?: "engineering" | "release" | "design" | "security";
}

export type UiCommunityRole = "owner" | "admin" | "moderator" | "member";

export interface UiCommunityRoom {
  id: string;
  name: string;
  description: string;
  unreadCount: number;
  memberCount: number;
  activeCount?: number;
  encrypted?: boolean;
  isAnnouncement?: boolean;
  lastActivityLabel?: string;
}

export interface UiCommunityMember {
  accountId: string;
  displayName: string;
  handle: string;
  avatarUrl?: string;
  role: UiCommunityRole;
}

export interface UiCommunity {
  id: string;
  name: string;
  description: string;
  memberCount: number;
  myRole: UiCommunityRole;
  announcementChannelName?: string;
  announcementSubtitle?: string;
  announcementUnreadCount?: number;
  announcementLastLabel?: string;
  rooms: UiCommunityRoom[];
  members: UiCommunityMember[];
}

export type UiCallLinkExpiry = "24h" | "7d" | "never";

export interface UiCallLink {
  id: string;
  label: string;
  shortCode: string;
  shareUrl: string;
  video: boolean;
  allowGuests: boolean;
  requireApproval: boolean;
  expiry: UiCallLinkExpiry;
  expiresLabel: string;
  maxParticipants: number;
  activeParticipants: number;
  revoked?: boolean;
}
