/**
 * E2EE rich messaging payload types, safe-markdown AST types, SSRF preview
 * URL validation helper, local search types, profile/privacy helpers, and
 * resumable history-sync types mirroring `stentor-client-core` (§5.2, §6.5).
 *
 * Blind-server invariant: all payloads described here travel strictly inside
 * `SendRequest.ciphertext` / `Deliver.ciphertext`. Search queries, drafts,
 * profiles, reactions, edits, deletes, and polls are never sent in plaintext.
 */

export const DEFAULT_EDIT_WINDOW_MS = 15 * 60 * 1000;
export const GROUP_RECEIPT_CAP = 64;
export const STORY_TTL_MS = 24 * 60 * 60 * 1000;
export const MAX_PREVIEW_URL_BYTES = 2048;

export type MarkdownNode =
  | { kind: "text"; text: string }
  | { kind: "bold"; children: MarkdownNode[] }
  | { kind: "italic"; children: MarkdownNode[] }
  | { kind: "strike"; children: MarkdownNode[] }
  | { kind: "inline_code"; code: string }
  | { kind: "code_block"; lang: string | null; code: string }
  | { kind: "link"; label: string; url: string }
  | { kind: "mention"; handle: string }
  | { kind: "quote"; children: MarkdownNode[] }
  | { kind: "bullet_item"; children: MarkdownNode[] }
  | { kind: "ordered_item"; index: number; children: MarkdownNode[] }
  | { kind: "line_break" };

export interface ValidatedUrl {
  normalized: string;
  scheme: "http" | "https";
  host: string;
  port: number;
  path_and_query: string;
}

export interface ReplyQuote {
  target_msg_id: string;
  sender_account: string;
  snippet: string;
}

export interface LinkPreview {
  url: string;
  title?: string | null;
  description?: string | null;
  site_name?: string | null;
  thumbnail_blob_id?: string | null;
}

export interface RichMediaRef {
  blob_id: string;
  kind: "image" | "video" | "audio" | "voice_note" | "document" | string;
  mime_type: string;
  file_name: string;
  size_bytes: number;
  width?: number | null;
  height?: number | null;
  duration_ms?: number | null;
  waveform?: number[] | null;
  blurhash?: string | null;
  thumbnail_b64?: string | null;
  forwarded: boolean;
  /** Client-enforced honor system; cannot prevent OS screenshots or external capture. */
  view_once: boolean;
}

export interface PollOption {
  id: string;
  label: string;
}

export interface LwwFlag<T> {
  value: T;
  sender_seq: number;
  client_ts_ms: number;
}

export interface AccountDataPatch {
  pinned_conversations?: Record<string, LwwFlag<boolean>>;
  pinned_messages?: Record<string, LwwFlag<boolean>>;
  starred_messages?: Record<string, LwwFlag<boolean>>;
  archived_conversations?: Record<string, LwwFlag<boolean>>;
  muted_until_ms?: Record<string, LwwFlag<number | null>>;
  labels?: Record<string, LwwFlag<string[]>>;
  drafts?: Record<string, LwwFlag<string | null>>;
}

export type RichPayload =
  | {
      type: "text";
      body: string;
      mentions?: string[];
      reply_to?: ReplyQuote | null;
      link_preview?: LinkPreview | null;
      forwarded?: boolean;
      disappearing_ttl_ms?: number | null;
    }
  | {
      type: "media";
      attachment: RichMediaRef;
      caption?: string | null;
      reply_to?: ReplyQuote | null;
      forwarded?: boolean;
      view_once?: boolean;
      disappearing_ttl_ms?: number | null;
    }
  | {
      type: "reaction";
      target_msg_id: string;
      emoji: string;
      remove?: boolean;
    }
  | {
      type: "edit";
      target_msg_id: string;
      new_body: string;
      mentions?: string[];
    }
  | {
      type: "delete_for_everyone";
      target_msg_id: string;
      signature_b64: string;
      reason?: string | null;
    }
  | {
      type: "poll_create";
      question: string;
      options: PollOption[];
      allows_multiple?: boolean;
      closes_at_ms?: number | null;
    }
  | {
      type: "poll_vote";
      poll_msg_id: string;
      option_ids: string[];
    }
  | {
      type: "location";
      latitude: number;
      longitude: number;
      label?: string | null;
      live?: boolean;
      expires_at_ms?: number | null;
      accuracy_m?: number | null;
    }
  | {
      type: "contact_card";
      display_name: string;
      handle?: string | null;
      account_id?: string | null;
      note?: string | null;
    }
  | {
      type: "sticker";
      blob_id: string;
      pack_id: string;
      emoji_alt: string;
      animated?: boolean;
      width: number;
      height: number;
    }
  | {
      type: "gif";
      blob_id: string;
      width: number;
      height: number;
      alt_text: string;
      loop_count?: number;
    }
  | {
      type: "story";
      story_id: string;
      body?: string | null;
      media?: RichMediaRef | null;
      background_token?: string | null;
      expires_at_ms: number;
    }
  | {
      type: "broadcast";
      list_id: string;
      inner_payload: RichPayload;
    }
  | {
      type: "account_data_sync";
      state: AccountDataPatch;
    };

export interface RichEnvelope {
  msg_id: string;
  conversation_id: string;
  sender_account: string;
  sender_seq: number;
  client_ts_ms: number;
  mls_epoch?: number | null;
  payload: RichPayload;
}

export type ApplyOutcome =
  | { status: "applied"; msg_id: string }
  | { status: "updated"; msg_id: string }
  | { status: "tombstoned"; msg_id: string }
  | { status: "ignored"; reason: string };

export interface TombstoneRecord {
  deleted_by: string;
  signature_b64: string;
  sender_seq: number;
  client_ts_ms: number;
  reason?: string | null;
}

export interface ReactionSummary {
  emoji: string;
  senders: string[];
}

export interface PollOptionTally {
  id: string;
  label: string;
  voters: string[];
}

export interface ResolvedMessage {
  msg_id: string;
  conversation_id: string;
  sender_account: string;
  sender_seq: number;
  sent_ts_ms: number;
  mls_epoch?: number | null;
  tombstoned: boolean;
  tombstone?: TombstoneRecord | null;
  edited: boolean;
  edited_at_ms?: number | null;
  forwarded: boolean;
  expires_at_ms?: number | null;
  payload?: RichPayload | null;
  reactions: ReactionSummary[];
  poll_tallies: PollOptionTally[];
}

export interface ReceiptEntry {
  account_id: string;
  delivered_at_ms: number | null;
  read_at_ms: number | null;
}

export interface MessageInfo {
  msg_id: string;
  member_count: number;
  receipts_enabled: boolean;
  receipts: ReceiptEntry[];
  notice: string | null;
}

export interface SearchDocument {
  msg_id: string;
  conversation_id: string;
  sender_account: string;
  body_text: string;
  client_ts_ms: number;
}

export interface SearchHit {
  msg_id: string;
  conversation_id: string;
  sender_account: string;
  client_ts_ms: number;
  score: number;
  snippet: string;
  matched_terms: string[];
}

export type Visibility = "everyone" | "contacts" | "nobody";

export interface EncryptedProfile {
  account_id: string;
  display_name: string;
  about: string;
  avatar_blob_id?: string | null;
  updated_at_ms: number;
  sender_seq: number;
}

export interface PrivacySettings {
  last_seen: Visibility;
  avatar: Visibility;
  read_receipts: boolean;
  who_can_add_to_groups: Visibility;
  who_can_call: Visibility;
  updated_at_ms: number;
  sender_seq: number;
}

export interface AbuseReport {
  report_id: string;
  reported_account: string;
  conversation_id?: string | null;
  target_msg_id?: string | null;
  reason: "spam" | "harassment" | "impersonation" | "illegal_content" | "other";
  note?: string | null;
  franking_commitment_hex?: string | null;
  franking_revealed_plaintext?: string | null;
  created_at_ms: number;
}

export type HistorySyncState =
  | "idle"
  | "receiving"
  | "complete"
  | "cancelled"
  | "expired"
  | "failed";

export interface SyncChunk {
  session_id: string;
  chunk_index: number;
  total_chunks: number;
  payload: Uint8Array;
  chunk_sha256_hex: string;
  total_sha256_hex: string;
  total_bytes: number;
}

export interface SyncCursor {
  session_id: string;
  next_contiguous_chunk: number;
  missing_chunks: number[];
  received_chunks: number;
  total_chunks: number;
  received_bytes: number;
  total_bytes: number;
}

/** Return default balanced privacy settings mirroring `stentor-client-core`. */
export function defaultPrivacySettings(): PrivacySettings {
  return {
    last_seen: "contacts",
    avatar: "everyone",
    read_receipts: true,
    who_can_add_to_groups: "everyone",
    who_can_call: "everyone",
    updated_at_ms: 0,
    sender_seq: 0,
  };
}

/** Pure-TS visibility evaluator matching `stentor_client_core::profile`. */
export function shouldShareLastSeen(
  settings: PrivacySettings,
  isContact: boolean
): boolean {
  if (settings.last_seen === "everyone") return true;
  if (settings.last_seen === "contacts") return isContact;
  return false;
}

/** Compute effective `last_seen_ms` (`0` when hidden by privacy settings). */
export function effectiveLastSeenMs(
  settings: PrivacySettings,
  isContact: boolean,
  actualLastSeenMs: number
): number {
  return shouldShareLastSeen(settings, isContact) ? actualLastSeenMs : 0;
}

/** Build a `MessageInfo` summary enforcing `GROUP_RECEIPT_CAP = 64`. */
export function buildMessageInfo(
  msgId: string,
  memberCount: number,
  receipts: ReceiptEntry[]
): MessageInfo {
  if (memberCount > GROUP_RECEIPT_CAP) {
    return {
      msg_id: msgId,
      member_count: memberCount,
      receipts_enabled: false,
      receipts: [],
      notice: `Individual receipts are disabled for groups above ${GROUP_RECEIPT_CAP} members to avoid O(N²) mailbox amplification.`,
    };
  }
  return {
    msg_id: msgId,
    member_count: memberCount,
    receipts_enabled: true,
    receipts,
    notice: null,
  };
}

/** Clone a media reference for forward-by-reference (no blob re-upload). */
export function forwardMediaByReference(att: RichMediaRef): RichMediaRef {
  return { ...att, forwarded: true };
}

/**
 * Lightweight client-side preview URL validator mirroring the Rust SSRF rules.
 * Prefer `validatePreviewUrl` from the loaded WASM module for full canonical parity.
 */
export function isSafeHttpPreviewUrl(rawUrl: string): boolean {
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > MAX_PREVIEW_URL_BYTES) return false;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return false;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
  if (parsed.username || parsed.password) return false;
  if (parsed.port && parsed.port !== "80" && parsed.port !== "443") return false;
  const host = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase();
  if (!host) return false;
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host === "metadata.google.internal" ||
    host === "169.254.169.254" ||
    host === "::1" ||
    host === "0.0.0.0"
  ) {
    return false;
  }
  // Block common RFC 1918 / link-local / CGNAT IPv4 literals.
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (m) {
    const a = Number(m[1]);
    const b = Number(m[2]);
    if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
  }
  if (host.startsWith("fc") || host.startsWith("fd") || host.startsWith("fe80:") || host.startsWith("::ffff:")) {
    return false;
  }
  return true;
}
