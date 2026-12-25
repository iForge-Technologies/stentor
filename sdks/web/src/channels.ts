/**
 * `@stentor/web/channels` — Broadcast channel types & local validation helpers.
 */

export type ChannelRole = "subscriber" | "admin" | "owner";

export interface ChannelRecord {
  id: string;
  handle: string;
  title: string;
  description: string;
  verified: boolean;
  subscriberCount: number;
  muted: boolean;
  subscribed: boolean;
  unreadCount: number;
  creatorAccount: string;
  createdAtMs: number;
}

export interface ChannelPostRecord {
  id: string;
  channelId: string;
  authorAccount: string;
  title: string;
  body: string;
  publishedAtMs: number;
  viewCount: number;
  reactions: Record<string, string[]>;
  isLatest: boolean;
}

export const MIN_CHANNEL_HANDLE_LEN = 3;
export const MAX_CHANNEL_HANDLE_LEN = 32;

/**
 * Validate a broadcast channel handle slug (mirrors `stentor_client_core::validate_channel_handle`).
 */
export function validateChannelHandle(raw: string): string {
  const trimmed = raw.trim().replace(/^@/, "");
  if (
    trimmed.length < MIN_CHANNEL_HANDLE_LEN ||
    trimmed.length > MAX_CHANNEL_HANDLE_LEN
  ) {
    throw new Error(
      `Invalid channel handle "${raw}": length must be ${MIN_CHANNEL_HANDLE_LEN}-${MAX_CHANNEL_HANDLE_LEN}`
    );
  }
  if (!/^[a-z0-9][a-z0-9_-]*[a-z0-9]$/.test(trimmed)) {
    throw new Error(
      `Invalid channel handle "${raw}": use lowercase ASCII alphanumeric, "-" or "_"`
    );
  }
  if (/[-_]{2}/.test(trimmed)) {
    throw new Error(
      `Invalid channel handle "${raw}": consecutive separators are not allowed`
    );
  }
  return trimmed;
}

/** Return `true` when the given channel role may publish new broadcast posts. */
export function channelRoleCanPublish(role: ChannelRole): boolean {
  return role === "owner" || role === "admin";
}
