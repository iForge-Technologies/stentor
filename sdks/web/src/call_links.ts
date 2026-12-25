/**
 * `@stentor/web/call_links` — Shareable call link types and Web Crypto helpers.
 *
 * Uses `crypto.getRandomValues` and `crypto.subtle.digest("SHA-256")` so raw
 * opaque meeting tokens are returned once on creation and never persisted.
 */

export interface CallLinkPolicy {
  allowGuests: boolean;
  requireApproval: boolean;
  expiresAtMs: number | null;
  maxParticipants: number;
  video: boolean;
}

export interface CallLinkRecord {
  id: string;
  label: string;
  shortCode: string;
  tokenHash: string;
  policy: CallLinkPolicy;
  creatorAccount: string;
  createdAtMs: number;
  revoked: boolean;
  activeParticipants: number;
  waitingRoom: string[];
}

export interface GeneratedCallLink {
  link: CallLinkRecord;
  rawToken: string;
  shareUrl: string;
}

export const MAX_CALL_LINK_PARTICIPANTS = 250;

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** Validate a {@link CallLinkPolicy} before link creation. */
export function validateCallLinkPolicy(policy: CallLinkPolicy): void {
  if (
    !Number.isInteger(policy.maxParticipants) ||
    policy.maxParticipants < 1 ||
    policy.maxParticipants > MAX_CALL_LINK_PARTICIPANTS
  ) {
    throw new Error(
      `maxParticipants must be between 1 and ${MAX_CALL_LINK_PARTICIPANTS}`
    );
  }
}

/** Compute domain-separated SHA-256 hex digest matching `stentor_crypto::token`. */
export async function hashCallLinkToken(rawToken: string): Promise<string> {
  const prefix = new TextEncoder().encode("stentor:token:v1:");
  const body = new TextEncoder().encode(rawToken);
  const merged = new Uint8Array(prefix.length + body.length);
  merged.set(prefix, 0);
  merged.set(body, prefix.length);
  const digest = await crypto.subtle.digest("SHA-256", merged);
  return toHex(new Uint8Array(digest));
}

/**
 * Generate a new shareable call link using Web Crypto CSPRNG.
 * Only the SHA-256 hash (`tokenHash`) is placed on the stored `link` record.
 */
export async function generateCallLink(params: {
  id: string;
  label: string;
  creatorAccount: string;
  policy: CallLinkPolicy;
  baseUrl?: string;
  nowMs?: number;
}): Promise<GeneratedCallLink> {
  validateCallLinkPolicy(params.policy);
  const randomBytes = new Uint8Array(32);
  crypto.getRandomValues(randomBytes);
  const rawToken = `cl_${toBase64Url(randomBytes)}`;
  const tokenHash = await hashCallLinkToken(rawToken);
  const shortCode = `${tokenHash.slice(0, 4)}-${tokenHash.slice(4, 8)}`;
  const baseUrl = (params.baseUrl ?? "https://chat.example.com").replace(/\/$/, "");
  return {
    link: {
      id: params.id,
      label: params.label,
      shortCode,
      tokenHash,
      policy: params.policy,
      creatorAccount: params.creatorAccount,
      createdAtMs: params.nowMs ?? Date.now(),
      revoked: false,
      activeParticipants: 0,
      waitingRoom: [],
    },
    rawToken,
    shareUrl: `${baseUrl}/call/${shortCode}`,
  };
}
