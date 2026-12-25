/**
 * @stentor/web — Phase 2 client SDK.
 *
 * Mirrors the target DX from `plan.md` §6.12. Real MLS E2EE arrives in Phase 3;
 * Phase 2 transmits opaque payloads over the WebSocket gateway.
 */

export interface StentorAuthResponse {
  account_id: string;
  username: string;
  device_id: string;
  device_token: string;
  expires_at_ms: number;
}

export interface StentorAccountLookup {
  account_id: string;
  username: string;
}

export interface StentorConfig {
  /** Base HTTP URL of the Stentor server (e.g. http://127.0.0.1:8443). */
  httpUrl: string;
  /** Optional explicit WebSocket URL (derived from httpUrl if omitted). */
  wsUrl?: string;
}

export interface StoreLockStatus {
  locked: boolean;
  leader: boolean;
}

/**
 * Acquire an exclusive cross-tab store lock per ADR-0004 using W3C Web Locks.
 * Prevents two tabs from double-opening an OPFS SyncAccessHandle store.
 */
export async function acquireStoreLock(
  lockName = "stentor-store-lock",
  onAcquired?: () => Promise<void>
): Promise<StoreLockStatus> {
  if (typeof navigator === "undefined" || !("locks" in navigator)) {
    return { locked: false, leader: true };
  }
  return new Promise<StoreLockStatus>((resolve) => {
    void navigator.locks.request(lockName, { ifAvailable: true }, async (lock) => {
      if (!lock) {
        resolve({ locked: false, leader: false });
        return;
      }
      resolve({ locked: true, leader: true });
      if (onAcquired) {
        await onAcquired();
      }
    });
  });
}

import {
  fetchCiphertextRange,
  uploadEncryptedBlob,
  type BlobFinalizeResponse,
  type FetchCiphertextRangeOptions,
  type FetchCiphertextRangeResult,
  type UploadEncryptedBlobOptions,
} from "./media";
import {
  fetchTurnCredentials,
  type FetchTurnCredentialsOptions,
  type TurnCredentialsResponse,
} from "./calls";

export * from "./media";
export * from "./calls";
export * from "./group_calls";
export * from "./rich_messaging";
export * from "./channels";
export * from "./communities";
export * from "./call_links";
export * from "./wasm";

/** Minimal REST helper for Phase 1–2 auth & handle lookup. */
export class StentorClient {
  public readonly httpUrl: string;
  public readonly wsUrl: string;
  private token: string | null = null;

  constructor(cfg: StentorConfig) {
    this.httpUrl = cfg.httpUrl.replace(/\/$/, "");
    this.wsUrl =
      cfg.wsUrl ??
      this.httpUrl.replace(/^http/, "ws").replace(/\/$/, "") + "/v1/ws";
  }

  public setToken(token: string): void {
    this.token = token;
  }

  public async health(): Promise<{ status: string }> {
    const res = await fetch(`${this.httpUrl}/healthz`);
    if (!res.ok) throw new Error(`healthz failed: ${res.status}`);
    return (await res.json()) as { status: string };
  }

  public async register(
    username: string,
    password: string,
    deviceLabel = "web-pwa",
    inviteCode?: string
  ): Promise<StentorAuthResponse> {
    const res = await fetch(`${this.httpUrl}/v1/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username,
        password,
        device_label: deviceLabel,
        invite_code: inviteCode,
      }),
    });
    if (!res.ok) {
      throw new Error(await res.text());
    }
    const data = (await res.json()) as StentorAuthResponse;
    this.token = data.device_token;
    return data;
  }

  public async login(
    username: string,
    password: string,
    deviceLabel = "web-pwa"
  ): Promise<StentorAuthResponse> {
    const res = await fetch(`${this.httpUrl}/v1/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        username,
        password,
        device_label: deviceLabel,
      }),
    });
    if (!res.ok) {
      throw new Error(await res.text());
    }
    const data = (await res.json()) as StentorAuthResponse;
    this.token = data.device_token;
    return data;
  }

  public async lookupAccount(username: string): Promise<StentorAccountLookup> {
    if (!this.token) throw new Error("not authenticated");
    const res = await fetch(
      `${this.httpUrl}/v1/accounts/${encodeURIComponent(username)}`,
      { headers: { Authorization: `Bearer ${this.token}` } }
    );
    if (!res.ok) throw new Error(await res.text());
    return (await res.json()) as StentorAccountLookup;
  }

  public async uploadEncryptedBlob(
    opts: Omit<UploadEncryptedBlobOptions, "httpUrl" | "token"> & {
      token?: string;
    }
  ): Promise<BlobFinalizeResponse> {
    return uploadEncryptedBlob({
      ...opts,
      httpUrl: this.httpUrl,
      token: opts.token ?? this.token ?? undefined,
    });
  }

  public async fetchCiphertextRange(
    opts: Omit<FetchCiphertextRangeOptions, "httpUrl" | "token"> & {
      token?: string;
    }
  ): Promise<FetchCiphertextRangeResult> {
    return fetchCiphertextRange({
      ...opts,
      httpUrl: this.httpUrl,
      token: opts.token ?? this.token ?? undefined,
    });
  }

  public async fetchTurnCredentials(
    opts: FetchTurnCredentialsOptions = {}
  ): Promise<TurnCredentialsResponse> {
    if (!this.token) throw new Error("not authenticated");
    return fetchTurnCredentials(this.httpUrl, this.token, opts);
  }
}
