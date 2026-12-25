export type AdminRole = "admin" | "operator";

export interface StorageStats {
  accounts_total: number;
  accounts_disabled: number;
  devices_active: number;
  mailbox_pending: number;
  blobs_finalized: number;
  blob_bytes_total: number;
  push_registrations: number;
  audit_entries: number;
}

export interface AdminQuotas {
  max_group_size: number;
  group_receipt_cap: number;
  max_blob_mb: number;
  account_quota_mb: number;
  rate_limit_per_sec: number;
  rate_limit_burst: number;
  max_connections: number;
  max_rooms: number;
  max_participants_per_room: number;
  max_frame_bytes: number;
}

export interface AdminStatsResponse {
  status: string;
  role: AdminRole;
  storage_backend: string;
  active_ws_connections: number;
  active_calls: number;
  sfu_rooms_active: number;
  sfu_peers_active: number;
  sfu_tracks_active: number;
  storage: StorageStats;
  quotas: AdminQuotas;
  admin_max_audit_entries: number;
}

export interface AdminUserSummary {
  id: string;
  username: string;
  disabled: boolean;
  created_at_ms: number;
  device_count: number;
  active_device_count: number;
}

export interface DeleteUserResponse {
  deleted: boolean;
  devices_deleted: number;
  mailbox_rows_deleted: number;
  push_tokens_deleted: number;
  blob_refs_deleted: number;
  blobs_purged: number;
}

export interface AdminInviteSummary {
  id: string;
  code_hash_prefix: string;
  max_uses: number;
  uses: number;
  expires_at_ms: number;
  created_at_ms: number;
  expired: boolean;
}

export interface CreateInviteResponse {
  invite_code: string;
  max_uses: number;
  ttl_hours: number;
}

export interface AuditLogEntry {
  id: string;
  actor_kind: string;
  actor_id: string;
  action: string;
  target_kind: string;
  target_id: string;
  detail_json: string;
  prev_hash: string;
  entry_hash: string;
  created_at_ms: number;
}

export interface AdminAuditResponse {
  entries: AuditLogEntry[];
  count: number;
}

const TOKEN_SESSION_KEY = "stentor.admin.bearer_token";
const BASE_URL_SESSION_KEY = "stentor.admin.base_url";

/** Read the bearer token from sessionStorage only (never localStorage or URL query). */
export function loadSessionToken(): string {
  try {
    return window.sessionStorage.getItem(TOKEN_SESSION_KEY) ?? "";
  } catch {
    return "";
  }
}

export function saveSessionToken(token: string): void {
  try {
    if (token.trim()) {
      window.sessionStorage.setItem(TOKEN_SESSION_KEY, token.trim());
    } else {
      window.sessionStorage.removeItem(TOKEN_SESSION_KEY);
    }
  } catch {
    // Ignore storage errors in restricted contexts.
  }
}

export function loadSessionBaseUrl(): string {
  try {
    return window.sessionStorage.getItem(BASE_URL_SESSION_KEY) ?? "";
  } catch {
    return "";
  }
}

export function saveSessionBaseUrl(baseUrl: string): void {
  try {
    const cleaned = baseUrl.trim().replace(/\/+$/, "");
    if (cleaned) {
      window.sessionStorage.setItem(BASE_URL_SESSION_KEY, cleaned);
    } else {
      window.sessionStorage.removeItem(BASE_URL_SESSION_KEY);
    }
  } catch {
    // Ignore storage errors.
  }
}

export class AdminApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "AdminApiError";
    this.status = status;
  }
}

async function request<T>(
  baseUrl: string,
  token: string,
  path: string,
  init?: RequestInit,
): Promise<T> {
  const url = `${baseUrl.replace(/\/+$/, "")}${path}`;
  const headers: Record<string, string> = {
    Authorization: `Bearer ${token}`,
  };
  if (init?.body !== undefined) {
    headers["Content-Type"] = "application/json";
  }

  const res = await fetch(url, {
    ...init,
    headers: {
      ...headers,
      ...(init?.headers as Record<string, string> | undefined),
    },
    referrerPolicy: "no-referrer",
  });

  if (res.status === 204) {
    return undefined as T;
  }

  const text = await res.text();
  let parsed: unknown = null;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = null;
    }
  }

  if (!res.ok) {
    const detail =
      parsed &&
      typeof parsed === "object" &&
      "error" in parsed &&
      typeof (parsed as { error: unknown }).error === "string"
        ? (parsed as { error: string }).error
        : `HTTP ${res.status}`;
    throw new AdminApiError(res.status, detail);
  }

  return parsed as T;
}

export function createAdminApi(baseUrl: string, token: string) {
  return {
    getStats: () => request<AdminStatsResponse>(baseUrl, token, "/v1/admin/stats"),
    getUsers: () =>
      request<{ users: AdminUserSummary[] }>(baseUrl, token, "/v1/admin/users"),
    setUserDisabled: (id: string, disabled: boolean) =>
      request<{ id: string; disabled: boolean }>(
        baseUrl,
        token,
        `/v1/admin/users/${encodeURIComponent(id)}/suspend`,
        {
          method: "POST",
          body: JSON.stringify({ disabled }),
        },
      ),
    deleteUser: (id: string) =>
      request<DeleteUserResponse>(
        baseUrl,
        token,
        `/v1/admin/users/${encodeURIComponent(id)}`,
        { method: "DELETE" },
      ),
    getInvites: () =>
      request<{ invites: AdminInviteSummary[] }>(baseUrl, token, "/v1/admin/invites"),
    createInvite: (max_uses: number, ttl_hours: number) =>
      request<CreateInviteResponse>(baseUrl, token, "/v1/admin/invites", {
        method: "POST",
        body: JSON.stringify({ max_uses, ttl_hours }),
      }),
    deleteInvite: (id: string) =>
      request<void>(
        baseUrl,
        token,
        `/v1/admin/invites/${encodeURIComponent(id)}`,
        { method: "DELETE" },
      ),
    getAudit: (limit = 50, beforeMs?: number) => {
      const params = new URLSearchParams({ limit: String(limit) });
      if (beforeMs !== undefined) {
        params.set("before_ms", String(beforeMs));
      }
      return request<AdminAuditResponse>(
        baseUrl,
        token,
        `/v1/admin/audit?${params.toString()}`,
      );
    },
  };
}
