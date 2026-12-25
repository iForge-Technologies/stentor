import {
  Suspense,
  lazy,
  useCallback,
  useEffect,
  useMemo,
  useState,
  type FormEvent,
} from "react";
import {
  AdminApiError,
  createAdminApi,
  loadSessionBaseUrl,
  loadSessionToken,
  saveSessionBaseUrl,
  saveSessionToken,
  type AdminInviteSummary,
  type AdminRole,
  type AdminStatsResponse,
  type AdminUserSummary,
  type AuditLogEntry,
} from "./api";

const UsersView = lazy(() =>
  import("./views/UsersView").then((m) => ({ default: m.UsersView }))
);
const InvitesView = lazy(() =>
  import("./views/InvitesView").then((m) => ({ default: m.InvitesView }))
);
const AuditView = lazy(() =>
  import("./views/AuditView").then((m) => ({ default: m.AuditView }))
);

type ViewKey = "overview" | "users" | "invites" | "audit";

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let value = bytes / 1024;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  return `${value.toFixed(1)} ${units[idx]}`;
}

function ShieldIcon() {
  return (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
      <path d="m9 12 2 2 4-4" />
    </svg>
  );
}

function NavIcon({ view }: { view: ViewKey }) {
  const props = {
    width: 16,
    height: 16,
    viewBox: "0 0 24 24",
    fill: "none",
    stroke: "currentColor",
    strokeWidth: 1.8,
    strokeLinecap: "round" as const,
    strokeLinejoin: "round" as const,
    "aria-hidden": true,
  };
  if (view === "overview") {
    return (
      <svg {...props}>
        <rect x="3" y="3" width="7" height="7" rx="1.5" />
        <rect x="14" y="3" width="7" height="7" rx="1.5" />
        <rect x="3" y="14" width="7" height="7" rx="1.5" />
        <rect x="14" y="14" width="7" height="7" rx="1.5" />
      </svg>
    );
  }
  if (view === "users") {
    return (
      <svg {...props}>
        <path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2" />
        <circle cx="9" cy="7" r="4" />
        <path d="M22 21v-2a4 4 0 0 0-3-3.87" />
        <path d="M16 3.13a4 4 0 0 1 0 7.75" />
      </svg>
    );
  }
  if (view === "invites") {
    return (
      <svg {...props}>
        <rect x="2" y="4" width="20" height="16" rx="2" />
        <path d="m22 7-10 6L2 7" />
      </svg>
    );
  }
  return (
    <svg {...props}>
      <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
      <path d="M14 2v6h6" />
      <path d="M8 13h8" />
      <path d="M8 17h5" />
    </svg>
  );
}

const NAV_ITEMS = [
  ["overview", "Overview"],
  ["users", "Users"],
  ["invites", "Invites"],
  ["audit", "Audit Log"],
] as const;

export function App() {
  const [token, setToken] = useState<string>(() => loadSessionToken());
  const [baseUrl, setBaseUrl] = useState<string>(() => loadSessionBaseUrl());
  const [tokenDraft, setTokenDraft] = useState<string>("");
  const [baseUrlDraft, setBaseUrlDraft] = useState<string>(() => loadSessionBaseUrl());
  const [authError, setAuthError] = useState<string>("");
  const [signingIn, setSigningIn] = useState<boolean>(false);

  const [view, setView] = useState<ViewKey>("overview");
  const [stats, setStats] = useState<AdminStatsResponse | null>(null);
  const [users, setUsers] = useState<AdminUserSummary[]>([]);
  const [invites, setInvites] = useState<AdminInviteSummary[]>([]);
  const [auditEntries, setAuditEntries] = useState<AuditLogEntry[]>([]);
  const [createdInviteCode, setCreatedInviteCode] = useState<string | null>(null);
  const [busy, setBusy] = useState<boolean>(false);
  const [bannerError, setBannerError] = useState<string>("");

  const api = useMemo(
    () => (token ? createAdminApi(baseUrl, token) : null),
    [baseUrl, token],
  );

  const role: AdminRole = stats?.role ?? "operator";
  const isAdmin = role === "admin";

  const signOut = useCallback(() => {
    saveSessionToken("");
    setToken("");
    setStats(null);
    setUsers([]);
    setInvites([]);
    setAuditEntries([]);
    setCreatedInviteCode(null);
    setBannerError("");
  }, []);

  const handleApiError = useCallback(
    (err: unknown) => {
      if (err instanceof AdminApiError) {
        if (err.status === 401) {
          signOut();
          setAuthError("Admin token rejected or expired. Sign in again.");
          return;
        }
        setBannerError(err.message);
      } else {
        setBannerError(err instanceof Error ? err.message : "Request failed");
      }
    },
    [signOut],
  );

  const refreshActiveView = useCallback(
    async (targetView: ViewKey = view) => {
      if (!api) return;
      setBusy(true);
      setBannerError("");
      try {
        const s = await api.getStats();
        setStats(s);
        if (targetView === "users") {
          const u = await api.getUsers();
          setUsers(u.users);
        } else if (targetView === "invites") {
          const inv = await api.getInvites();
          setInvites(inv.invites);
        } else if (targetView === "audit") {
          const aud = await api.getAudit(50);
          setAuditEntries(aud.entries);
        }
      } catch (err) {
        handleApiError(err);
      } finally {
        setBusy(false);
      }
    },
    [api, handleApiError, view],
  );

  useEffect(() => {
    if (token) {
      void refreshActiveView(view);
    }
  }, [token, view, refreshActiveView]);

  async function onSignIn(ev: FormEvent) {
    ev.preventDefault();
    const cleanedToken = tokenDraft.trim();
    const cleanedBase = baseUrlDraft.trim().replace(/\/+$/, "");
    if (!cleanedToken) {
      setAuthError("Enter an admin or operator bearer token.");
      return;
    }
    setSigningIn(true);
    setAuthError("");
    try {
      const candidateApi = createAdminApi(cleanedBase, cleanedToken);
      const res = await candidateApi.getStats();
      saveSessionToken(cleanedToken);
      saveSessionBaseUrl(cleanedBase);
      setBaseUrl(cleanedBase);
      setToken(cleanedToken);
      setStats(res);
      setTokenDraft("");
    } catch (err) {
      if (err instanceof AdminApiError && err.status === 404) {
        setAuthError("Admin API is disabled on this server (admin_enabled = false).");
      } else if (err instanceof AdminApiError && err.status === 401) {
        setAuthError("Invalid admin or operator bearer token.");
      } else {
        setAuthError(err instanceof Error ? err.message : "Could not reach server.");
      }
    } finally {
      setSigningIn(false);
    }
  }

  const onToggleSuspend = useCallback(
    async (user: AdminUserSummary) => {
      if (!api) return;
      setBusy(true);
      setBannerError("");
      try {
        await api.setUserDisabled(user.id, !user.disabled);
        await refreshActiveView("users");
      } catch (err) {
        handleApiError(err);
      } finally {
        setBusy(false);
      }
    },
    [api, handleApiError, refreshActiveView],
  );

  const onDeleteUser = useCallback(
    async (userId: string) => {
      if (!api) return;
      setBusy(true);
      setBannerError("");
      try {
        await api.deleteUser(userId);
        await refreshActiveView("users");
      } catch (err) {
        handleApiError(err);
      } finally {
        setBusy(false);
      }
    },
    [api, handleApiError, refreshActiveView],
  );

  const onCreateInvite = useCallback(
    async (maxUses: number, ttlHours: number) => {
      if (!api) return;
      setBusy(true);
      setBannerError("");
      try {
        const res = await api.createInvite(maxUses, ttlHours);
        setCreatedInviteCode(res.invite_code);
        await refreshActiveView("invites");
      } catch (err) {
        handleApiError(err);
      } finally {
        setBusy(false);
      }
    },
    [api, handleApiError, refreshActiveView],
  );

  const onDeleteInvite = useCallback(
    async (inviteId: string) => {
      if (!api) return;
      setBusy(true);
      setBannerError("");
      try {
        await api.deleteInvite(inviteId);
        await refreshActiveView("invites");
      } catch (err) {
        handleApiError(err);
      } finally {
        setBusy(false);
      }
    },
    [api, handleApiError, refreshActiveView],
  );

  const onLoadMoreAudit = useCallback(async () => {
    if (!api || auditEntries.length === 0) return;
    const oldest = auditEntries[auditEntries.length - 1];
    setBusy(true);
    setBannerError("");
    try {
      const more = await api.getAudit(50, oldest.created_at_ms);
      if (more.entries.length > 0) {
        const seen = new Set(auditEntries.map((e) => e.id));
        setAuditEntries((prev) => [
          ...prev,
          ...more.entries.filter((e) => !seen.has(e.id)),
        ]);
      }
    } catch (err) {
      handleApiError(err);
    } finally {
      setBusy(false);
    }
  }, [api, auditEntries, handleApiError]);

  if (!token) {
    return (
      <main className="adm-gate">
        <form className="adm-gate-card" onSubmit={onSignIn}>
          <div className="adm-brand">
            <div className="adm-brand-mark">
              <ShieldIcon />
            </div>
            <div>
              <div className="adm-brand-title">Stentor Admin</div>
              <div className="adm-brand-sub">Blind-server operations console</div>
            </div>
          </div>

          <div className="adm-notice">
            <span>
              Your bearer token is kept strictly in <strong>sessionStorage</strong> for
              this tab — never in localStorage or URL parameters.
            </span>
          </div>

          {authError && (
            <div className="adm-error" role="alert">
              {authError}
            </div>
          )}

          <div className="adm-field">
            <label className="adm-label" htmlFor="adm-base-url">
              Server URL (optional, defaults to current origin)
            </label>
            <input
              id="adm-base-url"
              className="adm-input"
              type="url"
              placeholder="https://chat.example.com"
              value={baseUrlDraft}
              onChange={(e) => setBaseUrlDraft(e.target.value)}
            />
          </div>

          <div className="adm-field">
            <label className="adm-label" htmlFor="adm-token">
              Admin or Operator Bearer Token
            </label>
            <input
              id="adm-token"
              className="adm-input adm-mono"
              type="password"
              autoComplete="off"
              spellCheck={false}
              placeholder="adm_..."
              value={tokenDraft}
              onChange={(e) => setTokenDraft(e.target.value)}
              required
            />
          </div>

          <button className="adm-btn adm-btn-primary" type="submit" disabled={signingIn}>
            {signingIn ? "Verifying…" : "Sign in"}
          </button>
        </form>
      </main>
    );
  }

  return (
    <div className="adm-shell">
      <aside className="adm-sidebar" aria-label="Admin navigation">
        <div className="adm-brand">
          <div className="adm-brand-mark">
            <ShieldIcon />
          </div>
          <div>
            <div className="adm-brand-title">Stentor Admin</div>
            <div className="adm-brand-sub">Zero-plaintext console</div>
          </div>
        </div>

        <nav className="adm-nav">
          {NAV_ITEMS.map(([key, label]) => (
            <button
              key={key}
              type="button"
              className="adm-nav-btn"
              aria-current={view === key ? "page" : undefined}
              onClick={() => setView(key)}
            >
              <NavIcon view={key} />
              <span>{label}</span>
            </button>
          ))}
        </nav>

        <div className="adm-sidebar-foot">
          <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "8px" }}>
            <span className="adm-brand-sub">Role</span>
            <span className={isAdmin ? "adm-badge adm-badge-ok" : "adm-badge adm-badge-warn"}>
              {role}
            </span>
          </div>
          <button type="button" className="adm-btn adm-btn-sm" onClick={signOut}>
            Sign out
          </button>
        </div>
      </aside>

      <main className="adm-main">
        <header className="adm-topbar">
          <div>
            <h1 className="adm-title">
              {view === "overview" && "Cluster Overview"}
              {view === "users" && "User Accounts"}
              {view === "invites" && "Registration Invites"}
              {view === "audit" && "Audit Log"}
            </h1>
            <p className="adm-subtitle">
              {view === "overview" && "Live gateway, call, storage, and quota telemetry."}
              {view === "users" && "Operational metadata only — passwords and E2EE keys are never exposed."}
              {view === "invites" && "Single-use or multi-use invite hashes for invite-only registration."}
              {view === "audit" && "Tamper-evident SHA-256 hash-chained operational record."}
            </p>
          </div>
          <div className="adm-actions">
            {stats && (
              <span className="adm-badge adm-badge-ok">
                {stats.status.toUpperCase()} · {stats.storage_backend}
              </span>
            )}
            <button
              type="button"
              className="adm-btn adm-btn-sm"
              onClick={() => void refreshActiveView(view)}
              disabled={busy}
            >
              {busy ? "Refreshing…" : "Refresh"}
            </button>
          </div>
        </header>

        {bannerError && (
          <div className="adm-error" role="alert">
            {bannerError}
          </div>
        )}

        {view === "overview" && stats && (
          <>
            <section className="adm-kpi-grid" aria-label="Operational metrics">
              <div className="adm-kpi">
                <span className="adm-kpi-label">Active WebSockets</span>
                <span className="adm-kpi-value">{stats.active_ws_connections}</span>
                <span className="adm-kpi-hint">Limit: {stats.quotas.max_connections.toLocaleString()}</span>
              </div>
              <div className="adm-kpi">
                <span className="adm-kpi-label">Active 1:1 Calls</span>
                <span className="adm-kpi-value">{stats.active_calls}</span>
                <span className="adm-kpi-hint">Signaling sessions</span>
              </div>
              <div className="adm-kpi">
                <span className="adm-kpi-label">SFU Rooms / Peers</span>
                <span className="adm-kpi-value">
                  {stats.sfu_rooms_active} / {stats.sfu_peers_active}
                </span>
                <span className="adm-kpi-hint">{stats.sfu_tracks_active} forwarded tracks</span>
              </div>
              <div className="adm-kpi">
                <span className="adm-kpi-label">Accounts</span>
                <span className="adm-kpi-value">{stats.storage.accounts_total}</span>
                <span className="adm-kpi-hint">{stats.storage.accounts_disabled} suspended</span>
              </div>
              <div className="adm-kpi">
                <span className="adm-kpi-label">Active Devices</span>
                <span className="adm-kpi-value">{stats.storage.devices_active}</span>
                <span className="adm-kpi-hint">{stats.storage.push_registrations} push tokens</span>
              </div>
              <div className="adm-kpi">
                <span className="adm-kpi-label">Pending Mailbox</span>
                <span className="adm-kpi-value">{stats.storage.mailbox_pending}</span>
                <span className="adm-kpi-hint">Opaque ciphertext rows</span>
              </div>
              <div className="adm-kpi">
                <span className="adm-kpi-label">Encrypted Blobs</span>
                <span className="adm-kpi-value">{stats.storage.blobs_finalized}</span>
                <span className="adm-kpi-hint">{formatBytes(stats.storage.blob_bytes_total)}</span>
              </div>
              <div className="adm-kpi">
                <span className="adm-kpi-label">Audit Entries</span>
                <span className="adm-kpi-value">{stats.storage.audit_entries}</span>
                <span className="adm-kpi-hint">Cap: {stats.admin_max_audit_entries.toLocaleString()}</span>
              </div>
            </section>

            <section className="adm-card">
              <h2 className="adm-card-title">Configured Quotas & Limits</h2>
              <div className="adm-table-wrap">
                <table className="adm-table">
                  <thead>
                    <tr>
                      <th>Setting</th>
                      <th>Value</th>
                      <th>Setting</th>
                      <th>Value</th>
                    </tr>
                  </thead>
                  <tbody className="st-tabular">
                    <tr>
                      <td>Max group size</td>
                      <td className="adm-mono">{stats.quotas.max_group_size}</td>
                      <td>Group receipt cap</td>
                      <td className="adm-mono">{stats.quotas.group_receipt_cap}</td>
                    </tr>
                    <tr>
                      <td>Max blob size</td>
                      <td className="adm-mono">{stats.quotas.max_blob_mb} MiB</td>
                      <td>Account blob quota</td>
                      <td className="adm-mono">{stats.quotas.account_quota_mb} MiB</td>
                    </tr>
                    <tr>
                      <td>Rate limit (per IP)</td>
                      <td className="adm-mono">
                        {stats.quotas.rate_limit_per_sec}/s (burst {stats.quotas.rate_limit_burst})
                      </td>
                      <td>Max WS frame</td>
                      <td className="adm-mono">{formatBytes(stats.quotas.max_frame_bytes)}</td>
                    </tr>
                    <tr>
                      <td>Max SFU rooms</td>
                      <td className="adm-mono">{stats.quotas.max_rooms}</td>
                      <td>Max participants/room</td>
                      <td className="adm-mono">{stats.quotas.max_participants_per_room}</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </section>
          </>
        )}

        {view === "users" && (
          <Suspense fallback={null}>
            <UsersView
              users={users}
              isAdmin={isAdmin}
              busy={busy}
              onToggleSuspend={(u) => void onToggleSuspend(u)}
              onDeleteUser={(id) => void onDeleteUser(id)}
            />
          </Suspense>
        )}

        {view === "invites" && (
          <Suspense fallback={null}>
            <InvitesView
              invites={invites}
              isAdmin={isAdmin}
              busy={busy}
              createdInviteCode={createdInviteCode}
              onCreateInvite={(uses, ttl) => void onCreateInvite(uses, ttl)}
              onDeleteInvite={(id) => void onDeleteInvite(id)}
            />
          </Suspense>
        )}

        {view === "audit" && (
          <Suspense fallback={null}>
            <AuditView
              auditEntries={auditEntries}
              busy={busy}
              onLoadMore={() => void onLoadMoreAudit()}
            />
          </Suspense>
        )}
      </main>
    </div>
  );
}
