import { memo, useMemo, useState } from "react";
import type { AdminUserSummary } from "../api";
import { formatTime, shortHash } from "./format";

export interface UsersViewProps {
  users: AdminUserSummary[];
  isAdmin: boolean;
  busy: boolean;
  onToggleSuspend: (user: AdminUserSummary) => void;
  onDeleteUser: (userId: string) => void;
}

export const UsersView = memo(function UsersView({
  users,
  isAdmin,
  busy,
  onToggleSuspend,
  onDeleteUser,
}: UsersViewProps) {
  const [userSearch, setUserSearch] = useState("");
  const [userFilter, setUserFilter] = useState<"all" | "active" | "suspended">("all");
  const [confirmDeleteUserId, setConfirmDeleteUserId] = useState<string | null>(null);

  const filteredUsers = useMemo(() => {
    const q = userSearch.trim().toLowerCase();
    return users.filter((u) => {
      if (userFilter === "active" && u.disabled) return false;
      if (userFilter === "suspended" && !u.disabled) return false;
      if (!q) return true;
      return u.username.toLowerCase().includes(q) || u.id.toLowerCase().includes(q);
    });
  }, [users, userSearch, userFilter]);

  return (
    <section className="adm-card">
      <div className="adm-toolbar">
        <input
          className="adm-input adm-toolbar-grow"
          type="search"
          placeholder="Search by username or account ID…"
          value={userSearch}
          onChange={(e) => setUserSearch(e.target.value)}
          aria-label="Search users"
        />
        <select
          className="adm-select"
          value={userFilter}
          onChange={(e) =>
            setUserFilter(e.target.value as "all" | "active" | "suspended")
          }
          aria-label="Filter user status"
        >
          <option value="all">All accounts</option>
          <option value="active">Active only</option>
          <option value="suspended">Suspended only</option>
        </select>
      </div>

      {filteredUsers.length === 0 ? (
        <div className="adm-empty">No matching accounts found.</div>
      ) : (
        <div className="adm-table-wrap">
          <table className="adm-table">
            <thead>
              <tr>
                <th>Handle</th>
                <th>Account ID</th>
                <th>Status</th>
                <th>Devices</th>
                <th>Created</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {filteredUsers.map((u) => (
                <tr key={u.id}>
                  <td style={{ fontWeight: 500 }}>{u.username}</td>
                  <td className="adm-mono" title={u.id}>
                    {shortHash(u.id)}
                  </td>
                  <td>
                    <span
                      className={
                        u.disabled ? "adm-badge adm-badge-danger" : "adm-badge adm-badge-ok"
                      }
                    >
                      {u.disabled ? "Suspended" : "Active"}
                    </span>
                  </td>
                  <td className="st-tabular">
                    {u.active_device_count} / {u.device_count}
                  </td>
                  <td className="st-tabular">{formatTime(u.created_at_ms)}</td>
                  <td>
                    <div className="adm-actions">
                      <button
                        type="button"
                        className="adm-btn adm-btn-sm"
                        disabled={!isAdmin || busy}
                        title={isAdmin ? undefined : "Requires Admin role"}
                        onClick={() => onToggleSuspend(u)}
                      >
                        {u.disabled ? "Unsuspend" : "Suspend"}
                      </button>
                      {confirmDeleteUserId === u.id ? (
                        <>
                          <button
                            type="button"
                            className="adm-btn adm-btn-sm adm-btn-danger"
                            disabled={!isAdmin || busy}
                            onClick={() => {
                              setConfirmDeleteUserId(null);
                              onDeleteUser(u.id);
                            }}
                          >
                            Confirm delete
                          </button>
                          <button
                            type="button"
                            className="adm-btn adm-btn-sm"
                            onClick={() => setConfirmDeleteUserId(null)}
                          >
                            Cancel
                          </button>
                        </>
                      ) : (
                        <button
                          type="button"
                          className="adm-btn adm-btn-sm adm-btn-danger"
                          disabled={!isAdmin || busy}
                          title={isAdmin ? undefined : "Requires Admin role"}
                          onClick={() => setConfirmDeleteUserId(u.id)}
                        >
                          Delete
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
});
