import { memo, useMemo, useState } from "react";
import type { AuditLogEntry } from "../api";
import { formatTime, shortHash } from "./format";

export interface AuditViewProps {
  auditEntries: AuditLogEntry[];
  busy: boolean;
  onLoadMore: () => void;
}

export const AuditView = memo(function AuditView({
  auditEntries,
  busy,
  onLoadMore,
}: AuditViewProps) {
  const [auditActionFilter, setAuditActionFilter] = useState("all");
  const [auditSearch, setAuditSearch] = useState("");

  const auditActions = useMemo(
    () => Array.from(new Set(auditEntries.map((e) => e.action))).sort(),
    [auditEntries]
  );

  const filteredAudit = useMemo(() => {
    const q = auditSearch.trim().toLowerCase();
    return auditEntries.filter((e) => {
      if (auditActionFilter !== "all" && e.action !== auditActionFilter) return false;
      if (!q) return true;
      return (
        e.action.toLowerCase().includes(q) ||
        e.actor_id.toLowerCase().includes(q) ||
        e.target_id.toLowerCase().includes(q) ||
        e.detail_json.toLowerCase().includes(q)
      );
    });
  }, [auditEntries, auditActionFilter, auditSearch]);

  return (
    <section className="adm-card">
      <div className="adm-notice" style={{ marginBottom: "16px" }}>
        <span>
          <strong>Blind-server guarantee:</strong> audit entries record only metadata
          and are SHA-256 hash-chained. Message plaintext, passwords, tokens, and E2EE
          keys are never logged.
        </span>
      </div>

      <div className="adm-toolbar">
        <input
          className="adm-input adm-toolbar-grow"
          type="search"
          placeholder="Filter by actor, target, action, or detail…"
          value={auditSearch}
          onChange={(e) => setAuditSearch(e.target.value)}
          aria-label="Filter audit entries"
        />
        <select
          className="adm-select"
          value={auditActionFilter}
          onChange={(e) => setAuditActionFilter(e.target.value)}
          aria-label="Filter audit action"
        >
          <option value="all">All actions</option>
          {auditActions.map((act) => (
            <option key={act} value={act}>
              {act}
            </option>
          ))}
        </select>
      </div>

      {filteredAudit.length === 0 ? (
        <div className="adm-empty">No audit entries match this filter.</div>
      ) : (
        <div className="adm-table-wrap">
          <table className="adm-table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Action</th>
                <th>Actor</th>
                <th>Target</th>
                <th>Detail</th>
                <th>Prev / Entry Hash</th>
              </tr>
            </thead>
            <tbody>
              {filteredAudit.map((entry) => (
                <tr key={entry.id}>
                  <td className="st-tabular">{formatTime(entry.created_at_ms)}</td>
                  <td>
                    <span className="adm-badge">{entry.action}</span>
                  </td>
                  <td className="adm-mono" title={entry.actor_id}>
                    {entry.actor_kind} · {shortHash(entry.actor_id)}
                  </td>
                  <td className="adm-mono" title={entry.target_id}>
                    {entry.target_kind}:{shortHash(entry.target_id)}
                  </td>
                  <td className="adm-mono">{entry.detail_json}</td>
                  <td
                    className="adm-mono"
                    title={`prev=${entry.prev_hash}\nentry=${entry.entry_hash}`}
                  >
                    {shortHash(entry.prev_hash)} → {shortHash(entry.entry_hash)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <div className="adm-actions" style={{ marginTop: "16px", justifyContent: "flex-end" }}>
        <button
          type="button"
          className="adm-btn adm-btn-sm"
          onClick={onLoadMore}
          disabled={busy || auditEntries.length === 0}
        >
          Load older entries
        </button>
      </div>
    </section>
  );
});
