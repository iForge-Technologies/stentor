import { memo, useState, type FormEvent } from "react";
import type { AdminInviteSummary } from "../api";
import { formatTime, shortHash } from "./format";

export interface InvitesViewProps {
  invites: AdminInviteSummary[];
  isAdmin: boolean;
  busy: boolean;
  createdInviteCode: string | null;
  onCreateInvite: (maxUses: number, ttlHours: number) => void;
  onDeleteInvite: (inviteId: string) => void;
}

export const InvitesView = memo(function InvitesView({
  invites,
  isAdmin,
  busy,
  createdInviteCode,
  onCreateInvite,
  onDeleteInvite,
}: InvitesViewProps) {
  const [newInviteUses, setNewInviteUses] = useState(1);
  const [newInviteTtl, setNewInviteTtl] = useState(24);
  const [copiedCode, setCopiedCode] = useState(false);
  const [confirmDeleteInviteId, setConfirmDeleteInviteId] = useState<string | null>(null);

  function handleSubmit(ev: FormEvent) {
    ev.preventDefault();
    setCopiedCode(false);
    onCreateInvite(newInviteUses, newInviteTtl);
  }

  return (
    <>
      <section className="adm-card">
        <h2 className="adm-card-title">Create Invite Code</h2>
        <form className="adm-form-row" onSubmit={handleSubmit}>
          <div className="adm-field">
            <label className="adm-label" htmlFor="inv-uses">
              Max uses
            </label>
            <input
              id="inv-uses"
              className="adm-input st-tabular"
              type="number"
              min={1}
              max={10000}
              value={newInviteUses}
              onChange={(e) => setNewInviteUses(Math.max(1, Number(e.target.value) || 1))}
            />
          </div>
          <div className="adm-field">
            <label className="adm-label" htmlFor="inv-ttl">
              TTL (hours)
            </label>
            <input
              id="inv-ttl"
              className="adm-input st-tabular"
              type="number"
              min={1}
              max={8760}
              value={newInviteTtl}
              onChange={(e) => setNewInviteTtl(Math.max(1, Number(e.target.value) || 1))}
            />
          </div>
          <button className="adm-btn adm-btn-primary" type="submit" disabled={busy}>
            Generate invite
          </button>
        </form>

        {createdInviteCode && (
          <div className="adm-code-box" style={{ marginTop: "16px" }} role="status">
            <div>
              <div className="adm-label">
                One-time invite code (only its SHA-256 hash is stored)
              </div>
              <div className="adm-mono" style={{ marginTop: "4px", fontSize: "14px" }}>
                {createdInviteCode}
              </div>
            </div>
            <button
              type="button"
              className="adm-btn adm-btn-sm"
              onClick={() => {
                void navigator.clipboard?.writeText(createdInviteCode);
                setCopiedCode(true);
              }}
            >
              {copiedCode ? "Copied" : "Copy"}
            </button>
          </div>
        )}
      </section>

      <section className="adm-card">
        <h2 className="adm-card-title">Active & Past Invites</h2>
        {invites.length === 0 ? (
          <div className="adm-empty">No invite codes created yet.</div>
        ) : (
          <div className="adm-table-wrap">
            <table className="adm-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Hash Prefix</th>
                  <th>Usage</th>
                  <th>Status</th>
                  <th>Expires</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {invites.map((inv) => {
                  const exhausted = inv.uses >= inv.max_uses;
                  return (
                    <tr key={inv.id}>
                      <td className="adm-mono" title={inv.id}>
                        {shortHash(inv.id)}
                      </td>
                      <td className="adm-mono">{inv.code_hash_prefix}</td>
                      <td className="st-tabular">
                        {inv.uses} / {inv.max_uses}
                      </td>
                      <td>
                        {inv.expired ? (
                          <span className="adm-badge adm-badge-danger">Expired</span>
                        ) : exhausted ? (
                          <span className="adm-badge adm-badge-warn">Used</span>
                        ) : (
                          <span className="adm-badge adm-badge-ok">Active</span>
                        )}
                      </td>
                      <td className="st-tabular">{formatTime(inv.expires_at_ms)}</td>
                      <td>
                        {confirmDeleteInviteId === inv.id ? (
                          <div className="adm-actions">
                            <button
                              type="button"
                              className="adm-btn adm-btn-sm adm-btn-danger"
                              disabled={!isAdmin || busy}
                              onClick={() => {
                                setConfirmDeleteInviteId(null);
                                onDeleteInvite(inv.id);
                              }}
                            >
                              Confirm
                            </button>
                            <button
                              type="button"
                              className="adm-btn adm-btn-sm"
                              onClick={() => setConfirmDeleteInviteId(null)}
                            >
                              Cancel
                            </button>
                          </div>
                        ) : (
                          <button
                            type="button"
                            className="adm-btn adm-btn-sm adm-btn-danger"
                            disabled={!isAdmin || busy}
                            title={isAdmin ? undefined : "Requires Admin role"}
                            onClick={() => setConfirmDeleteInviteId(inv.id)}
                          >
                            Revoke
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
});
