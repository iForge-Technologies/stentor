/**
 * `<NewChatModal>` — Real-app New Chat / New Group / New Broadcast modal.
 */
import { useMemo, useState } from "react";
import { IconRadio, IconShieldCheck, IconUsers } from "../icons";
import { Avatar, Button, Modal, SearchPill } from "../primitives";
import type { UiContact } from "../types";

export interface NewChatModalProps {
  open: boolean;
  contacts: UiContact[];
  onStartDirect: (contact: UiContact) => void;
  onNewGroup: () => void;
  onNewBroadcast: () => void;
  onClose: () => void;
}

export function NewChatModal({
  open,
  contacts,
  onStartDirect,
  onNewGroup,
  onNewBroadcast,
  onClose,
}: NewChatModalProps) {
  const [query, setQuery] = useState("");

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return contacts;
    return contacts.filter(
      (c) =>
        (c.displayName?.toLowerCase().includes(q) ?? false) ||
        c.username.toLowerCase().includes(q)
    );
  }, [contacts, query]);

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="New message"
      subtitle="Start a private conversation, group, or broadcast list."
      size="sm"
    >
      <div className="st-stack">
        <SearchPill
          value={query}
          onChange={setQuery}
          placeholder="Search people or @handles…"
          ariaLabel="Search contacts"
        />

        <div className="stnc-quick-actions">
          <button
            type="button"
            className="stnc-quick-btn"
            onClick={() => {
              onClose();
              onNewGroup();
            }}
          >
            <span className="stnc-quick-icon">
              <IconUsers size={16} />
            </span>
            <strong>New group</strong>
          </button>
          <button
            type="button"
            className="stnc-quick-btn"
            onClick={() => {
              onClose();
              onNewBroadcast();
            }}
          >
            <span className="stnc-quick-icon">
              <IconRadio size={16} />
            </span>
            <strong>New broadcast</strong>
          </button>
        </div>

        <div className="stnc-contacts">
          {filtered.map((c) => {
            const name = c.displayName || c.username;
            return (
              <button
                key={c.accountId}
                type="button"
                className="stnc-contact-row"
                onClick={() => {
                  onStartDirect(c);
                  onClose();
                }}
              >
                <Avatar name={name} size="sm" online={c.online} />
                <div className="stnc-contact-copy">
                  <span className="stnc-contact-name">
                    {name}
                    {c.verified && <IconShieldCheck size={12} className="sts-icon-verified" />}
                  </span>
                  <span className="st-muted-meta">@{c.username.replace(/^@/, "")}</span>
                </div>
              </button>
            );
          })}
        </div>
      </div>
    </Modal>
  );
}
