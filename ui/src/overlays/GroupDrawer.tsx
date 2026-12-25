/**
 * `<GroupDrawer>` — Group Info & MLS Permissions drawer (matching Image 1).
 */
import { useState } from "react";
import { IconCheck, IconCopy, IconShieldCheck } from "../icons";
import { Avatar, Button, SegmentedCard, SideDrawer, ToggleSwitch } from "../primitives";
import type { UiConversation, UiGroupMember, UiGroupPermissions } from "../types";

export interface GroupDrawerProps {
  conversation: UiConversation;
  members: UiGroupMember[];
  permissions: UiGroupPermissions;
  receiptCap?: number;
  onPermissionsChange: (next: UiGroupPermissions) => void;
  onOpenSafetyNumbers: () => void;
  onClose: () => void;
}

export function GroupDrawer({
  conversation,
  members,
  permissions,
  receiptCap = 64,
  onPermissionsChange,
  onOpenSafetyNumbers,
  onClose,
}: GroupDrawerProps) {
  const [copied, setCopied] = useState(false);
  const inviteLink =
    conversation.inviteLink ?? `stentor.chat/g/${conversation.handle.replace(/^@/, "")}`;

  const copyInvite = () => {
    void navigator.clipboard?.writeText(inviteLink).catch(() => undefined);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1800);
  };

  return (
    <SideDrawer
      title="Group Info & Permissions"
      onClose={onClose}
      ariaLabel="Group details"
    >
      <div className="sto-field-block">
        <span className="stp-seg-title">Invite Link</span>
        <div className="stcl-link-box">
          <span className="stcl-link-text">{inviteLink}</span>
          <Button
            variant="icon"
            size="sm"
            aria-label="Copy invite link"
            onClick={copyInvite}
          >
            {copied ? <IconCheck size={14} /> : <IconCopy size={14} />}
          </Button>
        </div>
      </div>

      <SegmentedCard title={`Members (${members.length || conversation.memberCount})`}>
        {members.map((m) => (
          <div key={m.accountId} className="sto-member-row">
            <Avatar
              name={m.displayName || m.username}
              size="sm"
              online={m.online}
            />
            <div className="sto-member-copy">
              <strong>{m.displayName || m.username}</strong>
              <span>@{m.username.replace(/^@/, "")}</span>
            </div>
            <span className="sto-member-role">
              {m.role.charAt(0).toUpperCase() + m.role.slice(1)}
            </span>
          </div>
        ))}
      </SegmentedCard>

      <SegmentedCard title="MLS Permissions">
        <ToggleSwitch
          label="Only Admins can add members"
          checked={permissions.onlyAdminsCanAdd}
          onChange={(v) =>
            onPermissionsChange({ ...permissions, onlyAdminsCanAdd: v })
          }
        />
        <ToggleSwitch
          label="Auto-rekey on membership change"
          checked={permissions.autoRekeyOnChange}
          onChange={(v) =>
            onPermissionsChange({ ...permissions, autoRekeyOnChange: v })
          }
        />
        <ToggleSwitch
          label={`Epoch retention: ${permissions.epochRetentionDays} days`}
          description="Keep handshake history separate from 30-day message TTL."
          checked={permissions.epochRetentionDays >= 180}
          onChange={(v) =>
            onPermissionsChange({
              ...permissions,
              epochRetentionDays: v ? 180 : 30,
            })
          }
        />
      </SegmentedCard>

      <SegmentedCard title="Security & Cryptography">
        <div className="sto-sec-row">
          <span>MLS Epoch</span>
          <strong className="st-tabular">{conversation.mlsEpoch ?? 0}</strong>
        </div>
        <div className="sto-sec-row">
          <span>Receipt cap</span>
          <strong className="st-tabular">{receiptCap} members</strong>
        </div>
        <div className="sto-sec-action">
          <Button variant="secondary" fullWidth onClick={onOpenSafetyNumbers}>
            <IconShieldCheck size={14} />
            <span>Verify safety numbers</span>
          </Button>
        </div>
      </SegmentedCard>
    </SideDrawer>
  );
}
