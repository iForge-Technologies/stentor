/**
 * `<ProfilePrivacyModal>` — Encrypted profile, privacy settings (ToggleSwitch),
 * and blocked accounts modal.
 */
import { useState } from "react";
import { Avatar, Button, Input, Modal, SegmentedCard, ToggleSwitch } from "../primitives";
import type { UiContact, UiPrivacySettings, UiProfile } from "../types";

export interface ProfilePrivacyModalProps {
  open: boolean;
  profile: UiProfile;
  privacy: UiPrivacySettings;
  blockedAccounts: UiContact[];
  onSaveProfile: (next: UiProfile) => void;
  onSavePrivacy: (next: UiPrivacySettings) => void;
  onUnblock?: (accountId: string) => void;
  onClose: () => void;
}

export function ProfilePrivacyModal({
  open,
  profile,
  privacy,
  blockedAccounts,
  onSaveProfile,
  onSavePrivacy,
  onUnblock,
  onClose,
}: ProfilePrivacyModalProps) {
  const [tab, setTab] = useState<"profile" | "privacy" | "blocked">("profile");
  const [draft, setDraft] = useState<UiProfile>(profile);

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Profile & privacy"
      subtitle="Encrypted end-to-end before leaving this device."
      size="md"
    >
      <div className="sta-mode-tabs" role="tablist" aria-label="Settings sections" style={{ marginBottom: 16 }}>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "profile"}
          className={`sta-mode-btn${tab === "profile" ? " is-active" : ""}`}
          onClick={() => setTab("profile")}
        >
          Profile
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "privacy"}
          className={`sta-mode-btn${tab === "privacy" ? " is-active" : ""}`}
          onClick={() => setTab("privacy")}
        >
          Privacy
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "blocked"}
          className={`sta-mode-btn${tab === "blocked" ? " is-active" : ""}`}
          onClick={() => setTab("blocked")}
        >
          Blocked ({blockedAccounts.length})
        </button>
      </div>

      {tab === "profile" && (
        <div className="st-stack">
          <div className="sto-avatar-row">
            <Avatar name={draft.displayName || "You"} size="lg" />
            <div>
              <strong>Encrypted avatar</strong>
              <p className="stcl-muted">Only contacts with your profile key can decrypt it.</p>
            </div>
          </div>
          <Input
            label="Display name"
            placeholder="Your display name"
            value={draft.displayName}
            onChange={(e) => setDraft({ ...draft, displayName: e.target.value })}
          />
          <Input
            label="About"
            placeholder="Optional bio shared with contacts"
            value={draft.about}
            onChange={(e) => setDraft({ ...draft, about: e.target.value })}
          />
          <div style={{ display: "flex", justifyContent: "flex-end" }}>
            <Button
              variant="primary"
              onClick={() => {
                onSaveProfile(draft);
                onClose();
              }}
            >
              Save profile
            </Button>
          </div>
        </div>
      )}

      {tab === "privacy" && (
        <SegmentedCard>
          <ToggleSwitch
            label="Read receipts"
            description="Share when you read messages in chats under the 64-member cap."
            checked={privacy.readReceipts}
            onChange={(v) => onSavePrivacy({ ...privacy, readReceipts: v })}
          />
          <ToggleSwitch
            label="Share last seen"
            description="Omit last_seen_ms from ephemeral presence frames when off."
            checked={privacy.lastSeen !== "nobody"}
            onChange={(v) =>
              onSavePrivacy({ ...privacy, lastSeen: v ? "contacts" : "nobody" })
            }
          />
          <ToggleSwitch
            label="Profile photo visible to contacts"
            checked={privacy.avatar !== "nobody"}
            onChange={(v) =>
              onSavePrivacy({ ...privacy, avatar: v ? "contacts" : "nobody" })
            }
          />
        </SegmentedCard>
      )}

      {tab === "blocked" && (
        <div className="st-stack">
          {blockedAccounts.length === 0 ? (
            <p className="stcl-muted">No blocked accounts.</p>
          ) : (
            <SegmentedCard>
              {blockedAccounts.map((acc) => (
                <div key={acc.accountId} className="st-device-row">
                  <span>@{acc.username.replace(/^@/, "")}</span>
                  {onUnblock && (
                    <Button variant="secondary" size="sm" onClick={() => onUnblock(acc.accountId)}>
                      Unblock
                    </Button>
                  )}
                </div>
              ))}
            </SegmentedCard>
          )}
        </div>
      )}
    </Modal>
  );
}
