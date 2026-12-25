/**
 * `<SettingsView>` — Full real-app 2-column Settings Hub matching our
 * Nano Banana 3 Settings showcase sheet.
 *
 * Includes true miniature app wireframe theme cards, Reduce Glass toggle,
 * and a 2-column bento summary row (`Storage & Vault` + `Linked Devices`).
 */
import { useMemo, useState } from "react";
import {
  IconArrowLeft,
  IconCheck,
  IconDatabase,
  IconKey,
  IconLogOut,
  IconPalette,
  IconPhone,
  IconQrCode,
  IconShieldCheck,
  IconSmartphone,
  IconUser,
} from "../icons";
import { Avatar, Button, Input, SegmentedCard, ToggleSwitch } from "../primitives";
import { DeviceManager } from "../auth/DeviceManager";
import { EncryptedVaultView } from "../vault/EncryptedVaultView";
import { formatBytes } from "../format";
import { STENTOR_THEMES, type StentorThemeId, type StentorThemeSpec } from "../themes";
import type {
  UiDevice,
  UiPrivacySettings,
  UiProfile,
  UiVaultItem,
} from "../types";

export type SettingsCategory =
  | "profile"
  | "appearance"
  | "privacy"
  | "calls"
  | "storage"
  | "devices"
  | "recovery";

export interface SettingsViewProps {
  username: string;
  profile: UiProfile;
  onSaveProfile: (next: UiProfile) => void;
  theme: StentorThemeId;
  onThemeChange: (next: StentorThemeId) => void;
  reduceGlass: boolean;
  onReduceGlassChange: (next: boolean) => void;
  privacy: UiPrivacySettings;
  onPrivacyChange: (next: UiPrivacySettings) => void;
  devices: UiDevice[];
  onRevokeDevice: (deviceId: string) => void;
  vaultItems: UiVaultItem[];
  onOpenRecovery: () => void;
  onOpenSafety: () => void;
  onSignOut: () => void;
  initialCategory?: SettingsCategory;
  versionLabel?: string;
}

const CATEGORIES: {
  id: SettingsCategory;
  label: string;
  icon: typeof IconUser;
}[] = [
  { id: "profile", label: "Profile & Account", icon: IconUser },
  { id: "appearance", label: "Appearance", icon: IconPalette },
  { id: "privacy", label: "Privacy & Security", icon: IconShieldCheck },
  { id: "calls", label: "Calls & Network", icon: IconPhone },
  { id: "storage", label: "Storage & Vault", icon: IconDatabase },
  { id: "devices", label: "Linked Devices", icon: IconSmartphone },
  { id: "recovery", label: "Recovery Key", icon: IconKey },
];

function MiniAppPreview({ spec }: { spec: StentorThemeSpec }) {
  const { bg, sidebar, peerBubble, ownBubble, accent } = spec.preview;
  return (
    <div
      className="stset-mini"
      style={{ backgroundColor: bg, color: accent, borderColor: peerBubble }}
      aria-hidden="true"
    >
      <div className="stset-mini-rail">
        <i className="m-logo" />
        <i className="m-dot is-on" />
        <i className="m-dot" />
        <i className="m-dot" />
      </div>
      <div className="stset-mini-list" style={{ backgroundColor: sidebar }}>
        <i className="m-search" />
        <div className="m-row is-on">
          <i className="m-av" />
          <i className="m-line" />
        </div>
        <div className="m-row">
          <i className="m-av" />
          <i className="m-line short" />
        </div>
        <div className="m-row">
          <i className="m-av" />
          <i className="m-line" />
        </div>
      </div>
      <div className="stset-mini-chat">
        <i className="m-hdr" />
        <i className="m-bbl-peer" style={{ backgroundColor: peerBubble }} />
        <i className="m-bbl-own" style={{ backgroundColor: ownBubble }} />
        <i className="m-bbl-peer short" style={{ backgroundColor: peerBubble }} />
      </div>
    </div>
  );
}

export function SettingsView({
  username,
  profile,
  onSaveProfile,
  theme,
  onThemeChange,
  reduceGlass,
  onReduceGlassChange,
  privacy,
  onPrivacyChange,
  devices,
  onRevokeDevice,
  vaultItems,
  onOpenRecovery,
  onOpenSafety,
  onSignOut,
  initialCategory = "appearance",
  versionLabel = "v0.6",
}: SettingsViewProps) {
  const [category, setCategory] = useState<SettingsCategory>(initialCategory);
  const [mobileDetail, setMobileDetail] = useState(false);

  const [displayName, setDisplayName] = useState(profile.displayName || username);
  const [about, setAbout] = useState(profile.about);
  const [savedNotice, setSavedNotice] = useState(false);

  const quotaBytes = 4 * 1024 * 1024 * 1024;
  const usedBytes = useMemo(
    () => vaultItems.reduce((sum, item) => sum + item.sizeBytes, 0),
    [vaultItems]
  );
  const usedPct = Math.min(100, Math.max(4, Math.round((usedBytes / quotaBytes) * 100)));
  const primaryDevice = devices.find((d) => d.current) ?? devices[0] ?? null;

  const handleSaveProfile = () => {
    onSaveProfile({ ...profile, displayName: displayName.trim() || username, about: about.trim() });
    setSavedNotice(true);
    window.setTimeout(() => setSavedNotice(false), 1800);
  };

  return (
    <div
      className="stset-shell"
      data-mobile-detail={mobileDetail ? "true" : "false"}
    >
      {/* Left category sidebar */}
      <aside className="stset-sidebar" aria-label="Settings categories">
        <header className="sts-sidebar-header">
          <h1 className="sts-sidebar-title">Settings</h1>
          <span className="stset-ver-pill st-tabular">{versionLabel}</span>
        </header>

        <div className="stset-profile-chip">
          <Avatar name={profile.displayName || username} size="md" online />
          <div className="stset-profile-meta">
            <strong>{profile.displayName || username}</strong>
            <span>@{username.replace(/^@/, "")}</span>
          </div>
        </div>

        <nav className="stset-nav">
          {CATEGORIES.map((item) => {
            const Icon = item.icon;
            const active = category === item.id;
            return (
              <button
                key={item.id}
                type="button"
                aria-current={active ? "page" : undefined}
                className={`stset-nav-item${active ? " is-active" : ""}`}
                onClick={() => {
                  setCategory(item.id);
                  setMobileDetail(true);
                }}
              >
                <Icon size={17} />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="stset-sidebar-foot">
          <button
            type="button"
            className="stset-signout-row"
            onClick={onSignOut}
          >
            <IconLogOut size={16} />
            <span>Sign out</span>
          </button>
        </div>
      </aside>

      {/* Right focused detail panel */}
      <main className="stset-main">
        <div className="stset-content">
          <div className="stset-mobile-back">
            <Button
              variant="ghost"
              size="sm"
              onClick={() => setMobileDetail(false)}
            >
              <IconArrowLeft size={15} />
              <span>All settings</span>
            </Button>
          </div>

          {category === "profile" && (
            <>
              <header className="stset-head">
                <h2>Profile & Account</h2>
                <p>Manage how you appear to contacts across your devices.</p>
              </header>
              <SegmentedCard title="Public profile">
                <div className="stset-avatar-row">
                  <Avatar name={displayName || username} size="lg" />
                  <div>
                    <strong>{displayName || username}</strong>
                    <p className="st-muted-meta">@{username.replace(/^@/, "")}</p>
                  </div>
                </div>
                <div className="stset-form-pad">
                  <Input
                    label="Display name"
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                  />
                  <Input
                    label="About"
                    placeholder="Available"
                    value={about}
                    onChange={(e) => setAbout(e.target.value)}
                  />
                  <div className="stset-save-row">
                    <Button variant="primary" size="md" onClick={handleSaveProfile}>
                      {savedNotice ? "Saved" : "Save changes"}
                    </Button>
                  </div>
                </div>
              </SegmentedCard>
              <SegmentedCard title="Account session">
                <div className="sto-settings-action-row">
                  <span>Sign out on this device</span>
                  <Button variant="danger" size="sm" onClick={onSignOut}>
                    <IconLogOut size={14} />
                    <span>Sign out</span>
                  </Button>
                </div>
              </SegmentedCard>
            </>
          )}

          {category === "appearance" && (
            <>
              <header className="stset-head">
                <h2>Appearance</h2>
                <p>Choose from 7 curated color schemes and glass translucency.</p>
              </header>

              <div className="stset-theme-grid stset-theme-grid--7">
                {STENTOR_THEMES.map((spec) => {
                  const active = theme === spec.id;
                  return (
                    <button
                      key={spec.id}
                      type="button"
                      aria-pressed={active}
                      className={`stset-theme-card${active ? " is-active" : ""}`}
                      onClick={() => onThemeChange(spec.id)}
                    >
                      {active && (
                        <span className="stset-theme-check" aria-hidden="true">
                          <IconCheck size={12} />
                        </span>
                      )}
                      <MiniAppPreview spec={spec} />
                      <div className="stset-swatch-row" aria-hidden="true">
                        {spec.swatches.map((hex) => (
                          <i key={hex} style={{ backgroundColor: hex }} />
                        ))}
                      </div>
                      <div className="stset-theme-copy">
                        <strong>
                          <em className="stset-theme-code st-tabular">{spec.code}</em> {spec.name}
                        </strong>
                        <span>{spec.tagline}</span>
                      </div>
                    </button>
                  );
                })}
              </div>

              <div className="stset-glass-card">
                <ToggleSwitch
                  label="Reduce Glass"
                  description="Disable translucent blur across floating panels and overlays"
                  checked={reduceGlass}
                  onChange={onReduceGlassChange}
                />
              </div>

              {/* 2-Column Bento Summary Grid matching Nano Banana Settings Hub */}
              <div className="stset-bento">
                <section className="stset-bento-card">
                  <button
                    type="button"
                    className="stset-bento-head"
                    onClick={() => setCategory("storage")}
                  >
                    <IconDatabase size={16} />
                    <span>Storage & Vault</span>
                  </button>
                  <p className="stset-bento-stat st-tabular">
                    <strong>{formatBytes(usedBytes)}</strong> of {formatBytes(quotaBytes)} encrypted
                  </p>
                  <div className="stv-quota-track" aria-hidden="true">
                    <span className="stv-quota-fill" style={{ width: `${usedPct}%` }} />
                  </div>
                  <ul className="stset-bento-files">
                    {vaultItems.slice(0, 3).map((item) => (
                      <li key={item.id}>
                        <IconShieldCheck size={14} className="sts-icon-verified" />
                        <span className="stset-bento-fname">{item.name}</span>
                        <span className="st-muted-meta st-tabular">
                          {formatBytes(item.sizeBytes)}
                        </span>
                      </li>
                    ))}
                  </ul>
                </section>

                <section className="stset-bento-card">
                  <button
                    type="button"
                    className="stset-bento-head"
                    onClick={() => setCategory("devices")}
                  >
                    <IconSmartphone size={16} />
                    <span>Linked Devices</span>
                  </button>
                  <div className="stset-bento-qr-row">
                    <span className="stset-bento-qr" aria-hidden="true">
                      <IconQrCode size={42} />
                    </span>
                    <Button
                      variant="primary"
                      size="sm"
                      onClick={() => setCategory("devices")}
                    >
                      Link New Device
                    </Button>
                  </div>
                  {primaryDevice && (
                    <div className="stset-bento-device">
                      <IconSmartphone size={16} className="sts-icon-verified" />
                      <div>
                        <strong>
                          {primaryDevice.label} · <span>Active now</span>
                        </strong>
                        <span>{devices.length} linked sessions verified</span>
                      </div>
                    </div>
                  )}
                </section>
              </div>
            </>
          )}

          {category === "privacy" && (
            <>
              <header className="stset-head">
                <h2>Privacy & Security</h2>
                <p>Control visibility, receipts, and default message retention.</p>
              </header>
              <SegmentedCard title="Messaging privacy">
                <ToggleSwitch
                  label="Last seen"
                  description="Let contacts see when you were last active."
                  checked={privacy.lastSeen !== "nobody"}
                  onChange={(v) =>
                    onPrivacyChange({ ...privacy, lastSeen: v ? "contacts" : "nobody" })
                  }
                />
                <ToggleSwitch
                  label="Read receipts"
                  description="Share read confirmations in chats under 64 members."
                  checked={privacy.readReceipts}
                  onChange={(v) => onPrivacyChange({ ...privacy, readReceipts: v })}
                />
                <ToggleSwitch
                  label="Profile photo visibility"
                  description="Share your encrypted profile photo with contacts."
                  checked={privacy.avatar !== "nobody"}
                  onChange={(v) =>
                    onPrivacyChange({ ...privacy, avatar: v ? "contacts" : "nobody" })
                  }
                />
                <ToggleSwitch
                  label="Disappearing messages by default (24h)"
                  description="Automatically expire new direct chats after 24 hours."
                  checked={(privacy.disappearingDefaultSecs ?? 0) > 0}
                  onChange={(v) =>
                    onPrivacyChange({
                      ...privacy,
                      disappearingDefaultSecs: v ? 86_400 : 0,
                    })
                  }
                />
              </SegmentedCard>
              <SegmentedCard title="Verification">
                <div className="sto-settings-action-row">
                  <span>Safety number verification</span>
                  <Button variant="secondary" size="sm" onClick={onOpenSafety}>
                    <IconShieldCheck size={14} />
                    <span>Verify</span>
                  </Button>
                </div>
              </SegmentedCard>
            </>
          )}

          {category === "calls" && (
            <>
              <header className="stset-head">
                <h2>Calls & Network</h2>
                <p>Configure connection privacy for voice and video calls.</p>
              </header>
              <SegmentedCard title="Connection privacy">
                <ToggleSwitch
                  label="Always relay calls (Hide IP)"
                  description="Route 1:1 calls through a TURN relay so peers never see your direct IP address."
                  checked={Boolean(privacy.turnRelayOnly)}
                  onChange={(v) => onPrivacyChange({ ...privacy, turnRelayOnly: v })}
                />
              </SegmentedCard>
            </>
          )}

          {category === "storage" && (
            <>
              <header className="stset-head">
                <h2>Storage & Vault</h2>
                <p>Manage encrypted files, audio memos, and signed documents saved on this device.</p>
              </header>
              <EncryptedVaultView items={vaultItems} embedded />
            </>
          )}

          {category === "devices" && (
            <>
              <header className="stset-head">
                <h2>Linked Devices</h2>
                <p>Pair a new device using a QR code or revoke active sessions.</p>
              </header>
              <DeviceManager devices={devices} onRevoke={onRevokeDevice} />
            </>
          )}

          {category === "recovery" && (
            <>
              <header className="stset-head">
                <h2>Recovery Key</h2>
                <p>Keep your 24-word recovery phrase offline to restore your account on a new device.</p>
              </header>
              <SegmentedCard title="Identity backup">
                <div className="sto-settings-action-row">
                  <span>24-word cryptographic recovery phrase</span>
                  <Button variant="primary" size="sm" onClick={onOpenRecovery}>
                    <IconKey size={14} />
                    <span>Open vault</span>
                  </Button>
                </div>
              </SegmentedCard>
            </>
          )}
        </div>
      </main>
    </div>
  );
}
