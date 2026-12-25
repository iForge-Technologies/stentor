/**
 * `<WorkspaceRail>` — Sleek 76px frosted navigation rail with crisp labeled
 * 5-tab stack (`Chats`, `Calls`, `Broadcast`, `Communities`, `Settings`),
 * matching `<MobileBottomNav>` 1:1 and localized via `useI18n()`.
 */
import { memo, useMemo } from "react";
import type { ReactNode } from "react";
import {
  IconCommunities,
  IconMessage,
  IconPalette,
  IconPhone,
  IconRadio,
  IconSettings,
  StentorBrandMark,
} from "../icons";
import { useI18n } from "../i18n";
import { Avatar, Tooltip } from "../primitives";
import { getThemeSpec, type StentorThemeId } from "../themes";
import type { AppSection, SyncStatus } from "../types";

export interface WorkspaceRailProps {
  section: AppSection;
  onSectionChange: (section: AppSection) => void;
  onOpenProfile: () => void;
  theme: StentorThemeId;
  onToggleTheme: () => void;
  username: string;
  syncStatus: SyncStatus;
  unreadTotal?: number;
  brandName?: string;
  logo?: ReactNode;
}

export const WorkspaceRail = memo(function WorkspaceRail({
  section,
  onSectionChange,
  onOpenProfile,
  theme,
  onToggleTheme,
  username,
  syncStatus,
  unreadTotal = 0,
  brandName = "Stentor",
  logo,
}: WorkspaceRailProps) {
  const { t } = useI18n();

  const syncLabel =
    syncStatus === "synced"
      ? "Synced · Encrypted"
      : syncStatus === "offline"
        ? "Offline · queued locally"
        : syncStatus === "reconnecting"
          ? "Reconnecting…"
          : "Syncing…";

  const tabs = useMemo<
    {
      id: AppSection;
      label: string;
      icon: typeof IconMessage;
      badge?: number;
    }[]
  >(
    () => [
      { id: "chats", label: t.nav.chats, icon: IconMessage, badge: unreadTotal },
      { id: "calls", label: t.nav.calls, icon: IconPhone },
      { id: "broadcast", label: t.nav.broadcast, icon: IconRadio },
      { id: "communities", label: t.nav.communities, icon: IconCommunities },
      { id: "settings", label: t.nav.settings, icon: IconSettings },
    ],
    [t.nav, unreadTotal]
  );

  return (
    <nav className="sts-rail" aria-label={t.nav.primaryLabel}>
      <div className="sts-rail-top">
        <Tooltip content={brandName} side="right">
          <button
            type="button"
            className="sts-rail-brand"
            aria-label={`${brandName} home`}
            onClick={() => onSectionChange("chats")}
          >
            {logo ?? <StentorBrandMark size={34} />}
          </button>
        </Tooltip>

        <div className="sts-rail-group" aria-label="Sections">
          {tabs.map((tab) => {
            const Icon = tab.icon;
            const active = section === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                aria-label={tab.label}
                aria-pressed={active}
                className={`sts-rail-btn${active ? " is-active" : ""}`}
                onClick={() => onSectionChange(tab.id)}
              >
                <span className="sts-rail-icon-wrap">
                  <Icon size={20} />
                  {tab.badge && tab.badge > 0 ? (
                    <span className="sts-rail-badge st-tabular">
                      {tab.badge > 99 ? "99+" : tab.badge}
                    </span>
                  ) : null}
                </span>
                <span className="sts-rail-label">{tab.label}</span>
              </button>
            );
          })}
        </div>
      </div>

      <div className="sts-rail-bottom">
        <Tooltip content={`Theme: ${getThemeSpec(theme).name} (click to cycle)`} side="right">
          <button
            type="button"
            aria-label={t.nav.cycleTheme}
            className="sts-rail-util-btn"
            onClick={onToggleTheme}
          >
            <IconPalette size={18} />
          </button>
        </Tooltip>

        <Tooltip content={`@${username.replace(/^@/, "")} · ${syncLabel}`} side="right">
          <button
            type="button"
            aria-label={t.nav.profileAccount}
            className="sts-rail-avatar-btn"
            onClick={onOpenProfile}
          >
            <Avatar name={username} size="sm" />
            <span
              className={`sts-sync-dot sts-sync-dot--${syncStatus}`}
              aria-hidden="true"
            />
          </button>
        </Tooltip>
      </div>
    </nav>
  );
});
