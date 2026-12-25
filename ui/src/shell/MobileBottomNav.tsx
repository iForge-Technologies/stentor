/**
 * `<MobileBottomNav>` — Scroll-shrinking floating Liquid Glass bottom pill nav.
 * Exact 1:1 parity with `<WorkspaceRail>`: Chats, Calls, Broadcast, Communities, Settings.
 */
import {
  IconCommunities,
  IconMessage,
  IconPhone,
  IconRadio,
  IconSettings,
} from "../icons";
import { useI18n } from "../i18n";
import type { AppSection } from "../types";

export interface MobileBottomNavProps {
  section: AppSection;
  onSectionChange: (section: AppSection) => void;
  compact?: boolean;
  unreadTotal?: number;
}

export function MobileBottomNav({
  section,
  onSectionChange,
  compact = false,
  unreadTotal = 0,
}: MobileBottomNavProps) {
  const { t } = useI18n();

  const items: { id: AppSection; label: string; icon: typeof IconMessage }[] = [
    { id: "chats", label: t.nav.chats, icon: IconMessage },
    { id: "calls", label: t.nav.calls, icon: IconPhone },
    { id: "broadcast", label: t.nav.broadcast, icon: IconRadio },
    { id: "communities", label: t.nav.communities, icon: IconCommunities },
    { id: "settings", label: t.nav.settings, icon: IconSettings },
  ];

  return (
    <div className="sts-mobile-nav-shell" aria-hidden="false">
      <div className="sts-fade-bottom-nav" aria-hidden="true" />
      <nav
        aria-label={t.nav.mobileLabel}
        className={`sts-mobile-pill${compact ? " is-compact" : ""}`}
      >
        {items.map((item) => {
          const Icon = item.icon;
          const active = section === item.id;
          return (
            <button
              key={item.id}
              type="button"
              aria-pressed={active}
              aria-label={item.label}
              className={`sts-mobile-pill-btn${active ? " is-active" : ""}`}
              onClick={() => onSectionChange(item.id)}
            >
              <span className="sts-mobile-pill-icon">
                <Icon size={18} />
                {item.id === "chats" && unreadTotal > 0 && !active && (
                  <span className="sts-mobile-dot" aria-hidden="true" />
                )}
              </span>
              {!compact && <span className="sts-mobile-pill-label">{item.label}</span>}
            </button>
          );
        })}
      </nav>
    </div>
  );
}
