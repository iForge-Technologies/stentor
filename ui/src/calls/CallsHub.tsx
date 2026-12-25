/**
 * `<CallsHub>` — Calls & Rooms Hub featuring the Shareable Call Links
 * workspace matching the Phase 11 Nano Banana mockup.
 *
 * ZERO empty black video boxes when idle. Preserves all prior props and
 * layers Shareable Call Links prominently alongside call history & rooms.
 */
import { useMemo, useState } from "react";
import {
  IconCalendar,
  IconCheck,
  IconCopy,
  IconHelpCircle,
  IconLink,
  IconPhone,
  IconPhoneIncoming,
  IconPhoneMissed,
  IconPhoneOutgoing,
  IconSearch,
  IconShieldCheck,
  IconSliders,
  IconVideo,
} from "../icons";
import { useI18n } from "../i18n";
import { Avatar, Button, EmptyState, FilterChip, Input } from "../primitives";
import { formatDuration, formatTimeShort } from "../format";
import { CallLinksPanel } from "./CallLinksPanel";
import type {
  UiCallHistoryItem,
  UiCallLink,
  UiCallLinkExpiry,
  UiScheduledCall,
} from "../types";

export interface CallsHubProps {
  history: UiCallHistoryItem[];
  scheduled: UiScheduledCall[];
  roomLink?: string;
  callLinks?: UiCallLink[];
  onGenerateCallLink?: (policy: {
    label: string;
    video: boolean;
    allowGuests: boolean;
    requireApproval: boolean;
    expiry: UiCallLinkExpiry;
    maxParticipants: number;
  }) => UiCallLink | void;
  onRevokeCallLink?: (linkId: string) => void;
  onJoinAsGuest?: (displayName: string, link: UiCallLink | null) => void;
  onStartAudio: () => void;
  onStartVideo: () => void;
  onCreateRoom: () => void;
  onJoinRoom: (roomLink: string) => void;
}

type CallFilter = "all" | "missed" | "incoming" | "outgoing";
type CallsMode = "links" | "rooms";

export function CallsHub({
  history,
  scheduled,
  roomLink = "stentor.app/call/team-sync",
  callLinks = [],
  onGenerateCallLink,
  onRevokeCallLink,
  onJoinAsGuest,
  onStartAudio,
  onStartVideo,
  onCreateRoom,
  onJoinRoom,
}: CallsHubProps) {
  const { t } = useI18n();
  const [mode, setMode] = useState<CallsMode>("links");
  const [filter, setFilter] = useState<CallFilter>("all");
  const [joinUrl, setJoinUrl] = useState("");
  const [copied, setCopied] = useState(false);

  const filtered = useMemo(() => {
    if (filter === "all") return history;
    return history.filter((item) => item.direction === filter);
  }, [filter, history]);

  const copyRoomLink = () => {
    void navigator.clipboard?.writeText(roomLink).catch(() => undefined);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="stcl-shell">
      {/* Left Call History Sidebar */}
      <aside className="stcl-shell-sidebar" aria-label={t.callLinks.callHistory}>
        <button
          type="button"
          className="stcl-create-banner"
          onClick={() => setMode("links")}
        >
          <span className="stcl-create-banner-icon" aria-hidden="true">
            <IconLink size={18} />
          </span>
          <span className="stcl-create-banner-copy">
            <strong>{t.callLinks.createBannerTitle}</strong>
            <span>{t.callLinks.createBannerSub}</span>
          </span>
        </button>

        <div className="stcl-history-heading">
          <span>{t.callLinks.callHistory}</span>
          <IconSliders size={14} />
        </div>

        <div className="stcl-history-list">
          {filtered.length === 0 ? (
            <EmptyState
              icon={<IconPhone size={20} />}
              title="No calls recorded"
              description="Start a direct encrypted call or create a group room."
            />
          ) : (
            filtered.map((item) => (
              <div key={item.id} className="stcl-history-row">
                <Avatar name={item.peerName} size="sm" />
                <div className="stcl-history-copy">
                  <div className="stcl-history-name-row">
                    <span className="stcl-history-name st-truncate">
                      {item.peerName}
                    </span>
                  </div>
                  <span className="stcl-history-meta st-tabular">
                    {item.direction === "incoming"
                      ? t.callLinks.incoming
                      : item.direction === "outgoing"
                        ? t.callLinks.outgoing
                        : t.callLinks.missed}{" "}
                    · {formatTimeShort(item.timestampMs)}
                    {item.durationSecs > 0
                      ? ` · ${formatDuration(item.durationSecs * 1000)}`
                      : ""}
                  </span>
                </div>
                <Button
                  variant="icon"
                  size="sm"
                  aria-label={`Call ${item.peerName}`}
                  onClick={item.kind === "video" ? onStartVideo : onStartAudio}
                >
                  {item.kind === "video" ? (
                    <IconVideo size={15} />
                  ) : (
                    <IconPhone size={15} />
                  )}
                </Button>
              </div>
            ))
          )}
        </div>
      </aside>

      {/* Main Calls Hub Panel */}
      <main className="stcl-shell-main">
        <div className="stcl-shell-inner">
          <header className="stcl-topbar">
            <div>
              <div className="stcl-breadcrumb">{t.callLinks.breadcrumb}</div>
              <h1 className="stcl-main-title">{t.callLinks.title}</h1>
            </div>
            <div className="stcl-topbar-right">
              <span className="stcl-e2ee-pill">
                <IconShieldCheck size={14} />
                <span>{t.callLinks.e2eeBadge}</span>
              </span>
              <Button variant="secondary" size="sm" onClick={onStartVideo}>
                {t.callLinks.newCall}
              </Button>
              <Button
                variant="icon"
                size="sm"
                aria-label="Search calls"
                onClick={() => setMode((m) => (m === "links" ? "rooms" : "links"))}
              >
                <IconSearch size={15} />
              </Button>
              <Button variant="icon" size="sm" aria-label="Call link security help">
                <IconHelpCircle size={15} />
              </Button>
            </div>
          </header>

          {mode === "links" ? (
            <CallLinksPanel
              links={callLinks}
              onGenerateLink={(policy) => onGenerateCallLink?.(policy)}
              onRevokeLink={(id) => onRevokeCallLink?.(id)}
              onJoinAsGuest={(name, link) => {
                if (onJoinAsGuest) {
                  onJoinAsGuest(name, link);
                } else {
                  onJoinRoom(link?.shareUrl ?? roomLink);
                }
              }}
            />
          ) : (
            <div className="stcl-hub-grid">
              <section className="stcl-history-pane" aria-label="Call history">
                <div className="stcl-filter-strip">
                  <FilterChip active={filter === "all"} onClick={() => setFilter("all")}>
                    All Calls
                  </FilterChip>
                  <FilterChip
                    active={filter === "missed"}
                    onClick={() => setFilter("missed")}
                    count={history.filter((h) => h.direction === "missed").length}
                  >
                    {t.callLinks.missed}
                  </FilterChip>
                  <FilterChip
                    active={filter === "incoming"}
                    onClick={() => setFilter("incoming")}
                  >
                    {t.callLinks.incoming}
                  </FilterChip>
                  <FilterChip
                    active={filter === "outgoing"}
                    onClick={() => setFilter("outgoing")}
                  >
                    {t.callLinks.outgoing}
                  </FilterChip>
                </div>
                <div className="stcl-history-list">
                  {filtered.map((item) => (
                    <div key={item.id} className="stcl-history-row">
                      <Avatar name={item.peerName} size="sm" />
                      <div className="stcl-history-copy">
                        <div className="stcl-history-name-row">
                          <span
                            className={`stcl-history-dir stcl-history-dir--${item.direction}`}
                          >
                            {item.direction === "incoming" ? (
                              <IconPhoneIncoming size={13} />
                            ) : item.direction === "outgoing" ? (
                              <IconPhoneOutgoing size={13} />
                            ) : (
                              <IconPhoneMissed size={13} />
                            )}
                          </span>
                          <span className="stcl-history-name">{item.peerName}</span>
                        </div>
                        <span className="stcl-history-meta st-tabular">
                          {formatTimeShort(item.timestampMs)}
                          {item.durationSecs > 0
                            ? ` · ${formatDuration(item.durationSecs * 1000)}`
                            : ` · ${t.callLinks.missed}`}
                        </span>
                      </div>
                      <Button
                        variant="icon"
                        size="sm"
                        aria-label={`Call ${item.peerName}`}
                        onClick={item.kind === "video" ? onStartVideo : onStartAudio}
                      >
                        {item.kind === "video" ? (
                          <IconVideo size={15} />
                        ) : (
                          <IconPhone size={15} />
                        )}
                      </Button>
                    </div>
                  ))}
                </div>
              </section>

              <section className="stcl-actions-pane" aria-label="Start or join call">
                <div className="stcl-action-card">
                  <h3>Start New Call</h3>
                  <p>End-to-end encrypted direct audio or video session.</p>
                  <div className="stcl-btn-row">
                    <Button variant="primary" size="md" onClick={onStartAudio}>
                      <IconPhone size={15} />
                      <span>{t.callLinks.audio}</span>
                    </Button>
                    <Button variant="secondary" size="md" onClick={onStartVideo}>
                      <IconVideo size={15} />
                      <span>{t.callLinks.video}</span>
                    </Button>
                  </div>
                </div>

                <div className="stcl-action-card">
                  <h3>Create Group Room</h3>
                  <p>Share an encrypted room link with friends or teammates.</p>
                  <div className="stcl-link-box">
                    <span className="stcl-link-text">{roomLink}</span>
                    <Button
                      variant="icon"
                      size="sm"
                      aria-label="Copy room link"
                      onClick={copyRoomLink}
                    >
                      {copied ? <IconCheck size={14} /> : <IconCopy size={14} />}
                    </Button>
                  </div>
                  <Button variant="secondary" size="sm" onClick={onCreateRoom}>
                    Start room now
                  </Button>
                </div>

                <div className="stcl-action-card">
                  <h3>Join with Link</h3>
                  <p>Paste a room invite link to join an active call.</p>
                  <div className="stcl-join-row">
                    <Input
                      placeholder="stentor.app/call/…"
                      leading={<IconLink size={14} />}
                      value={joinUrl}
                      onChange={(e) => setJoinUrl(e.target.value)}
                    />
                    <Button
                      variant="primary"
                      size="md"
                      onClick={() => onJoinRoom(joinUrl.trim() || roomLink)}
                    >
                      Join
                    </Button>
                  </div>
                </div>

                <div className="stcl-action-card">
                  <div className="stcl-sched-head">
                    <IconCalendar size={15} />
                    <h3>Upcoming Scheduled Calls</h3>
                  </div>
                  <div className="stcl-sched-list">
                    {scheduled.length === 0 ? (
                      <p className="stcl-muted">No upcoming calls scheduled.</p>
                    ) : (
                      scheduled.map((s) => (
                        <div key={s.id} className="stcl-sched-row">
                          <div>
                            <strong>{s.title}</strong>
                            <span className="st-tabular">
                              {formatTimeShort(s.startsAtMs)} · {s.participantCount} invited
                            </span>
                          </div>
                          <Button
                            variant="primary"
                            size="sm"
                            onClick={() => onJoinRoom(s.roomLink)}
                          >
                            Join
                          </Button>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              </section>
            </div>
          )}
        </div>
      </main>
    </div>
  );
}
