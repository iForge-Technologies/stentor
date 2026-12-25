/**
 * `<ChannelsHub>` — Broadcast Channels workspace matching the Phase 11 Nano Banana
 * reference mockup. Uses existing Layer 1 primitives, `--st-*` tokens, Liquid Glass
 * floating header capsule + bottom action pill, and full i18n/RTL support.
 */
import { useMemo, useState } from "react";
import {
  IconArrowLeft,
  IconBell,
  IconBellOff,
  IconCheck,
  IconCode,
  IconEye,
  IconFile,
  IconLink,
  IconLock,
  IconPalette,
  IconPlus,
  IconRadio,
  IconSend,
  IconShield,
  IconVerifiedBadge,
} from "../icons";
import { formatMessage, useI18n } from "../i18n";
import { Button, EmptyState, Input, Modal, SearchPill } from "../primitives";
import type { UiChannel, UiChannelPost } from "../types";

export interface ChannelsHubProps {
  channels: UiChannel[];
  postsByChannel: Record<string, UiChannelPost[]>;
  onCreateChannel: (input: { title: string; handle: string; description: string }) => void;
  onToggleFollow: (channelId: string) => void;
  onToggleMute: (channelId: string) => void;
  onToggleReaction: (channelId: string, postId: string, label: string) => void;
  onPublishPost?: (channelId: string, title: string, body: string) => void;
  onCopyLink?: (channel: UiChannel) => void;
}

function formatCompactCount(n: number): string {
  if (n >= 1000) {
    const val = (n / 1000).toFixed(n % 1000 === 0 ? 0 : 1);
    return `${val}k`;
  }
  return String(n);
}

function isValidHandle(raw: string): boolean {
  const cleaned = raw.trim().replace(/^@/, "");
  if (cleaned.length < 3 || cleaned.length > 32) return false;
  if (!/^[a-z0-9][a-z0-9_-]*[a-z0-9]$/.test(cleaned)) return false;
  return !/[-_]{2}/.test(cleaned);
}

function ChannelIcon({ kind }: { kind?: UiChannel["iconKind"] }) {
  switch (kind) {
    case "release":
      return <IconFile size={18} />;
    case "design":
      return <IconPalette size={18} />;
    case "security":
      return <IconShield size={18} />;
    case "engineering":
    default:
      return <IconCode size={18} />;
  }
}

export function ChannelsHub({
  channels,
  postsByChannel,
  onCreateChannel,
  onToggleFollow,
  onToggleMute,
  onToggleReaction,
  onPublishPost,
  onCopyLink,
}: ChannelsHubProps) {
  const { t } = useI18n();
  const [selectedId, setSelectedId] = useState<string>(channels[0]?.id ?? "");
  const [mobileDetail, setMobileDetail] = useState(false);
  const [query, setQuery] = useState("");
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const [createOpen, setCreateOpen] = useState(false);
  const [newTitle, setNewTitle] = useState("");
  const [newHandle, setNewHandle] = useState("");
  const [newDesc, setNewDesc] = useState("");
  const [handleError, setHandleError] = useState<string | null>(null);

  const [publishOpen, setPublishOpen] = useState(false);
  const [postTitle, setPostTitle] = useState("");
  const [postBody, setPostBody] = useState("");

  const filteredChannels = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return channels;
    return channels.filter(
      (c) =>
        c.title.toLowerCase().includes(q) ||
        c.handle.toLowerCase().includes(q) ||
        c.description.toLowerCase().includes(q)
    );
  }, [channels, query]);

  const activeChannel =
    channels.find((c) => c.id === selectedId) ?? channels[0] ?? null;
  const activePosts = activeChannel
    ? (postsByChannel[activeChannel.id] ?? [])
    : [];

  const handleCopy = (channel: UiChannel) => {
    const shareUrl = `${window.location.origin}/c/${channel.handle}`;
    void navigator.clipboard?.writeText(shareUrl).catch(() => undefined);
    setCopiedId(channel.id);
    onCopyLink?.(channel);
    window.setTimeout(() => setCopiedId((prev) => (prev === channel.id ? null : prev)), 1800);
  };

  const submitCreate = () => {
    const cleanHandle = newHandle.trim().replace(/^@/, "");
    if (!isValidHandle(cleanHandle)) {
      setHandleError(t.channels.invalidHandleError);
      return;
    }
    if (!newTitle.trim()) return;
    setHandleError(null);
    onCreateChannel({
      title: newTitle.trim(),
      handle: cleanHandle,
      description: newDesc.trim(),
    });
    setNewTitle("");
    setNewHandle("");
    setNewDesc("");
    setCreateOpen(false);
  };

  const submitPost = () => {
    if (!activeChannel || !onPublishPost) return;
    if (!postTitle.trim() && !postBody.trim()) return;
    onPublishPost(activeChannel.id, postTitle.trim(), postBody.trim());
    setPostTitle("");
    setPostBody("");
    setPublishOpen(false);
  };

  return (
    <div
      className="stch-hub"
      data-mobile-detail={mobileDetail ? "true" : "false"}
    >
      {/* Left Channel Directory Sidebar */}
      <aside className="stch-sidebar" aria-label={t.channels.title}>
        <header className="stch-sidebar-header">
          <h1 className="stch-sidebar-title">{t.channels.title}</h1>
          <Button
            variant="primary"
            size="sm"
            className="stch-new-btn"
            onClick={() => setCreateOpen(true)}
          >
            <IconPlus size={14} />
            <span>{t.channels.newChannel}</span>
          </Button>
        </header>

        <div className="stch-sidebar-search">
          <SearchPill
            value={query}
            onChange={setQuery}
            placeholder={t.channels.searchPlaceholder}
            ariaLabel={t.channels.searchPlaceholder}
          />
        </div>

        <div className="stch-list-scroll" role="list">
          {filteredChannels.length === 0 ? (
            <EmptyState
              icon={<IconRadio size={20} />}
              title={t.channels.emptyTitle}
              description={t.channels.emptyDesc}
              action={
                <Button variant="primary" size="sm" onClick={() => setCreateOpen(true)}>
                  {t.channels.newChannel}
                </Button>
              }
            />
          ) : (
            filteredChannels.map((ch) => {
              const active = activeChannel?.id === ch.id;
              return (
                <button
                  key={ch.id}
                  type="button"
                  role="listitem"
                  aria-current={active ? "true" : undefined}
                  className={`stch-channel-row${active ? " is-active" : ""}`}
                  onClick={() => {
                    setSelectedId(ch.id);
                    setMobileDetail(true);
                  }}
                >
                  <span className="stch-channel-badge-icon" aria-hidden="true">
                    <ChannelIcon kind={ch.iconKind} />
                  </span>
                  <span className="stch-channel-copy">
                    <span className="stch-channel-title-row">
                      <strong className="stch-channel-name st-truncate">{ch.title}</strong>
                      {ch.verified && (
                        <IconVerifiedBadge size={14} className="stch-verified-icon" />
                      )}
                      {ch.lastPostAtLabel && (
                        <span className="stch-channel-time st-tabular">
                          {ch.lastPostAtLabel}
                        </span>
                      )}
                    </span>
                    <span className="stch-channel-sub-row">
                      <span className="stch-channel-subs st-tabular">
                        {formatMessage(t.channels.subscribersCount, {
                          count: formatCompactCount(ch.subscriberCount),
                        })}
                      </span>
                      {ch.unreadCount > 0 && (
                        <span className="stch-unread-pill st-tabular">
                          {ch.unreadCount > 99 ? "99+" : ch.unreadCount}
                        </span>
                      )}
                    </span>
                  </span>
                </button>
              );
            })
          )}
        </div>
      </aside>

      {/* Main Broadcast Channel Feed */}
      <main className="stch-main">
        {activeChannel ? (
          <>
            <div className="stch-header-wrap">
              <header className="stch-glass-header">
                <div className="stch-header-identity">
                  <Button
                    variant="icon"
                    size="sm"
                    className="stch-back-btn"
                    aria-label={t.channels.backToChannels}
                    onClick={() => setMobileDetail(false)}
                  >
                    <IconArrowLeft size={16} />
                  </Button>
                  <span className="stch-channel-badge-icon is-header" aria-hidden="true">
                    <ChannelIcon kind={activeChannel.iconKind} />
                  </span>
                  <div className="stch-header-copy">
                    <div className="stch-header-name-row">
                      <h2 className="stch-header-title st-truncate">
                        {activeChannel.title}
                      </h2>
                      {activeChannel.verified && (
                        <IconVerifiedBadge size={16} className="stch-verified-icon" />
                      )}
                    </div>
                    <p className="stch-header-meta st-tabular">
                      @{activeChannel.handle} ·{" "}
                      {formatMessage(t.channels.subscribersCount, {
                        count: formatCompactCount(activeChannel.subscriberCount),
                      })}
                    </p>
                  </div>
                </div>
                <div className="stch-header-actions">
                  {activeChannel.canPublish && onPublishPost && (
                    <Button
                      variant="icon"
                      size="sm"
                      onClick={() => setPublishOpen(true)}
                      aria-label={t.channels.publishPost}
                    >
                      <IconSend size={15} />
                    </Button>
                  )}
                  <Button
                    variant="icon"
                    size="sm"
                    aria-label={
                      activeChannel.muted
                        ? t.channels.unmuteNotifications
                        : t.channels.muteNotifications
                    }
                    aria-pressed={Boolean(activeChannel.muted)}
                    onClick={() => onToggleMute(activeChannel.id)}
                  >
                    {activeChannel.muted ? (
                      <IconBellOff size={16} />
                    ) : (
                      <IconBell size={16} />
                    )}
                  </Button>
                  <Button
                    variant="icon"
                    size="sm"
                    aria-label={
                      copiedId === activeChannel.id
                        ? t.channels.linkCopied
                        : t.channels.copyLink
                    }
                    onClick={() => handleCopy(activeChannel)}
                  >
                    {copiedId === activeChannel.id ? (
                      <IconCheck size={16} />
                    ) : (
                      <IconLink size={16} />
                    )}
                  </Button>
                </div>
              </header>
            </div>

            <div className="stch-feed-scroll">
              <div className="stch-feed-stack">
                {activePosts.map((post) => (
                  <article
                    key={post.id}
                    className={`stch-post-card${post.isLatest ? " is-latest" : ""}`}
                  >
                    <div className="stch-post-meta-row">
                      <span className="stch-post-meta st-tabular">
                        {activeChannel.title} · {post.publishedAtLabel}
                      </span>
                      {post.isLatest && (
                        <span className="stch-latest-pill">{t.channels.latest}</span>
                      )}
                    </div>
                    <h3 className="stch-post-title">{post.title}</h3>
                    <p className="stch-post-body">{post.body}</p>
                    <div className="stch-post-footer">
                      <div className="stch-reactions">
                        {post.reactions.map((rx) => (
                          <button
                            key={rx.label}
                            type="button"
                            aria-pressed={rx.reactedByMe}
                            className={`stch-rx-pill st-tabular${rx.reactedByMe ? " is-active" : ""}`}
                            onClick={() =>
                              onToggleReaction(activeChannel.id, post.id, rx.label)
                            }
                          >
                            <span aria-hidden="true">{rx.label}</span>
                            <span>{rx.count}</span>
                          </button>
                        ))}
                      </div>
                      <span className="stch-post-views st-tabular">
                        <IconEye size={14} />
                        <span>
                          {formatMessage(t.channels.viewsCount, {
                            count: formatCompactCount(post.viewCount),
                          })}
                        </span>
                      </span>
                    </div>
                  </article>
                ))}
              </div>
            </div>

            <div className="stch-bottom-pill-wrap">
              <div className="stch-bottom-pill" role="toolbar" aria-label={activeChannel.title}>
                <button
                  type="button"
                  aria-pressed={activeChannel.subscribed !== false}
                  className="stch-pill-action"
                  onClick={() => onToggleFollow(activeChannel.id)}
                >
                  <IconCheck size={15} />
                  <span>
                    {activeChannel.subscribed !== false
                      ? t.channels.following
                      : t.channels.follow}
                  </span>
                </button>
                <span className="stch-pill-divider" aria-hidden="true" />
                <button
                  type="button"
                  aria-pressed={Boolean(activeChannel.muted)}
                  className="stch-pill-action"
                  onClick={() => onToggleMute(activeChannel.id)}
                >
                  {activeChannel.muted ? (
                    <IconBellOff size={15} />
                  ) : (
                    <IconBell size={15} />
                  )}
                  <span>
                    {activeChannel.muted
                      ? t.channels.unmuteNotifications
                      : t.channels.muteNotifications}
                  </span>
                </button>
              </div>
            </div>
          </>
        ) : (
          <EmptyState
            icon={<IconRadio size={24} />}
            title={t.channels.emptyTitle}
            description={t.channels.emptyDesc}
          />
        )}
      </main>

      {/* Create Broadcast Channel Modal */}
      <Modal
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        title={t.channels.createModalTitle}
        subtitle={t.channels.createModalSubtitle}
        size="sm"
        footer={
          <>
            <Button variant="ghost" onClick={() => setCreateOpen(false)}>
              {t.channels.cancel}
            </Button>
            <Button
              variant="primary"
              disabled={!newTitle.trim() || !newHandle.trim()}
              onClick={submitCreate}
            >
              {t.channels.createSubmit}
            </Button>
          </>
        }
      >
        <div className="st-stack">
          <Input
            label={t.channels.channelNameLabel}
            placeholder="Release Notes"
            value={newTitle}
            onChange={(e) => setNewTitle(e.target.value)}
          />
          <Input
            label={t.channels.channelHandleLabel}
            placeholder="release-notes"
            value={newHandle}
            error={handleError}
            onChange={(e) => {
              setNewHandle(e.target.value);
              if (handleError) setHandleError(null);
            }}
          />
          <Input
            label={t.channels.channelDescLabel}
            placeholder="Verified updates and security notes"
            value={newDesc}
            onChange={(e) => setNewDesc(e.target.value)}
          />
          <p className="stch-modal-note">
            <IconLock size={13} />
            <span>{t.channels.adminOnlyNote}</span>
          </p>
        </div>
      </Modal>

      {/* Publish Channel Post Modal (Admins/Owners) */}
      <Modal
        open={publishOpen}
        onClose={() => setPublishOpen(false)}
        title={t.channels.publishPost}
        subtitle={activeChannel?.title}
        size="md"
        footer={
          <>
            <Button variant="ghost" onClick={() => setPublishOpen(false)}>
              {t.channels.cancel}
            </Button>
            <Button
              variant="primary"
              disabled={!postTitle.trim() && !postBody.trim()}
              onClick={submitPost}
            >
              <IconSend size={14} />
              <span>{t.channels.publishPost}</span>
            </Button>
          </>
        }
      >
        <div className="st-stack">
          <Input
            label={t.channels.publishPost}
            placeholder={t.channels.publishTitlePlaceholder}
            value={postTitle}
            onChange={(e) => setPostTitle(e.target.value)}
          />
          <label className="stch-textarea-label">
            <textarea
              className="stch-textarea"
              rows={4}
              placeholder={t.channels.publishBodyPlaceholder}
              value={postBody}
              onChange={(e) => setPostBody(e.target.value)}
            />
          </label>
        </div>
      </Modal>
    </div>
  );
}
