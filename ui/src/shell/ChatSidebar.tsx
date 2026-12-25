/**
 * `<ChatSidebar>` — Desktop chat list & Mobile home list with circular Stories row.
 */
import { memo, useCallback, useMemo, useState } from "react";
import {
  IconBellOff,
  IconBookmark,
  IconCompose,
  IconLock,
  IconPin,
  IconShieldCheck,
  IconUsers,
} from "../icons";
import { Avatar, Button, EmptyState, FilterChip, SearchPill } from "../primitives";
import { formatTimeShort } from "../format";
import { StoriesBar } from "../stories/StoriesBar";
import type { UiConversation, UiStory } from "../types";

export interface ChatSidebarProps {
  conversations: UiConversation[];
  activeId: string | null;
  stories?: UiStory[];
  onSelect: (id: string) => void;
  onCreate: () => void;
  onOpenPalette: () => void;
  onPostStory?: (text: string) => void;
  onViewStory?: (story: UiStory) => void;
  showMobileStories?: boolean;
}

type FilterKey = "all" | "unread" | "archived" | "muted" | string;

interface ConversationRowProps {
  conv: UiConversation;
  isActive: boolean;
  onSelect: (id: string) => void;
}

const ConversationRow = memo(function ConversationRow({
  conv,
  isActive,
  onSelect,
}: ConversationRowProps) {
  const isSelf = conv.handle === "@self";
  const handleClick = useCallback(() => onSelect(conv.id), [onSelect, conv.id]);

  return (
    <button
      type="button"
      aria-current={isActive ? "true" : undefined}
      className={`sts-conv-row${isActive ? " is-active" : ""}${conv.secretMode ? " is-secret" : ""}`}
      onClick={handleClick}
    >
      <Avatar
        name={conv.title}
        src={conv.avatarUrl}
        size="md"
        online={conv.online && !isSelf}
        icon={
          isSelf ? (
            <IconBookmark size={16} />
          ) : conv.kind === "group" ? (
            <IconUsers size={16} />
          ) : undefined
        }
      />
      <div className="sts-conv-body">
        <div className="sts-conv-top">
          <span className="sts-conv-title">
            <span className="sts-truncate">{conv.title}</span>
            {conv.secretMode && (
              <IconLock size={12} className="sts-icon-ephemeral" />
            )}
            {conv.verified && !conv.secretMode && (
              <IconShieldCheck size={13} className="sts-icon-verified" />
            )}
          </span>
          <span className="sts-conv-time st-tabular">
            {formatTimeShort(conv.lastMessageAtMs)}
          </span>
        </div>
        <div className="sts-conv-bottom">
          <span className="sts-conv-preview">
            {conv.draft ? (
              <>
                <strong className="sts-draft-tag">Draft:</strong> {conv.draft}
              </>
            ) : (
              conv.lastMessagePreview
            )}
          </span>
          <span className="sts-conv-badges">
            {conv.pinned && <IconPin size={12} className="sts-icon-muted" />}
            {conv.muted && <IconBellOff size={12} className="sts-icon-muted" />}
            {conv.unreadCount > 0 && (
              <span className="sts-unread st-tabular">
                {conv.unreadCount > 99 ? "99+" : conv.unreadCount}
              </span>
            )}
          </span>
        </div>
      </div>
    </button>
  );
});

export const ChatSidebar = memo(function ChatSidebar({
  conversations,
  activeId,
  stories = [],
  onSelect,
  onCreate,
  onOpenPalette,
  onPostStory,
  onViewStory,
  showMobileStories = true,
}: ChatSidebarProps) {
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<FilterKey>("all");

  const labelFilters = useMemo(() => {
    const set = new Set<string>();
    for (const c of conversations) {
      for (const l of c.labels) set.add(l);
    }
    return Array.from(set).sort();
  }, [conversations]);

  const unreadCount = useMemo(
    () => conversations.filter((c) => c.unreadCount > 0 && !c.archived).length,
    [conversations]
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return [...conversations]
      .filter((c) => {
        if (filter === "unread") return c.unreadCount > 0 && !c.archived;
        if (filter === "archived") return Boolean(c.archived);
        if (filter === "muted") return Boolean(c.muted);
        if (filter !== "all") return c.labels.includes(filter) && !c.archived;
        return !c.archived;
      })
      .filter((c) => {
        if (!q) return true;
        return (
          c.title.toLowerCase().includes(q) ||
          c.handle.toLowerCase().includes(q) ||
          c.lastMessagePreview.toLowerCase().includes(q)
        );
      })
      .sort((a, b) => {
        if (Boolean(a.pinned) !== Boolean(b.pinned)) return a.pinned ? -1 : 1;
        return b.lastMessageAtMs - a.lastMessageAtMs;
      });
  }, [conversations, filter, query]);

  return (
    <aside className="sts-sidebar" aria-label="Chats">
      <header className="sts-sidebar-header">
        <h1 className="sts-sidebar-title">Chats</h1>
        <Button variant="icon" size="sm" aria-label="New chat" onClick={onCreate}>
          <IconCompose size={17} />
        </Button>
      </header>

      {showMobileStories && stories.length > 0 && (
        <div className="sts-mobile-stories">
          <StoriesBar
            stories={stories}
            onPostStory={onPostStory}
            onViewStory={onViewStory}
          />
        </div>
      )}

      <div className="sts-sidebar-search">
        <SearchPill
          value={query}
          onChange={setQuery}
          placeholder="Search commands & chats…"
          shortcutHint="⌘K"
          ariaLabel="Search chats"
          onShortcutClick={onOpenPalette}
        />
      </div>

      <div className="sts-filter-strip" role="group" aria-label="Filter chats">
        <FilterChip active={filter === "all"} onClick={() => setFilter("all")}>
          All
        </FilterChip>
        <FilterChip
          active={filter === "unread"}
          onClick={() => setFilter("unread")}
          count={unreadCount}
        >
          Unread
        </FilterChip>
        <FilterChip active={filter === "archived"} onClick={() => setFilter("archived")}>
          Archived
        </FilterChip>
        <FilterChip active={filter === "muted"} onClick={() => setFilter("muted")}>
          Muted
        </FilterChip>
        {labelFilters.map((label) => (
          <FilterChip
            key={label}
            active={filter === label}
            onClick={() => setFilter(label)}
          >
            {label}
          </FilterChip>
        ))}
      </div>

      <div className="sts-conv-list">
        {filtered.length === 0 ? (
          <EmptyState
            title="No matching chats"
            description="Adjust filters or start a new encrypted conversation."
            action={
              <Button variant="secondary" size="sm" onClick={onCreate}>
                New chat
              </Button>
            }
          />
        ) : (
          filtered.map((conv) => (
            <ConversationRow
              key={conv.id}
              conv={conv}
              isActive={conv.id === activeId}
              onSelect={onSelect}
            />
          ))
        )}
      </div>
    </aside>
  );
});
