/**
 * `<BroadcastHub>` — First-class Broadcast & Status workspace tab matching
 * our Nano Banana 3 Broadcast showcase sheet.
 */
import { useMemo, useState } from "react";
import {
  IconArrowLeft,
  IconInfo,
  IconMic,
  IconMore,
  IconPaperclip,
  IconPlus,
  IconRadio,
  IconSearch,
  IconSend,
} from "../icons";
import { Button, EmptyState, Input, Modal, SearchPill } from "../primitives";
import { StoriesBar } from "../stories/StoriesBar";
import { formatRelativeTime, formatTimeShort } from "../format";
import type { UiBroadcastList, UiBroadcastMessage, UiStory } from "../types";

export interface BroadcastHubProps {
  lists: UiBroadcastList[];
  messagesByList: Record<string, UiBroadcastMessage[]>;
  stories: UiStory[];
  onCreateList: (name: string, description?: string) => void;
  onSendBroadcast: (listId: string, text: string) => void;
  onPostStory?: (text: string) => void;
  onViewStory?: (story: UiStory) => void;
}

export function BroadcastHub({
  lists,
  messagesByList,
  stories,
  onCreateList,
  onSendBroadcast,
  onPostStory,
  onViewStory,
}: BroadcastHubProps) {
  const [selectedId, setSelectedId] = useState<string>(lists[0]?.id ?? "");
  const [mobileDetail, setMobileDetail] = useState(false);
  const [query, setQuery] = useState("");
  const [draft, setDraft] = useState("");
  const [createOpen, setCreateOpen] = useState(false);
  const [newName, setNewName] = useState("");
  const [newDesc, setNewDesc] = useState("");

  const filteredLists = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return lists;
    return lists.filter(
      (l) =>
        l.name.toLowerCase().includes(q) ||
        (l.lastMessagePreview?.toLowerCase().includes(q) ?? false)
    );
  }, [lists, query]);

  const activeList = lists.find((l) => l.id === selectedId) ?? lists[0] ?? null;
  const activeHistory = activeList ? (messagesByList[activeList.id] ?? []) : [];

  const handleSend = () => {
    const trimmed = draft.trim();
    if (!trimmed || !activeList) return;
    onSendBroadcast(activeList.id, trimmed);
    setDraft("");
  };

  return (
    <div
      className="stbc-hub"
      data-mobile-detail={mobileDetail ? "true" : "false"}
    >
      {/* Broadcast Lists Sidebar */}
      <aside className="stbc-sidebar" aria-label="Broadcast lists">
        <header className="sts-sidebar-header">
          <h1 className="sts-sidebar-title">Broadcast</h1>
          <button
            type="button"
            className="stbc-add-btn"
            aria-label="New broadcast list"
            onClick={() => setCreateOpen(true)}
          >
            <IconPlus size={18} />
          </button>
        </header>

        <div className="sts-sidebar-search">
          <SearchPill
            value={query}
            onChange={setQuery}
            placeholder="Search lists…"
            ariaLabel="Search broadcast lists"
          />
        </div>

        <div className="stbc-mobile-stories">
          <StoriesBar
            stories={stories}
            onPostStory={onPostStory}
            onViewStory={onViewStory}
          />
        </div>

        <div className="stbc-list-scroll">
          {filteredLists.length === 0 ? (
            <EmptyState
              icon={<IconRadio size={20} />}
              title="No broadcast lists"
              description="Create a list to reach multiple people privately at once."
              action={
                <Button variant="primary" size="sm" onClick={() => setCreateOpen(true)}>
                  Create list
                </Button>
              }
            />
          ) : (
            filteredLists.map((list) => {
              const active = activeList?.id === list.id;
              return (
                <button
                  key={list.id}
                  type="button"
                  aria-current={active ? "true" : undefined}
                  className={`stbc-list-row${active ? " is-active" : ""}`}
                  onClick={() => {
                    setSelectedId(list.id);
                    setMobileDetail(true);
                  }}
                >
                  <div className="stbc-list-copy">
                    <strong>{list.name}</strong>
                    <span className="st-tabular">
                      {list.recipientAccounts.length} recipients
                      {list.lastSentAtMs ? ` · ${formatRelativeTime(list.lastSentAtMs)}` : ""}
                    </span>
                  </div>
                  {active && (
                    <span className="stbc-live-icon" aria-hidden="true">
                      <IconRadio size={15} />
                    </span>
                  )}
                </button>
              );
            })
          )}
        </div>
      </aside>

      {/* Main Broadcast & 24h Status Workspace */}
      <main className="stbc-main">
        {activeList ? (
          <>
            <header className="stbc-top-header">
              <div className="stbc-thread-left">
                <Button
                  variant="icon"
                  size="sm"
                  className="stbc-back-btn"
                  aria-label="Back to broadcast lists"
                  onClick={() => setMobileDetail(false)}
                >
                  <IconArrowLeft size={16} />
                </Button>
                <div>
                  <h2 className="stbc-thread-title">{activeList.name}</h2>
                  <p className="stbc-thread-sub st-tabular">
                    {activeList.recipientAccounts.length} recipients
                  </p>
                </div>
              </div>
              <div className="stbc-header-actions">
                <Button variant="icon" size="sm" aria-label="List details">
                  <IconInfo size={16} />
                </Button>
                <Button variant="icon" size="sm" aria-label="Search broadcasts">
                  <IconSearch size={16} />
                </Button>
                <Button variant="icon" size="sm" aria-label="More options">
                  <IconMore size={16} />
                </Button>
              </div>
            </header>

            <div className="stbc-body-scroll">
              <section className="stbc-stories-strip" aria-label="Status updates">
                <span className="stbc-section-label">Status updates</span>
                <StoriesBar
                  stories={stories}
                  onPostStory={onPostStory}
                  onViewStory={onViewStory}
                />
              </section>

              <div className="stbc-history">
                {activeHistory.length === 0 ? (
                  <EmptyState
                    icon={<IconSend size={20} />}
                    title="No broadcasts sent yet"
                    description="Messages sent here are delivered privately to each recipient."
                  />
                ) : (
                  activeHistory.map((msg) => {
                    const delivPct =
                      msg.recipientCount > 0
                        ? Math.round((msg.deliveredCount / msg.recipientCount) * 100)
                        : 0;
                    const readPct =
                      msg.recipientCount > 0
                        ? Math.round((msg.readCount / msg.recipientCount) * 100)
                        : 0;
                    return (
                      <article key={msg.id} className="stbc-msg-card">
                        <div className="stbc-msg-top">
                          <p className="stbc-msg-text">{msg.text}</p>
                          <span className="stbc-msg-time st-tabular">
                            {formatTimeShort(msg.sentAtMs)}
                          </span>
                        </div>
                        <div className="stbc-msg-stats st-tabular">
                          <span className="stbc-stat-pill">{msg.recipientCount} sent</span>
                          <span className="stbc-stat-pill">Delivered {delivPct}%</span>
                          <span className="stbc-stat-pill">Read {readPct}%</span>
                        </div>
                      </article>
                    );
                  })
                )}
              </div>
            </div>

            <div className="stbc-composer-wrap">
              <form
                className="stbc-composer"
                onSubmit={(e) => {
                  e.preventDefault();
                  handleSend();
                }}
              >
                <button
                  type="button"
                  className="stc-pill-icon"
                  aria-label="Attach file"
                >
                  <IconPaperclip size={17} />
                </button>
                <input
                  type="text"
                  className="stbc-composer-input"
                  value={draft}
                  onChange={(e) => setDraft(e.target.value)}
                  placeholder={`Broadcast a message to ${activeList.name}…`}
                  aria-label="Broadcast message input"
                />
                <button
                  type="button"
                  className="stc-pill-icon"
                  aria-label="Voice broadcast"
                >
                  <IconMic size={17} />
                </button>
                <button
                  type="submit"
                  disabled={!draft.trim()}
                  aria-label="Send broadcast"
                  className={`stc-action-circle is-send${!draft.trim() ? " is-dim" : ""}`}
                >
                  <IconSend size={15} />
                </button>
              </form>
            </div>
          </>
        ) : (
          <EmptyState
            icon={<IconRadio size={24} />}
            title="Select or create a broadcast list"
            description="Send updates to everyone in a list without creating a group chat."
            action={
              <Button variant="primary" onClick={() => setCreateOpen(true)}>
                Create list
              </Button>
            }
          />
        )}
      </main>

      <Modal
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        title="New broadcast list"
        subtitle="Recipients receive your message individually in their direct chat."
        size="sm"
        footer={
          <>
            <Button variant="ghost" onClick={() => setCreateOpen(false)}>
              Cancel
            </Button>
            <Button
              variant="primary"
              disabled={!newName.trim()}
              onClick={() => {
                onCreateList(newName.trim(), newDesc.trim() || undefined);
                setNewName("");
                setNewDesc("");
                setCreateOpen(false);
              }}
            >
              Create list
            </Button>
          </>
        }
      >
        <div className="st-stack">
          <Input
            label="List name"
            placeholder="Release updates"
            value={newName}
            onChange={(e) => setNewName(e.target.value)}
          />
          <Input
            label="Description (optional)"
            placeholder="People who get project milestones"
            value={newDesc}
            onChange={(e) => setNewDesc(e.target.value)}
          />
        </div>
      </Modal>
    </div>
  );
}
