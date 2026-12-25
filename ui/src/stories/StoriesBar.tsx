/**
 * `<StoriesBar>` (horizontal circular emerald-ring strip) & `<StoriesViewer>`
 * (fullscreen 24h status viewer with segmented progress bars & floating glass reply pill).
 */
import { useEffect, useState } from "react";
import { IconClose, IconPlus, IconSend } from "../icons";
import { Avatar, Button, Modal } from "../primitives";
import { formatRelativeTime } from "../format";
import type { UiStory } from "../types";

export interface StoriesBarProps {
  stories: UiStory[];
  onPostStory?: (text: string) => void;
  onViewStory?: (story: UiStory) => void;
}

export function StoriesBar({ stories, onPostStory, onViewStory }: StoriesBarProps) {
  const [composeOpen, setComposeOpen] = useState(false);
  const [draft, setDraft] = useState("");
  const active = stories.filter((s) => s.expiresAtMs > Date.now());

  return (
    <>
      <div className="stst-strip" role="region" aria-label="24-hour status updates">
        {onPostStory && (
          <button
            type="button"
            className="stst-item"
            onClick={() => setComposeOpen(true)}
          >
            <span className="stst-add-ring" aria-hidden="true">
              <IconPlus size={18} />
            </span>
            <span className="stst-name">Add status</span>
          </button>
        )}
        {active.map((story) => {
          const label = story.authorDisplayName || story.authorHandle.replace(/^@/, "");
          return (
            <button
              key={story.id}
              type="button"
              className="stst-item"
              onClick={() => onViewStory?.(story)}
            >
              <Avatar
                name={label}
                size="md"
                storyRing={story.viewed ? "viewed" : "unviewed"}
              />
              <span className="stst-name">{label}</span>
            </button>
          );
        })}
      </div>

      <Modal
        open={composeOpen}
        onClose={() => setComposeOpen(false)}
        title="Post 24h status"
        subtitle="Encrypted for your contacts. Expires automatically in 24 hours."
        size="sm"
        footer={
          <>
            <Button variant="ghost" onClick={() => setComposeOpen(false)}>
              Cancel
            </Button>
            <Button
              variant="primary"
              disabled={!draft.trim()}
              onClick={() => {
                onPostStory?.(draft.trim());
                setDraft("");
                setComposeOpen(false);
              }}
            >
              Share status
            </Button>
          </>
        }
      >
        <textarea
          rows={3}
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          placeholder="What's new?"
          className="stst-textarea"
          aria-label="Status update text"
        />
      </Modal>
    </>
  );
}

export interface StoriesViewerProps {
  stories: UiStory[];
  activeIndex: number | null;
  onClose: () => void;
  onReply?: (story: UiStory, text: string) => void;
  onChangeIndex?: (idx: number) => void;
}

export function StoriesViewer({
  stories,
  activeIndex,
  onClose,
  onReply,
  onChangeIndex,
}: StoriesViewerProps) {
  const [reply, setReply] = useState("");

  useEffect(() => {
    if (activeIndex === null) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
      if (e.key === "ArrowRight" && activeIndex < stories.length - 1) {
        onChangeIndex?.(activeIndex + 1);
      }
      if (e.key === "ArrowLeft" && activeIndex > 0) {
        onChangeIndex?.(activeIndex - 1);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [activeIndex, stories.length, onClose, onChangeIndex]);

  if (activeIndex === null || !stories[activeIndex]) return null;
  const story = stories[activeIndex];
  const name = story.authorDisplayName || story.authorHandle.replace(/^@/, "");

  return (
    <div className="stst-viewer" role="dialog" aria-modal="true" aria-label={`Status from ${name}`}>
      <div className="stst-viewer-card">
        <div className="stst-progress-row" aria-hidden="true">
          {stories.map((s, i) => (
            <span
              key={s.id}
              className={`stst-progress-seg${i <= activeIndex ? " is-done" : ""}`}
            />
          ))}
        </div>

        <header className="stst-viewer-head">
          <div className="stst-viewer-author">
            <Avatar name={name} size="sm" />
            <div>
              <strong>{name}</strong>
              <span className="st-tabular">{formatRelativeTime(story.createdAtMs)}</span>
            </div>
          </div>
          <Button variant="icon" size="sm" aria-label="Close status viewer" onClick={onClose}>
            <IconClose size={16} />
          </Button>
        </header>

        <div className="stst-viewer-body">
          <p>{story.text}</p>
        </div>

        <form
          className="stst-viewer-reply"
          onSubmit={(e) => {
            e.preventDefault();
            if (!reply.trim()) return;
            onReply?.(story, reply.trim());
            setReply("");
          }}
        >
          <input
            type="text"
            value={reply}
            onChange={(e) => setReply(e.target.value)}
            placeholder={`Reply to ${name}…`}
            aria-label="Reply to status"
          />
          <button type="submit" className="stc-action-circle is-send" aria-label="Send reply">
            <IconSend size={15} />
          </button>
        </form>
      </div>
    </div>
  );
}
