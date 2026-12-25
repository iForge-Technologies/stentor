/**
 * `<MessageComposer>` — Floating Liquid Glass Pill Composer (inset `16px`).
 *
 * Left `+` button opens the floating Glass Attachment Popover (Media, Document,
 * Interactive Poll, Location, Contact Card, Disappearing Timer, Audio Clip),
 * plus compact `Aa` formatting popover toggle; center borderless auto-grow
 * textarea with integrated reply/edit banner; right Emoji trigger + contextual
 * circular action button (Mic when empty -> morphs to `#5EBE97` Send arrow).
 */
import { memo, useCallback, useEffect, useRef, useState } from "react";
import type { KeyboardEvent } from "react";
import {
  IconAudioClip,
  IconClose,
  IconFile,
  IconImage,
  IconMapPin,
  IconMic,
  IconPlus,
  IconPoll,
  IconSend,
  IconSmile,
  IconTimer,
  IconUser,
} from "../icons";
import { GlassPopover } from "../primitives";
import type { UiGroupMember, UiMessage, UiUploadProgress } from "../types";

export interface MessageComposerProps {
  conversationId: string;
  draft?: string;
  replyTo?: UiMessage | null;
  editing?: UiMessage | null;
  members?: UiGroupMember[];
  uploads?: UiUploadProgress[];
  placeholder?: string;
  onSend: (text: string) => void;
  onDraftChange?: (conversationId: string, draft: string) => void;
  onCancelContext?: () => void;
  onUploadFiles?: (files: File[]) => void;
  onInsertRich?: (
    kind: "poll" | "location" | "contact" | "voice" | "timer"
  ) => void;
}

const FORMAT_SNIPPETS = [
  { label: "B", title: "Bold", pre: "**", post: "**", sample: "bold" },
  { label: "I", title: "Italic", pre: "*", post: "*", sample: "italic" },
  { label: "S", title: "Strike", pre: "~~", post: "~~", sample: "text" },
  { label: "</>", title: "Inline code", pre: "`", post: "`", sample: "code" },
];

export const MessageComposer = memo(function MessageComposer({
  conversationId,
  draft = "",
  replyTo = null,
  editing = null,
  uploads = [],
  placeholder = "Message…",
  onSend,
  onDraftChange,
  onCancelContext,
  onUploadFiles,
  onInsertRich,
}: MessageComposerProps) {
  const [text, setText] = useState(editing ? editing.text : draft);
  const [attachOpen, setAttachOpen] = useState(false);
  const [formatOpen, setFormatOpen] = useState(false);
  const [emojiOpen, setEmojiOpen] = useState(false);

  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const docInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    setText(editing ? editing.text : draft);
  }, [conversationId, editing?.id]);

  useEffect(() => {
    const el = textareaRef.current;
    if (!el) return;
    if (!text) {
      el.style.height = "34px";
      return;
    }
    el.style.height = "34px";
    el.style.height = `${Math.min(el.scrollHeight, 132)}px`;
  }, [text]);

  const update = useCallback(
    (next: string) => {
      setText(next);
      onDraftChange?.(conversationId, next);
    },
    [conversationId, onDraftChange]
  );

  const handleSend = useCallback(() => {
    const trimmed = text.trim();
    if (!trimmed) return;
    onSend(trimmed);
    setText("");
    onDraftChange?.(conversationId, "");
  }, [conversationId, onDraftChange, onSend, text]);

  const handleKeyDown = useCallback(
    (e: KeyboardEvent<HTMLTextAreaElement>) => {
      if (e.key === "Enter" && !e.shiftKey) {
        e.preventDefault();
        handleSend();
      } else if (e.key === "Escape" && (replyTo || editing)) {
        e.preventDefault();
        onCancelContext?.();
      }
    },
    [editing, handleSend, onCancelContext, replyTo]
  );

  const applyFormat = useCallback(
    (pre: string, post: string, sample: string) => {
      const el = textareaRef.current;
      if (!el) return;
      const start = el.selectionStart;
      const end = el.selectionEnd;
      const sel = text.slice(start, end) || sample;
      update(`${text.slice(0, start)}${pre}${sel}${post}${text.slice(end)}`);
      setFormatOpen(false);
      el.focus();
    },
    [text, update]
  );

  const hasText = text.trim().length > 0;

  return (
    <div className="stc-composer-wrap">
      <div className="stc-fade-bottom" aria-hidden="true" />

      {uploads.length > 0 && (
        <div className="stc-uploads">
          {uploads.map((u) => {
            const pct =
              u.totalBytes > 0
                ? Math.round((u.transferredBytes / u.totalBytes) * 100)
                : 0;
            return (
              <div key={u.id} className="stc-upload-item st-tabular">
                <span>{u.fileName}</span>
                <span>{u.status === "done" ? "Done" : `${pct}%`}</span>
              </div>
            );
          })}
        </div>
      )}

      <div className="stc-composer-pill">
        {(replyTo || editing) && (
          <div className="stc-composer-context">
            <div className="stc-composer-context-copy">
              <strong>
                {editing
                  ? "Editing message"
                  : `Replying to ${replyTo?.senderDisplayName || replyTo?.senderHandle.replace(/^@/, "")}`}
              </strong>
              <span>{editing ? editing.text : replyTo?.text}</span>
            </div>
            <button
              type="button"
              className="stc-ctx-close"
              aria-label={editing ? "Cancel edit" : "Cancel reply"}
              onClick={onCancelContext}
            >
              <IconClose size={14} />
            </button>
          </div>
        )}

        <div className="stc-composer-bar">
          <div className="stc-composer-anchor">
            <button
              type="button"
              className={`stc-pill-icon${attachOpen ? " is-active" : ""}`}
              aria-label="Open attachments menu"
              aria-expanded={attachOpen}
              onClick={() => {
                setAttachOpen((v) => !v);
                setFormatOpen(false);
                setEmojiOpen(false);
              }}
            >
              <IconPlus size={18} />
            </button>

            <GlassPopover
              open={attachOpen}
              onClose={() => setAttachOpen(false)}
              className="stc-attach-popover"
              ariaLabel="Attachments"
            >
              <div className="stc-attach-grid">
                <button
                  type="button"
                  role="menuitem"
                  className="stc-attach-item"
                  onClick={() => {
                    fileInputRef.current?.click();
                    setAttachOpen(false);
                  }}
                >
                  <IconImage size={16} />
                  <span>Media</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  className="stc-attach-item"
                  onClick={() => {
                    onInsertRich?.("location");
                    setAttachOpen(false);
                  }}
                >
                  <IconMapPin size={16} />
                  <span>Location</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  className="stc-attach-item"
                  onClick={() => {
                    docInputRef.current?.click();
                    setAttachOpen(false);
                  }}
                >
                  <IconFile size={16} />
                  <span>Document</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  className="stc-attach-item"
                  onClick={() => {
                    onInsertRich?.("contact");
                    setAttachOpen(false);
                  }}
                >
                  <IconUser size={16} />
                  <span>Contact Card</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  className="stc-attach-item"
                  onClick={() => {
                    onInsertRich?.("poll");
                    setAttachOpen(false);
                  }}
                >
                  <IconPoll size={16} />
                  <span>Interactive Poll</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  className="stc-attach-item"
                  onClick={() => {
                    onInsertRich?.("timer");
                    setAttachOpen(false);
                  }}
                >
                  <IconTimer size={16} />
                  <span>Disappearing Timer</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  className="stc-attach-item"
                  onClick={() => {
                    onInsertRich?.("voice");
                    setAttachOpen(false);
                  }}
                >
                  <IconAudioClip size={16} />
                  <span>Audio Clip</span>
                </button>
              </div>
            </GlassPopover>
          </div>

          <div className="stc-composer-anchor stc-aa-wrap">
            <button
              type="button"
              className={`stc-aa-btn${formatOpen ? " is-active" : ""}`}
              aria-label="Formatting"
              aria-expanded={formatOpen}
              onClick={() => {
                setFormatOpen((v) => !v);
                setAttachOpen(false);
                setEmojiOpen(false);
              }}
            >
              Aa
            </button>
            <GlassPopover
              open={formatOpen}
              onClose={() => setFormatOpen(false)}
              className="stc-format-popover"
              ariaLabel="Text formatting"
            >
              {FORMAT_SNIPPETS.map((f) => (
                <button
                  key={f.label}
                  type="button"
                  className="stc-format-btn"
                  title={f.title}
                  onClick={() => applyFormat(f.pre, f.post, f.sample)}
                >
                  {f.label}
                </button>
              ))}
            </GlassPopover>
          </div>

          <input
            ref={fileInputRef}
            type="file"
            accept="image/*,video/*"
            hidden
            multiple
            onChange={(e) => {
              const files = Array.from(e.target.files ?? []);
              if (files.length) onUploadFiles?.(files);
              e.target.value = "";
            }}
          />
          <input
            ref={docInputRef}
            type="file"
            hidden
            multiple
            onChange={(e) => {
              const files = Array.from(e.target.files ?? []);
              if (files.length) onUploadFiles?.(files);
              e.target.value = "";
            }}
          />

          <textarea
            ref={textareaRef}
            rows={1}
            value={text}
            placeholder={placeholder}
            aria-label="Message input"
            className="stc-composer-input"
            onChange={(e) => update(e.target.value)}
            onKeyDown={handleKeyDown}
          />

          <div className="stc-composer-anchor">
            <button
              type="button"
              className="stc-pill-icon"
              aria-label="Insert emoji"
              onClick={() => {
                setEmojiOpen((v) => !v);
                setAttachOpen(false);
                setFormatOpen(false);
              }}
            >
              <IconSmile size={18} />
            </button>
            <GlassPopover
              open={emojiOpen}
              onClose={() => setEmojiOpen(false)}
              className="stc-emoji-popover"
              ariaLabel="Emoji picker"
            >
              {["👍", "❤️", "😂", "🎉", "🔒", "🚀", "👏", "🔥"].map((em) => (
                <button
                  key={em}
                  type="button"
                  className="stc-hud-emoji"
                  onClick={() => {
                    update(`${text}${em}`);
                    setEmojiOpen(false);
                  }}
                >
                  {em}
                </button>
              ))}
            </GlassPopover>
          </div>

          <button
            type="button"
            aria-label={hasText ? (editing ? "Save edit" : "Send message") : "Record voice note"}
            className={`stc-action-circle${hasText ? " is-send" : ""}`}
            onClick={() => {
              if (hasText) {
                handleSend();
              } else {
                onInsertRich?.("voice");
              }
            }}
          >
            {hasText ? <IconSend size={16} /> : <IconMic size={16} />}
          </button>
        </div>
      </div>
    </div>
  );
});
