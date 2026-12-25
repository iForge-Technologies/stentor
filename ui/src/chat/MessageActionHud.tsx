/**
 * `<MessageActionHud>` — Hover / long-press Liquid Glass emoji reaction bar
 * + floating contextual menu (Reply, Copy, Edit, Forward, Pin, Star, Delete).
 */
import { memo } from "react";
import {
  IconCopy,
  IconEdit,
  IconForward,
  IconPin,
  IconPlus,
  IconReply,
  IconStar,
  IconTrash,
} from "../icons";
import type { UiMessage } from "../types";

export const QUICK_REACTIONS = ["👍", "❤️", "😂", "😮", "😢", "🙏"] as const;

export interface MessageActionHudProps {
  message: UiMessage;
  isOwn: boolean;
  open: boolean;
  onClose: () => void;
  onReact: (emoji: string) => void;
  onReply: () => void;
  onCopy: () => void;
  onEdit?: () => void;
  onForward: () => void;
  onPin: () => void;
  onStar: () => void;
  onDeleteEveryone?: () => void;
}

export const MessageActionHud = memo(function MessageActionHud({
  message,
  isOwn,
  open,
  onClose,
  onReact,
  onReply,
  onCopy,
  onEdit,
  onForward,
  onPin,
  onStar,
  onDeleteEveryone,
}: MessageActionHudProps) {
  if (!open) return null;

  const act = (fn?: () => void) => {
    fn?.();
    onClose();
  };

  return (
    <div
      className={`stc-hud-wrap${isOwn ? " is-own" : " is-peer"}`}
      role="region"
      aria-label="Message actions"
    >
      <div className="stc-hud-reactions" role="group" aria-label="Quick reactions">
        {QUICK_REACTIONS.map((emoji) => (
          <button
            key={emoji}
            type="button"
            className="stc-hud-emoji"
            aria-label={`React with ${emoji}`}
            onClick={() => act(() => onReact(emoji))}
          >
            {emoji}
          </button>
        ))}
        <button
          type="button"
          className="stc-hud-emoji stc-hud-emoji--more"
          aria-label="More reactions"
          onClick={() => act(() => onReact("🔥"))}
        >
          <IconPlus size={14} />
        </button>
      </div>

      <div className="stc-hud-menu" role="menu">
        <button type="button" role="menuitem" className="stc-hud-item" onClick={() => act(onReply)}>
          <IconReply size={14} />
          <span>Reply</span>
        </button>
        <button type="button" role="menuitem" className="stc-hud-item" onClick={() => act(onCopy)}>
          <IconCopy size={14} />
          <span>Copy</span>
        </button>
        {isOwn && onEdit && !message.deletedForEveryone && (
          <button type="button" role="menuitem" className="stc-hud-item" onClick={() => act(onEdit)}>
            <IconEdit size={14} />
            <span>Edit message</span>
          </button>
        )}
        <button type="button" role="menuitem" className="stc-hud-item" onClick={() => act(onForward)}>
          <IconForward size={14} />
          <span>Forward</span>
        </button>
        <button type="button" role="menuitem" className="stc-hud-item" onClick={() => act(onPin)}>
          <IconPin size={14} />
          <span>{message.pinned ? "Unpin message" : "Pin message"}</span>
        </button>
        <button type="button" role="menuitem" className="stc-hud-item" onClick={() => act(onStar)}>
          <IconStar size={14} />
          <span>{message.starred ? "Unstar" : "Star"}</span>
        </button>
        {isOwn && onDeleteEveryone && !message.deletedForEveryone && (
          <button
            type="button"
            role="menuitem"
            className="stc-hud-item is-danger"
            onClick={() => act(onDeleteEveryone)}
          >
            <IconTrash size={14} />
            <span>Delete for everyone</span>
          </button>
        )}
      </div>
    </div>
  );
});
