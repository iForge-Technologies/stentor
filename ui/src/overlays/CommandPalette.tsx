/**
 * `<CommandPalette>` — Centered Liquid Glass `Cmd/Ctrl+K` quick switcher
 * for chats, invites, group calls, safety numbers, and theme switching.
 */
import { useEffect, useMemo, useRef, useState } from "react";
import { IconSearch } from "../icons";
import type { UiCommandItem } from "../types";

export interface CommandPaletteProps {
  open: boolean;
  items: UiCommandItem[];
  onClose: () => void;
}

export function CommandPalette({ open, items, onClose }: CommandPaletteProps) {
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!open) return;
    setQuery("");
    setSelected(0);
    window.requestAnimationFrame(() => inputRef.current?.focus());
  }, [open]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (i) =>
        i.label.toLowerCase().includes(q) ||
        (i.subtitle?.toLowerCase().includes(q) ?? false)
    );
  }, [items, query]);

  const jumpItems = filtered.filter((i) => i.group === "Jump To");
  const actionItems = filtered.filter((i) => i.group === "Actions");
  const ordered = [...jumpItems, ...actionItems];

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      } else if (e.key === "ArrowDown") {
        e.preventDefault();
        setSelected((s) => (ordered.length ? (s + 1) % ordered.length : 0));
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        setSelected((s) =>
          ordered.length ? (s - 1 + ordered.length) % ordered.length : 0
        );
      } else if (e.key === "Enter" && ordered[selected]) {
        e.preventDefault();
        ordered[selected].onSelect();
        onClose();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, ordered, selected, onClose]);

  if (!open) return null;

  let runningIdx = 0;
  const renderGroup = (label: string, list: UiCommandItem[]) => {
    if (list.length === 0) return null;
    return (
      <div className="sto-cmd-group">
        <div className="sto-cmd-group-label">{label}</div>
        {list.map((item) => {
          const idx = runningIdx++;
          return (
            <button
              key={item.id}
              type="button"
              className={`sto-cmd-row${idx === selected ? " is-selected" : ""}`}
              onMouseEnter={() => setSelected(idx)}
              onClick={() => {
                item.onSelect();
                onClose();
              }}
            >
              <span className="sto-cmd-label">{item.label}</span>
              {item.subtitle && <span className="sto-cmd-sub">{item.subtitle}</span>}
              {item.shortcut && <span className="stp-kbd">{item.shortcut}</span>}
            </button>
          );
        })}
      </div>
    );
  };

  return (
    <div
      className="stp-modal-backdrop"
      role="presentation"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        className="sto-cmd-palette"
        role="dialog"
        aria-modal="true"
        aria-label="Command palette"
      >
        <div className="sto-cmd-input-row">
          <IconSearch size={16} />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setSelected(0);
            }}
            placeholder="Search commands, chats, or actions…"
            aria-label="Search commands"
            className="sto-cmd-input"
          />
          <button type="button" className="stp-kbd" onClick={onClose}>
            Esc
          </button>
        </div>

        <div className="sto-cmd-list">
          {ordered.length === 0 ? (
            <p className="sto-cmd-empty">No matching commands.</p>
          ) : (
            <>
              {renderGroup("Jump To", jumpItems)}
              {renderGroup("Actions", actionItems)}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
