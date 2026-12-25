/**
 * Headless hooks for `@stentor/ui`: theme, keyboard shortcuts, focus trapping,
 * and per-conversation draft persistence.
 */
import { useCallback, useEffect, useRef, useState } from "react";
import type { RefObject } from "react";
import {
  DEFAULT_THEME,
  STENTOR_THEMES,
  getNextThemeId,
  type StentorThemeId,
} from "./themes";

const THEME_STORAGE_KEY = "stentor.ui.theme";
const DRAFT_STORAGE_KEY = "stentor.ui.drafts";

const FOCUSABLE_SELECTOR = [
  'a[href]:not([tabindex="-1"])',
  'button:not([disabled]):not([tabindex="-1"])',
  'textarea:not([disabled]):not([tabindex="-1"])',
  'input:not([disabled]):not([type="hidden"]):not([tabindex="-1"])',
  'select:not([disabled]):not([tabindex="-1"])',
  '[tabindex]:not([tabindex="-1"])',
].join(", ");

function readStoredTheme(fallback: StentorThemeId): StentorThemeId {
  if (typeof window === "undefined") return fallback;
  try {
    const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (saved && STENTOR_THEMES.some((t) => t.id === saved)) {
      return saved as StentorThemeId;
    }
  } catch {
    // Storage unavailable (private mode or blocked).
  }
  return fallback;
}

/**
 * Manages the active Stentor theme across the 7 built-in color schemes and
 * syncs `data-theme` on `document.documentElement`.
 */
export function useTheme(
  controlledTheme?: StentorThemeId,
  defaultTheme: StentorThemeId = DEFAULT_THEME,
  onThemeChange?: (next: StentorThemeId) => void,
): {
  theme: StentorThemeId;
  setTheme: (next: StentorThemeId) => void;
  toggleTheme: () => void;
} {
  const [internalTheme, setInternalTheme] = useState<StentorThemeId>(() =>
    readStoredTheme(defaultTheme),
  );
  const theme = controlledTheme ?? internalTheme;

  useEffect(() => {
    if (typeof document !== "undefined") {
      document.documentElement.setAttribute("data-theme", theme);
    }
  }, [theme]);

  const setTheme = useCallback(
    (next: StentorThemeId) => {
      if (controlledTheme === undefined) {
        setInternalTheme(next);
      }
      try {
        window.localStorage.setItem(THEME_STORAGE_KEY, next);
      } catch {
        // Ignore quota / privacy errors.
      }
      onThemeChange?.(next);
    },
    [controlledTheme, onThemeChange],
  );

  const toggleTheme = useCallback(() => {
    setTheme(getNextThemeId(theme));
  }, [setTheme, theme]);

  return { theme, setTheme, toggleTheme };
}

export interface KeyboardShortcut {
  /** Normalized key name (case-insensitive, e.g. `"k"`, `"Escape"`, `"/"`). */
  key: string;
  /** Require Cmd on macOS or Ctrl on Windows/Linux. */
  mod?: boolean;
  /** Require Shift modifier. */
  shift?: boolean;
  /** Require Alt modifier. */
  alt?: boolean;
  /** Allow firing while focus is inside inputs/textareas/selects. Default: `false` (except `mod` or `Escape`). */
  allowInInput?: boolean;
  /** Handler invoked when the shortcut matches. */
  handler: (event: KeyboardEvent) => void;
}

function isEditableTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  return (
    tag === "INPUT" ||
    tag === "TEXTAREA" ||
    tag === "SELECT" ||
    target.isContentEditable
  );
}

/**
 * Registers global keyboard shortcuts such as `Cmd/Ctrl+K` (quick switcher)
 * and `Esc` (close active overlay). Cleans up automatically on unmount.
 */
export function useKeyboardShortcuts(
  shortcuts: readonly KeyboardShortcut[],
  enabled: boolean = true,
): void {
  const shortcutsRef = useRef(shortcuts);
  shortcutsRef.current = shortcuts;

  useEffect(() => {
    if (!enabled || typeof window === "undefined") return;

    const onKeyDown = (event: KeyboardEvent) => {
      const key = event.key.toLowerCase();
      const modPressed = event.metaKey || event.ctrlKey;
      const inInput = isEditableTarget(event.target);

      for (const shortcut of shortcutsRef.current) {
        if (shortcut.key.toLowerCase() !== key) continue;
        if (Boolean(shortcut.mod) !== modPressed) continue;
        if (Boolean(shortcut.shift) !== event.shiftKey) continue;
        if (Boolean(shortcut.alt) !== event.altKey) continue;

        const permittedInInput =
          shortcut.allowInInput ?? (Boolean(shortcut.mod) || key === "escape");
        if (inInput && !permittedInInput) continue;

        shortcut.handler(event);
        return;
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [enabled]);
}

/**
 * Traps keyboard Tab navigation inside a modal/dialog container, closes on
 * `Escape`, and restores focus to the trigger element when closed.
 */
export function useFocusTrap(
  containerRef: RefObject<HTMLElement | null>,
  active: boolean,
  onClose?: () => void,
): void {
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    if (!active || typeof document === "undefined") return;

    const previousFocused =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const container = containerRef.current;

    const focusInitial = () => {
      if (!container) return;
      const autoTarget = container.querySelector<HTMLElement>("[data-autofocus]");
      if (autoTarget) {
        autoTarget.focus();
        return;
      }
      const focusables = container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR);
      if (focusables.length > 0) {
        focusables[0].focus();
      } else {
        container.focus();
      }
    };

    const rafId = window.requestAnimationFrame(focusInitial);

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.stopPropagation();
        onCloseRef.current?.();
        return;
      }

      if (event.key !== "Tab" || !container) return;

      const focusables = Array.from(
        container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR),
      ).filter((el) => el.offsetParent !== null || el === document.activeElement);

      if (focusables.length === 0) {
        event.preventDefault();
        container.focus();
        return;
      }

      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      const current = document.activeElement;

      if (event.shiftKey) {
        if (current === first || !container.contains(current)) {
          event.preventDefault();
          last.focus();
        }
      } else if (current === last || !container.contains(current)) {
        event.preventDefault();
        first.focus();
      }
    };

    document.addEventListener("keydown", handleKeyDown);
    return () => {
      window.cancelAnimationFrame(rafId);
      document.removeEventListener("keydown", handleKeyDown);
      if (previousFocused && document.contains(previousFocused)) {
        previousFocused.focus();
      }
    };
  }, [active, containerRef]);
}

function readStoredDrafts(storageKey: string): Record<string, string> {
  if (typeof window === "undefined") return {};
  try {
    const raw = window.localStorage.getItem(storageKey);
    if (!raw) return {};
    const parsed: unknown = JSON.parse(raw);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      const result: Record<string, string> = {};
      for (const [k, v] of Object.entries(parsed)) {
        if (typeof v === "string" && v.length > 0) {
          result[k] = v;
        }
      }
      return result;
    }
  } catch {
    // Corrupted or unavailable storage.
  }
  return {};
}

/**
 * Manages per-conversation composer drafts with optional localStorage persistence.
 * Drafts stay strictly client-side and never leave the device in plaintext.
 */
export function useDrafts(
  initialDrafts?: Record<string, string>,
  options?: { persist?: boolean; storageKey?: string },
): {
  drafts: Record<string, string>;
  getDraft: (conversationId: string) => string;
  setDraft: (conversationId: string, text: string) => void;
  clearDraft: (conversationId: string) => void;
} {
  const persist = options?.persist ?? true;
  const storageKey = options?.storageKey ?? DRAFT_STORAGE_KEY;

  const [drafts, setDrafts] = useState<Record<string, string>>(() => {
    const stored = persist ? readStoredDrafts(storageKey) : {};
    return { ...stored, ...initialDrafts };
  });

  const writeBack = useCallback(
    (next: Record<string, string>) => {
      if (!persist || typeof window === "undefined") return;
      try {
        window.localStorage.setItem(storageKey, JSON.stringify(next));
      } catch {
        // Ignore quota / privacy errors.
      }
    },
    [persist, storageKey],
  );

  const getDraft = useCallback(
    (conversationId: string) => drafts[conversationId] ?? "",
    [drafts],
  );

  const setDraft = useCallback(
    (conversationId: string, text: string) => {
      setDrafts((prev) => {
        if (text.length === 0) {
          if (!(conversationId in prev)) return prev;
          const next = { ...prev };
          delete next[conversationId];
          writeBack(next);
          return next;
        }
        if (prev[conversationId] === text) return prev;
        const next = { ...prev, [conversationId]: text };
        writeBack(next);
        return next;
      });
    },
    [writeBack],
  );

  const clearDraft = useCallback(
    (conversationId: string) => setDraft(conversationId, ""),
    [setDraft],
  );

  return { drafts, getDraft, setDraft, clearDraft };
}
