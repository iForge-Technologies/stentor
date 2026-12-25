/**
 * `<StentorProvider>` — Manages the 7 curated color themes (`data-theme`),
 * Power Saving (`data-reduce-glass`), and toast notifications.
 */
import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";
import { ToastStack, type ToastItem } from "./primitives";
import { DEFAULT_THEME, getNextThemeId, type StentorThemeId } from "./themes";

interface StentorContextValue {
  theme: StentorThemeId;
  setTheme: (next: StentorThemeId) => void;
  cycleTheme: () => void;
  toggleTheme: () => void;
  reduceGlass: boolean;
  setReduceGlass: (next: boolean) => void;
  notify: (message: string, tone?: ToastItem["tone"]) => void;
}

const StentorContext = createContext<StentorContextValue | null>(null);

export interface StentorProviderProps {
  theme?: StentorThemeId;
  onThemeChange?: (next: StentorThemeId) => void;
  reduceGlass?: boolean;
  onReduceGlassChange?: (next: boolean) => void;
  children: ReactNode;
}

export function StentorProvider({
  theme: controlledTheme,
  onThemeChange,
  reduceGlass: controlledReduceGlass,
  onReduceGlassChange,
  children,
}: StentorProviderProps) {
  const [innerTheme, setInnerTheme] = useState<StentorThemeId>(DEFAULT_THEME);
  const [innerReduceGlass, setInnerReduceGlass] = useState(false);
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const toastTimersRef = useRef<Set<number>>(new Set());

  const theme = controlledTheme ?? innerTheme;
  const reduceGlass = controlledReduceGlass ?? innerReduceGlass;

  const setTheme = useCallback(
    (next: StentorThemeId) => {
      setInnerTheme(next);
      onThemeChange?.(next);
    },
    [onThemeChange]
  );

  const cycleTheme = useCallback(() => {
    setTheme(getNextThemeId(theme));
  }, [theme, setTheme]);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
  }, [theme]);

  useEffect(() => {
    document.documentElement.setAttribute(
      "data-reduce-glass",
      reduceGlass ? "true" : "false"
    );
  }, [reduceGlass]);

  useEffect(() => {
    const timers = toastTimersRef.current;
    return () => {
      for (const timer of timers) {
        window.clearTimeout(timer);
      }
      timers.clear();
    };
  }, []);

  const setReduceGlass = useCallback(
    (next: boolean) => {
      setInnerReduceGlass(next);
      onReduceGlassChange?.(next);
    },
    [onReduceGlassChange]
  );

  const notify = useCallback((message: string, tone: ToastItem["tone"] = "info") => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    setToasts((prev) => [...prev.slice(-3), { id, message, tone }]);
    const timer = window.setTimeout(() => {
      toastTimersRef.current.delete(timer);
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3200);
    toastTimersRef.current.add(timer);
  }, []);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const contextValue = useMemo<StentorContextValue>(
    () => ({
      theme,
      setTheme,
      cycleTheme,
      toggleTheme: cycleTheme,
      reduceGlass,
      setReduceGlass,
      notify,
    }),
    [theme, setTheme, cycleTheme, reduceGlass, setReduceGlass, notify]
  );

  return (
    <StentorContext.Provider value={contextValue}>
      <div
        className="st-root"
        data-theme={theme}
        data-reduce-glass={reduceGlass ? "true" : "false"}
      >
        {children}
        <ToastStack items={toasts} onDismiss={dismissToast} />
      </div>
    </StentorContext.Provider>
  );
}

export function useStentor(): StentorContextValue {
  const ctx = useContext(StentorContext);
  if (!ctx) throw new Error("useStentor must be used inside <StentorProvider>");
  return ctx;
}

export function useOptionalStentor(): StentorContextValue | null {
  return useContext(StentorContext);
}
