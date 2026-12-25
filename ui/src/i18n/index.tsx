/**
 * `<I18nProvider>` & `useI18n()` — Locale and RTL direction context for `@stentor/ui`.
 */
import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import {
  MESSAGE_CATALOGS,
  MESSAGES_EN,
  type StentorLocale,
  type StentorMessages,
} from "./messages";

export * from "./messages";

export interface I18nContextValue {
  locale: StentorLocale;
  dir: "ltr" | "rtl";
  setLocale: (next: StentorLocale) => void;
  t: StentorMessages;
}

const I18nContext = createContext<I18nContextValue | null>(null);

export interface I18nProviderProps {
  locale?: StentorLocale;
  defaultLocale?: StentorLocale;
  onLocaleChange?: (next: StentorLocale) => void;
  children: ReactNode;
}

/** Simple `{var}` template formatter avoiding unsafe HTML interpolation. */
export function formatMessage(
  template: string,
  params: Record<string, string | number>
): string {
  return template.replace(/\{(\w+)\}/g, (_, key: string) =>
    params[key] !== undefined ? String(params[key]) : `{${key}}`
  );
}

/**
 * Provides localized copy and updates `dir` (`ltr`/`rtl`) and `lang` on the
 * document root so logical CSS properties mirror automatically.
 */
export function I18nProvider({
  locale: controlledLocale,
  defaultLocale = "en",
  onLocaleChange,
  children,
}: I18nProviderProps) {
  const [innerLocale, setInnerLocale] = useState<StentorLocale>(defaultLocale);
  const locale = controlledLocale ?? innerLocale;
  const dir: "ltr" | "rtl" = locale === "ar" ? "rtl" : "ltr";

  const setLocale = useCallback(
    (next: StentorLocale) => {
      if (controlledLocale === undefined) {
        setInnerLocale(next);
      }
      onLocaleChange?.(next);
    },
    [controlledLocale, onLocaleChange]
  );

  useEffect(() => {
    if (typeof document !== "undefined") {
      document.documentElement.setAttribute("dir", dir);
      document.documentElement.setAttribute("lang", locale);
    }
  }, [dir, locale]);

  const value = useMemo<I18nContextValue>(
    () => ({
      locale,
      dir,
      setLocale,
      t: MESSAGE_CATALOGS[locale] ?? MESSAGES_EN,
    }),
    [locale, dir, setLocale]
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

/** Read the active locale, text direction, and typed message catalog. */
export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (ctx) return ctx;
  return {
    locale: "en",
    dir: "ltr",
    setLocale: () => undefined,
    t: MESSAGES_EN,
  };
}
