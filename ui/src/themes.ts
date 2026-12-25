/**
 * `@stentor/ui` — 7 Refined, Eye-Comfortable Liquid Glass Color Themes.
 *
 * Desaturated neutral-tinted obsidian canvases with calm, harmonious accents
 * designed for comfortable long-session messaging.
 */

export type StentorThemeId =
  | "midnight-emerald"
  | "blood-moon"
  | "cyber-abyss"
  | "toxic-fallout"
  | "abyssal-teal"
  | "velvet-plum"
  | "daylight-mint";

export type ThemeMode = StentorThemeId;

export interface StentorThemeSpec {
  id: StentorThemeId;
  code: string;
  name: string;
  tagline: string;
  polarity: "dark" | "light";
  /** Refined 6-stop palette (canvas -> surface -> hover -> bubble -> accent -> ink). */
  swatches: readonly [string, string, string, string, string, string];
  preview: {
    bg: string;
    sidebar: string;
    peerBubble: string;
    ownBubble: string;
    accent: string;
    ink: string;
  };
}

export const DEFAULT_THEME: StentorThemeId = "midnight-emerald";

export const STENTOR_THEMES: readonly StentorThemeSpec[] = [
  {
    id: "midnight-emerald",
    code: "01",
    name: "Midnight Emerald",
    tagline: "Obsidian & soft sage",
    polarity: "dark",
    swatches: ["#0B110F", "#121B18", "#1F2F29", "#255342", "#5FA88B", "#E5EEEA"],
    preview: {
      bg: "#0B110F",
      sidebar: "#121B18",
      peerBubble: "#1F2F29",
      ownBubble: "#255342",
      accent: "#5FA88B",
      ink: "#E5EEEA",
    },
  },
  {
    id: "blood-moon",
    code: "02",
    name: "Blood Moon",
    tagline: "Warm obsidian & dusty rose",
    polarity: "dark",
    swatches: ["#120C0E", "#1C1316", "#332127", "#70293B", "#CF7E90", "#F0E6E9"],
    preview: {
      bg: "#120C0E",
      sidebar: "#1C1316",
      peerBubble: "#332127",
      ownBubble: "#70293B",
      accent: "#CF7E90",
      ink: "#F0E6E9",
    },
  },
  {
    id: "cyber-abyss",
    code: "03",
    name: "Cyber Abyss",
    tagline: "Deep slate & steel blue",
    polarity: "dark",
    swatches: ["#0B0F17", "#111824", "#1F2D42", "#264B7A", "#6FA6D9", "#E6ECF4"],
    preview: {
      bg: "#0B0F17",
      sidebar: "#111824",
      peerBubble: "#1F2D42",
      ownBubble: "#264B7A",
      accent: "#6FA6D9",
      ink: "#E6ECF4",
    },
  },
  {
    id: "toxic-fallout",
    code: "04",
    name: "Toxic Fallout",
    tagline: "Charcoal & muted moss",
    polarity: "dark",
    swatches: ["#0D110C", "#141C13", "#253322", "#435927", "#A6C468", "#E9EFE2"],
    preview: {
      bg: "#0D110C",
      sidebar: "#141C13",
      peerBubble: "#253322",
      ownBubble: "#435927",
      accent: "#A6C468",
      ink: "#E9EFE2",
    },
  },
  {
    id: "abyssal-teal",
    code: "05",
    name: "Abyssal Teal",
    tagline: "Slate charcoal & calm teal",
    polarity: "dark",
    swatches: ["#0A1113", "#111C1F", "#1F3237", "#1E5661", "#6EB4BC", "#E4EFF1"],
    preview: {
      bg: "#0A1113",
      sidebar: "#111C1F",
      peerBubble: "#1F3237",
      ownBubble: "#1E5661",
      accent: "#6EB4BC",
      ink: "#E4EFF1",
    },
  },
  {
    id: "velvet-plum",
    code: "06",
    name: "Velvet Plum",
    tagline: "Dusk & muted orchid",
    polarity: "dark",
    swatches: ["#110D12", "#1B141C", "#312533", "#5A3958", "#BC94B5", "#EDE6EC"],
    preview: {
      bg: "#110D12",
      sidebar: "#1B141C",
      peerBubble: "#312533",
      ownBubble: "#5A3958",
      accent: "#BC94B5",
      ink: "#EDE6EC",
    },
  },
  {
    id: "daylight-mint",
    code: "07",
    name: "Daylight Mint",
    tagline: "Soft pearl & sage teal",
    polarity: "light",
    swatches: ["#1F6357", "#2B7D6E", "#5FA899", "#A8D5CB", "#E2EEE9", "#F2F7F5"],
    preview: {
      bg: "#F2F7F5",
      sidebar: "#FFFFFF",
      peerBubble: "#E2EEE9",
      ownBubble: "#1F6357",
      accent: "#2B7D6E",
      ink: "#142521",
    },
  },
];

export function getThemeSpec(id: StentorThemeId): StentorThemeSpec {
  return STENTOR_THEMES.find((t) => t.id === id) ?? STENTOR_THEMES[0];
}

export function getNextThemeId(current: StentorThemeId): StentorThemeId {
  const idx = STENTOR_THEMES.findIndex((t) => t.id === current);
  return STENTOR_THEMES[(idx + 1) % STENTOR_THEMES.length].id;
}
