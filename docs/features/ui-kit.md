# Stentor UI Kit (`@stentor/ui`)

A complete, accessible, responsive **Desktop + Mobile** React component kit with **7 curated Liquid Glass color themes**, a unified **5-tab shell** (`Chats`, `Calls`, `Broadcast`, `Communities`, `Settings`), built-in **English (`en`) & Arabic RTL (`ar`)** localization, and **WCAG 2.2 AA** verified contrast (`63/63` checks passing, minimum `5.19:1`).

Use it **drop-in** out of the box, override CSS custom properties to match your brand, or skip it completely and build a **100% custom frontend** on top of `@stentor/web`.

---

## 1. All 7 Built-In Themes

Every theme uses desaturated, eye-comfortable obsidian (or soft pearl) canvases with harmonious accents designed for long messaging sessions. All 7 themes pass WCAG 2.2 AA contrast (`63/63 PASS`, minimum `5.19:1` on `ink-muted`/`bg` in `daylight-mint`, primary ink `14.72:1`–`16.25:1`).

| Code | Theme ID | Name | Mode | Description | Accent & Core Palette |
|---|---|---|---|---|---|
| `01` | `midnight-emerald` *(default)* | **Midnight Emerald** | Dark | Obsidian & soft sage | `#5FA88B` · `#0B110F` · `#121B18` · `#1F2F29` · `#255342` · `#E5EEEA` |
| `02` | `blood-moon` | **Blood Moon** | Dark | Warm obsidian & dusty rose | `#CF7E90` · `#120C0E` · `#1C1316` · `#332127` · `#70293B` · `#F0E6E9` |
| `03` | `cyber-abyss` | **Cyber Abyss** | Dark | Deep slate & steel blue | `#6FA6D9` · `#0B0F17` · `#111824` · `#1F2D42` · `#264B7A` · `#E6ECF4` |
| `04` | `toxic-fallout` | **Toxic Fallout** | Dark | Charcoal & muted moss | `#A6C468` · `#0D110C` · `#141C13` · `#253322` · `#435927` · `#E9EFE2` |
| `05` | `abyssal-teal` | **Abyssal Teal** | Dark | Slate charcoal & calm teal | `#6EB4BC` · `#0A1113` · `#111C1F` · `#1F3237` · `#1E5661` · `#E4EFF1` |
| `06` | `velvet-plum` | **Velvet Plum** | Dark | Dusk & muted orchid | `#BC94B5` · `#110D12` · `#1B141C` · `#312533` · `#5A3958` · `#EDE6EC` |
| `07` | `daylight-mint` | **Daylight Mint** | Light | Soft pearl & sage teal | `#2B7D6E` · `#1F6357` · `#5FA899` · `#A8D5CB` · `#E2EEE9` · `#F2F7F5` |

---

## 2. Visual Previews Gallery (Desktop `1440×900` & Mobile `390×844`)

### Auth & 7-Theme Picker

| Desktop Auth (`Midnight Emerald`) | Mobile Auth (`390×844`) |
|---|---|
| ![Desktop Auth](./assets/ui-kit/auth-desktop.png) | ![Mobile Auth](./assets/ui-kit/auth-mobile.png) |

![Settings 7-Theme Picker](./assets/ui-kit/settings-themes.png)

### Broadcast Channels (`<ChannelsHub>`)

| Desktop (`1440×900`) | Mobile (`390×844`) |
|---|---|
| ![Broadcast Channels Desktop](./assets/ui-kit/channels-desktop.png) | ![Broadcast Channels Mobile](./assets/ui-kit/channels-mobile.png) |

### Communities (`<CommunitiesHub>`)

| Desktop (`1440×900`) | Mobile (`390×844`) |
|---|---|
| ![Communities Desktop](./assets/ui-kit/communities-desktop.png) | ![Communities Mobile](./assets/ui-kit/communities-mobile.png) |

### Shareable Call Links (`<CallLinksPanel>` inside `<CallsHub>`)

| Desktop (`1440×900`) | Mobile (`390×844`) |
|---|---|
| ![Shareable Call Links Desktop](./assets/ui-kit/call-links-desktop.png) | ![Shareable Call Links Mobile](./assets/ui-kit/call-links-mobile.png) |

### Arabic RTL Mirroring (`?lang=ar`)

![Communities Arabic RTL Desktop](./assets/ui-kit/rtl-communities-desktop.png)

---

### Full 7-Theme Chat Showcase

#### 01 · Midnight Emerald *(Default — Obsidian & soft sage)*
| Desktop (`1440×900`) | Mobile (`390×844`) |
|---|---|
| ![Midnight Emerald Desktop](./assets/ui-kit/01-midnight-emerald-desktop.png) | ![Midnight Emerald Mobile](./assets/ui-kit/01-midnight-emerald-mobile.png) |

#### 02 · Blood Moon *(Warm obsidian & dusty rose)*
| Desktop (`1440×900`) | Mobile (`390×844`) |
|---|---|
| ![Blood Moon Desktop](./assets/ui-kit/02-blood-moon-desktop.png) | ![Blood Moon Mobile](./assets/ui-kit/02-blood-moon-mobile.png) |

#### 03 · Cyber Abyss *(Deep slate & steel blue)*
| Desktop (`1440×900`) | Mobile (`390×844`) |
|---|---|
| ![Cyber Abyss Desktop](./assets/ui-kit/03-cyber-abyss-desktop.png) | ![Cyber Abyss Mobile](./assets/ui-kit/03-cyber-abyss-mobile.png) |

#### 04 · Toxic Fallout *(Charcoal & muted moss)*
| Desktop (`1440×900`) | Mobile (`390×844`) |
|---|---|
| ![Toxic Fallout Desktop](./assets/ui-kit/04-toxic-fallout-desktop.png) | ![Toxic Fallout Mobile](./assets/ui-kit/04-toxic-fallout-mobile.png) |

#### 05 · Abyssal Teal *(Slate charcoal & calm teal)*
| Desktop (`1440×900`) | Mobile (`390×844`) |
|---|---|
| ![Abyssal Teal Desktop](./assets/ui-kit/05-abyssal-teal-desktop.png) | ![Abyssal Teal Mobile](./assets/ui-kit/05-abyssal-teal-mobile.png) |

#### 06 · Velvet Plum *(Dusk & muted orchid)*
| Desktop (`1440×900`) | Mobile (`390×844`) |
|---|---|
| ![Velvet Plum Desktop](./assets/ui-kit/06-velvet-plum-desktop.png) | ![Velvet Plum Mobile](./assets/ui-kit/06-velvet-plum-mobile.png) |

#### 07 · Daylight Mint *(Soft pearl & sage teal — Light)*
| Desktop (`1440×900`) | Mobile (`390×844`) |
|---|---|
| ![Daylight Mint Desktop](./assets/ui-kit/07-daylight-mint-desktop.png) | ![Daylight Mint Mobile](./assets/ui-kit/07-daylight-mint-mobile.png) |

---

## 3. How to Use & Customize

### Import Styles

Import the design tokens and component styles once at your application entry:

```ts
import "@stentor/ui/tokens.css";
import "@stentor/ui/styles.css";
```

### Wrap Your App in `<StentorProvider>` & `<I18nProvider>`

```tsx
import { useState } from "react";
import {
  StentorProvider,
  I18nProvider,
  AuthGate,
  WorkspaceRail,
  ChatSidebar,
  ChatHeader,
  ChatTimeline,
  MessageComposer,
  CallsHub,
  BroadcastHub,
  CommunitiesHub,
  SettingsView,
  MobileBottomNav,
  type AppSection,
  type StentorThemeId,
  type StentorLocale,
} from "@stentor/ui";

export function App() {
  const [theme, setTheme] = useState<StentorThemeId>("midnight-emerald");
  const [reduceGlass, setReduceGlass] = useState(false);
  const [locale, setLocale] = useState<StentorLocale>("en");
  const [section, setSection] = useState<AppSection>("chats");

  return (
    <I18nProvider locale={locale} onLocaleChange={setLocale}>
      <StentorProvider
        theme={theme}
        onThemeChange={setTheme}
        reduceGlass={reduceGlass}
        onReduceGlassChange={setReduceGlass}
      >
        {/* Render <AuthGate> when signed out, or the 5-tab shell when signed in */}
      </StentorProvider>
    </I18nProvider>
  );
}
```

### Switch Themes & Reduce Glass Programmatically

```ts
import { useTheme, STENTOR_THEMES, getNextThemeId, getThemeSpec } from "@stentor/ui";

const { theme, setTheme, toggleTheme } = useTheme(); // cycles through all 7 themes
const currentSpec = getThemeSpec(theme);
const nextId = getNextThemeId(theme);

// Direct DOM attributes (also supported without React state):
document.documentElement.setAttribute("data-theme", "cyber-abyss");
document.documentElement.setAttribute("data-reduce-glass", "true"); // solid / power-saving mode
```

Users with OS-level `prefers-reduced-transparency: reduce` automatically receive solid, non-blurred surfaces.

### Enable i18n & Arabic RTL Mirroring

`I18nProvider` updates `<html dir="ltr|rtl" lang="en|ar">` automatically, and all component styles use CSS logical properties (`margin-inline-start`, `padding-inline`, `border-inline-end`, `inset-inline-end`):

```tsx
import { useI18n, formatMessage } from "@stentor/ui";

function Header() {
  const { locale, dir, setLocale, t } = useI18n();
  return (
    <button onClick={() => setLocale(locale === "en" ? "ar" : "en")}>
      {locale.toUpperCase()} ({dir})
    </button>
  );
}
```

### Override CSS Custom Properties (Brand Theme)

Define your own `data-theme` block after importing `@stentor/ui/tokens.css`:

```css
[data-theme="acme"] {
  --st-bg: #101218;
  --st-surface: #171b24;
  --st-surface-elevated: #1e2330;
  --st-surface-hover: #252c3b;
  --st-ink: #eef2f7;
  --st-ink-muted: #98a2b3;
  --st-accent: #7aa2f7;
  --st-accent-ink: #101218;
  --st-bubble-own: #2b4c7e;
  --st-bubble-own-ink: #f4f7fb;
  --st-bubble-peer: #1b202b;
  --st-glass-bg: rgba(23, 27, 36, 0.64);
  --st-glass-border: rgba(238, 242, 247, 0.14);
}
```

### Rebrand `<AuthGate>`

```tsx
<AuthGate
  defaultServerUrl={window.location.origin}
  brandName="Acme Chat"
  tagline="Private messaging for your team."
  logo={<AcmeLogo />}
  enabledMethods={["account", "phone", "email", "passkey"]}
  allowServerOverride={false}
  onAuthenticated={handleAuth}
/>
```

---

## 4. Component Inventory

| Folder | Exports |
|---|---|
| `ui/src/primitives/` | `Button`, `ToggleSwitch`, `Input`, `OtpInput`, `SearchPill`, `Avatar`, `FilterChip`, `SegmentedCard`, `Modal`, `SideDrawer`, `GlassPopover`, `Tooltip`, `ToastStack`, `Skeleton`, `EmptyState` |
| `ui/src/auth/` | `AuthGate`, `RecoveryVaultModal`, `DeviceManager`, `SafetyNumberModal` |
| `ui/src/shell/` | `WorkspaceRail` (76px desktop 5-tab rail), `ChatSidebar`, `MobileBottomNav` (floating glass 5-tab pill nav) |
| `ui/src/i18n/` | `I18nProvider`, `useI18n`, `formatMessage`, `MESSAGES_EN`, `MESSAGES_AR` (RTL) |
| `ui/src/chat/` | `ChatHeader`, `ChatTimeline` (windowed 120 initial / step 60), `MessageBubble`, `MessageActionHud`, `MessageComposer`, `SafeMarkdown` |
| `ui/src/calls/` | `CallsHub`, `CallLinksPanel`, `CallOverlay`, `GroupCallGrid` |
| `ui/src/broadcast/` | `BroadcastHub` |
| `ui/src/channels/` | `ChannelsHub` |
| `ui/src/communities/` | `CommunitiesHub` |
| `ui/src/media/` | `EncryptedMediaViewer` |
| `ui/src/stories/` | `StoriesBar`, `StoriesViewer` |
| `ui/src/vault/` | `EncryptedVaultView` |
| `ui/src/overlays/` | `CommandPalette`, `GroupDrawer`, `LocalSearchPanel`, `NewChatModal`, `ProfilePrivacyModal`, `SettingsView`, `BroadcastListModal` |

---

## 5. Build a Custom UI or Scaffold Immediately

- **Scaffold in one command:** `node packages/create-stentor-app/bin/create-stentor-app.mjs --name my-messenger --template ui-kit --brand "Acme Chat" --theme midnight-emerald` (or `--template headless` for `@stentor/web` only).
- **Build from scratch:** Use `@stentor/web` directly with React, Vue, Svelte, or vanilla JS — see [`apps/reference-web/src/App.tsx`](../../apps/reference-web/src/App.tsx) for a complete reference composition.

## 6. Regenerate Builds & Showcase Screenshots

```powershell
cd ui; npm run build
cd ..\apps\reference-web; npm run build
npx playwright test tests/pwa_phase8.spec.ts tests/phase11_ui.spec.ts
```
