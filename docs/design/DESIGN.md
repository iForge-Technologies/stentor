# Stentor — 2027 Spatial Messenger Design System (`@stentor/ui`)

## 1. Visual Direction & 7 Refined Liquid Glass Themes

Seven calm, eye-comfortable Liquid Glass palettes ship out of the box (`ui/src/themes.ts`, `ui/src/tokens.css`), replacing the earlier binary dark/light toggle. Any downstream app can switch themes via `data-theme="<id>"` or rebrand by overriding `--st-*` CSS custom properties on `:root` or any scoped container. See [ui-kit.md](../features/ui-kit.md) for Desktop + Mobile screenshots of every theme.

| # | Theme ID | Polarity | Feel | 6-Stop Palette (`bg · surface · hover · bubble · accent · ink`) |
|---|---|---|---|---|
| `01` | `midnight-emerald` *(default)* | Dark | Obsidian & soft sage | `#0B110F · #121B18 · #1F2F29 · #255342 · #5FA88B · #E5EEEA` |
| `02` | `blood-moon` | Dark | Warm obsidian & dusty rose | `#120C0E · #1C1316 · #332127 · #70293B · #CF7E90 · #F0E6E9` |
| `03` | `cyber-abyss` | Dark | Deep slate & steel blue | `#0B0F17 · #111824 · #1F2D42 · #264B7A · #6FA6D9 · #E6ECF4` |
| `04` | `toxic-fallout` | Dark | Charcoal & muted moss | `#0D110C · #141C13 · #253322 · #435927 · #A6C468 · #E9EFE2` |
| `05` | `abyssal-teal` | Dark | Slate charcoal & calm teal | `#0A1113 · #111C1F · #1F3237 · #1E5661 · #6EB4BC · #E4EFF1` |
| `06` | `velvet-plum` | Dark | Dusk & muted orchid | `#110D12 · #1B141C · #312533 · #5A3958 · #BC94B5 · #EDE6EC` |
| `07` | `daylight-mint` | Light | Soft pearl & sage teal | `#1F6357 · #2B7D6E · #5FA899 · #A8D5CB · #E2EEE9 · #F2F7F5` |

## 2. Historical Dual-Theme Baseline (`8854ccd`, Superseded by `ee1964b` / `199688f`)

The original Phase 8 rebuild started with two high-saturation palettes (`#071D16` Midnight Emerald and `#E8FFF5` Daylight Mint-Teal). Those were replaced in `ee1964b` and softened in `199688f` to the 7 desaturated themes in §1 above; exact active tokens live in `ui/src/tokens.css` and `ui/src/glass.css`.

### Original Dark Reference — *Midnight Emerald* (superseded)

| Token | Value | Role | Measured Contrast |
|---|---|---|---|
| `--st-bg` | `#071D16` | Deep app canvas | — |
| `--st-surface` | `#0E3B2E` | Sidebar, drawers, elevated cards, incoming bubble | — |
| `--st-surface-elevated` | `#124436` | Nested elevated surface, modals | — |
| `--st-surface-hover` | `#174D38` | Hover / active row, incoming bubble border | — |
| `--st-bubble-own` | `#2E7D5B` | Outgoing message bubble fill | `5.00:1` with `#FFFFFF` ink |
| `--st-accent` | `#5EBE97` | Primary accent, active toggle, waveform, Send morph | `7.76:1` with `#071D16` ink / `5.52:1` on `#0E3B2E` |
| `--st-rim` | `rgba(214, 247, 232, 0.14)` | Highlight specular rim (`#D6F7E8` at 10%–18%) | — |
| `--st-ink` | `#ECFAF3` | Primary body ink | `16.33:1` on canvas / `11.60:1` on surface |
| `--st-ink-muted` | `#8CC9B0` | Muted metadata ink | `9.28:1` on canvas / `6.59:1` on surface |
| `--st-danger` | `#EF4444` | Danger fill / icon / border | — |
| `--st-danger-text` | `#FCA5A5` | Accessible danger text on dark surfaces | `6.57:1` on `#0E3B2E` |
| `--st-ephemeral` | `#D97706` | Ephemeral secret chat border / icon / fill | — |
| `--st-ephemeral-text` | `#FBBF24` | Accessible ephemeral text on dark surfaces | `7.47:1` on `#0E3B2E` |

### Original Light Reference — *Daylight Mint-Teal* (superseded)

| Token | Value | Role | Measured Contrast |
|---|---|---|---|
| `--st-bg` | `#E8FFF5` | Daylight canvas | — |
| `--st-surface` | `#F4FFFA` | Sidebar & subtle elevated surface | — |
| `--st-surface-elevated` | `#FFFFFF` | Cards, incoming bubble, modals | — |
| `--st-surface-hover` | `#B5F5DB` | Hover / active row, incoming bubble border | — |
| `--st-bubble-own` | `#0E7D68` | Outgoing bubble (`#14A085` brand hue tuned for AA white text) | `5.06:1` with `#FFFFFF` ink |
| `--st-bubble-own-brand` | `#14A085` | Vivid mint-teal accent / waveform fill | — |
| `--st-accent` | `#0D6E5D` | Primary accent text & filled action | `6.17:1` with `#FFFFFF` / on `#FFFFFF` |
| `--st-accent-bright` | `#2EC7A4` | Active toggle track accent | — |
| `--st-accent-tint` | `#6DE7C1` | Secondary soft tint | — |
| `--st-ink` | `#062E27` | Primary body ink | `14.04:1` on canvas / `14.71:1` on `#FFFFFF` |
| `--st-ink-muted` | `#3B7A6C` | Muted metadata ink | `4.79:1` on canvas / `5.02:1` on `#FFFFFF` |

> Note: `#FFFFFF` on `#14A085` measures `3.28:1` (fails AA small body text). Outgoing bubble background uses `#0E7D68` (`5.06:1` with `#FFFFFF`) in Light Mode while retaining `#14A085` for non-text decorative accents/waveforms/progress bars so every single message bubble passes WCAG 2.2 AA (`≥ 4.5:1`).

## 3. Liquid Glass Material Rules

Translucent Liquid Glass (`backdrop-filter: blur(22px) saturate(160%)` + `inset 0 1px 0 var(--st-rim)`) is applied **strictly to floating navigation chrome**, never behind readable message body text:

- Floating chat header (+ progressive blur fade below it)
- Floating pill composer
- Hover / long-press floating Action HUD & attachment popover
- `Cmd/Ctrl+K` command palette
- Media lightbox scrubber bar
- Scroll-shrinking mobile floating bottom pill nav
- Active call bottom control dock

Solid high-opacity fallbacks apply automatically under:
- `@media (prefers-reduced-transparency: reduce)`
- `@media (prefers-contrast: more)`
- `[data-reduce-glass="true"]` (user-facing **Power Saving / Reduce Glass** toggle in Settings)

## 4. Zero Debug Chrome Contract

The main UI never shows:
- `call: idle (new)` or `primary tab` top banners
- `e·4` epoch stamps on individual message bubbles
- `group: idle` or `SFrame: unsupported` wireframe boxes
- Empty black `<video>` boxes when no call is active
- Raw HTML checkboxes (use `<ToggleSwitch>`)

Sync status lives as a subtle rail dot with tooltip. MLS epoch and safety numbers live inside the Group Info / Security drawer.

## 5. Typography & Tactile Motion

- Sans: `"Geist", "Inter", "SF Pro Text", "Segoe UI Variable", ui-sans-serif, system-ui, sans-serif` (local system stack — zero external CDN fetches)
- Mono: `"JetBrains Mono", "Cascadia Mono", "SFMono-Regular", ui-monospace, Consolas, monospace`
- `font-variant-numeric: tabular-nums` on timestamps, unread badges, OTP boxes, call timers, durations, and 60-digit safety numbers.
- Spring-eased motion: `180ms cubic-bezier(0.22, 1, 0.36, 1)` on bubble entry, hover HUD reveal, toggle switches, modal sheets, and mic→send morph. Collapsed to `0ms` under `@media (prefers-reduced-motion: reduce)`.

## 6. Layer Architecture

- **Layer 1 Primitives (`ui/src/primitives/`):** `Button`, `ToggleSwitch`, `Input`, `OtpInput`, `SearchPill`, `Avatar`, `FilterChip`, `SegmentedCard`, `Modal`, `SideDrawer`, `GlassPopover`, `Tooltip`, `Toast`, `Skeleton`, `EmptyState`.
- **Layer 2 Feature Catalog (`ui/src/`):**
  - `auth/`: `AuthGate`, `RecoveryVaultModal`, `DeviceManager`, `SafetyNumberModal`
  - `shell/`: `WorkspaceRail` (`76px` labeled 5-tab rail: Chats, Calls, Broadcast, Communities, Settings), `ChatSidebar`, `MobileBottomNav` (1:1 5-tab parity)
  - `i18n/`: `I18nProvider`, `useI18n`, `MESSAGES_EN`, `MESSAGES_AR` (RTL mirroring via `dir` / `lang` and logical CSS properties)
  - `broadcast/`: `BroadcastHub`
  - `channels/`: `ChannelsHub` (Phase 11 admin-only broadcast channels feed with floating Liquid Glass header capsule & bottom pill bar)
  - `communities/`: `CommunitiesHub` (Phase 11 expandable tree, Announcements card, encrypted Rooms grid, Members & Roles RBAC panel, floating bottom action bar)
  - `chat/`: `ChatHeader`, `ChatTimeline`, `MessageBubble`, `MessageActionHud`, `MessageComposer`, `SafeMarkdown`
  - `calls/`: `CallsHub`, `CallLinksPanel` (Phase 11 shareable call links with Video/Audio toggle, guest & approval switches, QR preview, Join as Guest strip), `CallOverlay`, `GroupCallGrid`
  - `media/`: `EncryptedMediaViewer`
  - `stories/`: `StoriesBar`, `StoriesViewer`
  - `vault/`: `EncryptedVaultView`
  - `overlays/`: `CommandPalette`, `GroupDrawer`, `LocalSearchPanel`, `NewChatModal`, `ProfilePrivacyModal`, `SettingsView`, `BroadcastListModal`

## 7. Phase 11 — i18n, RTL & WCAG 2.2 AA Verification

- **Tokens & RTL:** All Phase 11 styles (`channels.css`, `communities.css`, `call-links.css`) use `--st-*` semantic custom properties exclusively (zero hardcoded hex values) and logical CSS properties (`margin-inline-start`, `padding-inline`, `border-inline-end`, `inset-inline-end`, `text-align: start`) so `dir="rtl"` mirrors navigation, trees, badges, and cards cleanly.
- **WCAG 2.2 AA Contrast:** Automated contrast verification across all 7 themes in `ui/src/tokens.css` passed 63/63 token pairs at `≥ 4.5:1` (minimum measured ratio: `5.19:1` for `--st-ink-muted` on `--st-bg` in `daylight-mint`; primary ink ranges from `14.72:1` to `16.25:1`).
- **Accessibility & Keyboard:** Interactive controls expose semantic roles/labels (`aria-pressed`, `aria-current`, `role="tree"`/`treeitem`, `role="toolbar"`, `role="switch"`), focus-visible rings via `--st-focus-ring`, and solid surface fallbacks under `[data-reduce-glass="true"]` and `prefers-reduced-transparency: reduce`.
