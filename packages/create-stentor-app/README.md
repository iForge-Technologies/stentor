# `create-stentor-app`

Zero-dependency Node ESM scaffolding CLI for generating branded Stentor web messengers.

## Templates

- **`ui-kit`** — Vite + React + TypeScript starter using `@stentor/ui` (`StentorProvider`, `AuthGate`, responsive `WorkspaceRail` + `MobileBottomNav` shell, `ChatSidebar`, `CallsHub`, `BroadcastHub`, `SettingsView`, and all 7 Liquid Glass themes).
- **`headless`** — Vite + TypeScript starter using `@stentor/web` (`StentorClient`, `acquireStoreLock`) with zero UI framework lock-in.

## Usage

### Non-interactive

```sh
node packages/create-stentor-app/bin/create-stentor-app.mjs \
  --name my-messenger \
  --template ui-kit \
  --server-url http://127.0.0.1:8443 \
  --brand "Acme Chat" \
  --theme midnight-emerald
```

### Interactive

Run with no flags in a TTY:

```sh
node packages/create-stentor-app/bin/create-stentor-app.mjs
```

### Flags

| Flag | Values / Notes | Default |
|---|---|---|
| `--name <dir>` | Target directory name (also used as sanitized package name) | prompted / `stentor-app` |
| `--template <id>` | `ui-kit` or `headless` | `ui-kit` |
| `--server-url <url>` | `http://` or `https://` base URL of your Stentor server | `http://127.0.0.1:8443` |
| `--brand <name>` | Display brand name | `Stentor` |
| `--theme <theme-id>` | One of the 7 `@stentor/ui` theme IDs | `midnight-emerald` |
| `--help`, `-h` | Print CLI usage | — |

Supported theme IDs: `midnight-emerald`, `blood-moon`, `cyber-abyss`, `toxic-fallout`, `abyssal-teal`, `velvet-plum`, `daylight-mint`.

## Smoke Test

Scaffolds both templates into a temporary directory, verifies file layout and substitutions, validates JSON syntax, tests CLI error cases, and runs `tsc --noEmit` against local workspace `@stentor/ui` / `@stentor/web` types when present:

```sh
node packages/create-stentor-app/test/smoke.mjs
```
