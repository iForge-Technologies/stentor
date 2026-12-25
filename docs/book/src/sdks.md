# SDKs, Apps & Templates

Stentor gives you a spectrum of integration points, from a single drop-in React shell to headless Rust/WASM/FFI bindings.

## Client SDKs

| Package / Directory | Stack | Purpose |
|---|---|---|
| `@stentor/web` (`sdks/web/`) | TypeScript + WASM | Headless REST/WS, MLS/SFrame adapters, STREAM range media, calls, rich messaging |
| `@stentor/ui` (`ui/`) | React 18/19 + CSS tokens | Drop-in components, 7 themes, `<StentorProvider>`, `<AuthGate>`, responsive shell |
| Android SDK (`sdks/android/`) | Kotlin + UniFFI | Generated native bindings plus push/call/WebRTC integration helpers |
| iOS SDK (`sdks/ios/`) | Swift + UniFFI | Generated native bindings plus Notification Service Extension/CallKit helpers |
| Desktop (`apps/desktop/`) | Tauri v2 | Standalone desktop wrapper with system tray, single-instance lock, and CSP |

## Reference Apps

- `apps/reference-web/` — Installable PWA using `@stentor/ui` and `@stentor/web`.
- `apps/admin-web/` — RBAC operator/admin console for `/v1/admin/*`.

## Scaffolding Templates (`create-stentor-app`)

`packages/create-stentor-app/` is a zero-dependency Node ESM CLI that generates a branded Vite + TypeScript starter in interactive or non-interactive mode:

```sh
node packages/create-stentor-app/bin/create-stentor-app.mjs \
  --name my-chat \
  --template ui-kit \
  --server-url http://127.0.0.1:8443 \
  --brand "My Chat" \
  --theme cyber-abyss
```

Available templates:

- **`ui-kit`** — Branded Vite + React + TypeScript starter wired with `@stentor/ui` (`StentorProvider`, `AuthGate`, responsive tab shell, 7 themes).
- **`headless`** — Branded Vite + TypeScript starter wired directly to `@stentor/web` with zero UI framework lock-in.

Supported CLI flags: `--name <dir>`, `--template ui-kit|headless`, `--server-url <url>`, `--brand <name>`, `--theme <theme-id>`.

Verify both templates locally:

```sh
node packages/create-stentor-app/test/smoke.mjs
```

See [packages/create-stentor-app/README.md](../../../packages/create-stentor-app/README.md) for usage details.
