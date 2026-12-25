# Stentor Desktop (Tauri v2)

Standalone Tauri v2 desktop wrapper around `@stentor/reference-web` (`../reference-web/dist`).

Keeping `apps/desktop/src-tauri/Cargo.toml` as an **independent workspace** prevents Tauri/WebView2 GUI dependencies from bloating the server workspace `Cargo.lock` or breaking headless Linux/WASM checks.

## Architecture

- **Frontend:** Bundles the compiled SPA from `apps/reference-web/dist` (`frontendDist: "../../reference-web/dist"`).
- **Persistent WebSocket while running:** Closing the main window hides it to the system tray instead of exiting the process, keeping the client WebSocket open for low-latency message and call delivery.
- **Single-instance lock:** `tauri-plugin-single-instance` prevents duplicate processes and restores/focuses the existing window when launched again.
- **System tray:** Provides **Show Stentor**, **Hide to Tray**, and **Quit Stentor** actions, plus left-click restore.
- **Window state persistence:** Uses `tauri-plugin-window-state` (and validated clamping/JSON helpers in `src/window_bounds.rs`) with defaults `1280×820` and minimum `760×540`.
- **Client-decrypted native OS notifications:** The `show_decrypted_notification` Tauri command validates lengths, strips control/bidi characters, rejects empty spam, and supports privacy redaction (`show_preview: false` → `"New encrypted message"` / `"Incoming encrypted call"`).
  - **Security invariant:** Call `show_decrypted_notification` **only after client-side E2EE decryption** completes. Never pass raw ciphertext or server push payloads. Plaintext titles and bodies are never logged by the shell.
- **Keychain / secure storage adapter hook:** `SecretStore` trait (`get_secret`, `set_secret`, `delete_secret`) wrapped by `StentorKeychainAdapter`. Buffers are wrapped in `zeroize::ZeroizeOnDrop`.
  - **Honest status of `FileKeychainFallback`:** The default local file fallback inside the app data directory is **not** hardware-backed or OS-encrypted at rest. It is an explicit adapter hook until an OS keyring backend (Windows Credential Manager, macOS Keychain, or Linux Secret Service) is enabled. Encrypt sensitive values client-side before storing them in the fallback adapter.
- **Auto-updater:** Intentionally **disabled** (`plugins.updater.active: false`, empty `pubkey` and `endpoints`). No `tauri-plugin-updater` dependency, fake signing key, or update URL is bundled.

## Closed-App Wake Limit (Honest Tradeoff)

Because Stentor is self-hosted with no proprietary background daemon or cloud push service required on desktop:

- **Window hidden to tray:** The process remains alive, the persistent WebSocket stays connected, and native OS notifications fire immediately after local decryption.
- **App fully quit (via tray "Quit Stentor" or OS termination):** The WebSocket closes and **nothing wakes a closed desktop app**. Missed messages arrive and decrypt on the next launch.

## Content Security Policy

`tauri.conf.json` enforces:

- `default-src 'self'`
- `script-src 'self' 'wasm-unsafe-eval'` (required for the E2EE/SQLite WASM worker)
- `style-src 'self' 'unsafe-inline'`
- `connect-src 'self' ws: wss: http: https: ipc: http://ipc.localhost`
- `media-src 'self' blob: data:`
- `img-src 'self' blob: data:`
- `font-src 'self' data:`
- `object-src 'none'`
- `base-uri 'self'`
- `frame-ancestors 'none'`

## Commands

Run from `apps/desktop`:

```bash
# Build @stentor/reference-web first
npm run build:web

# Rust verification (standalone manifest)
npm run check
npm run clippy
npm run test
npm run config:check

# Development / packaging (requires @tauri-apps/cli installed locally)
npm install
npm run dev
npm run build
```

On Windows with the pinned GNU toolchain:

```powershell
$env:RUSTUP_TOOLCHAIN = "1.100.1-x86_64-pc-windows-gnu"
$env:CARGO_BUILD_JOBS = "2"
cargo check --manifest-path apps/desktop/src-tauri/Cargo.toml
cargo clippy --manifest-path apps/desktop/src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml
```

## Signing & Installer Packaging Notes

Installer bundling (`.msi` / NSIS `.exe` on Windows, `.dmg` on macOS, `.AppImage` / `.deb` on Linux) and code signing certificates are not provisioned in this repository. Operators must supply their own platform signing credentials when packaging release artifacts with `tauri build`.
