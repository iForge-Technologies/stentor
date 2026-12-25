# Mobile UniFFI SDKs & Tauri v2 Desktop App (Phase 9)

Stentor shares a single Rust client engine (`stentor-client-core` + `stentor-crypto`) across Web (WASM), Android (Kotlin/UniFFI), iOS (Swift/UniFFI), and Desktop (Tauri v2).

## 1. Mobile FFI Boundary (`crates/stentor-client-ffi`)

`stentor-client-ffi` uses **UniFFI `0.33.0`** proc-macro scaffolding (`uniffi::setup_scaffolding!()`) with `crate-type = ["lib", "cdylib"]`. It is the only crate in the workspace permitted to opt out of `#![forbid(unsafe_code)]`, strictly scoped to UniFFI's generated macro scaffolding (zero handwritten `unsafe` blocks).

### Exposed API Surface

| Module | Exported Types / Functions | Purpose |
|---|---|---|
| `identity.rs` | `FfiAccountIdentity`, `protocol_version`, `direct_conversation_id` | Account Ed25519 identity keypair, device cert signing/verification, safety numbers & QR payload |
| `mls.rs` | `FfiMlsSession` | KeyPackages (single-use + `last_resort`), 1:1/group MLS create/add/join, padded encrypt/decrypt, encrypted state snapshot export/import, `export_sframe_secret` |
| `rich_messaging.rs` | `FfiRichTimelineEngine` | Causal conflict rules (LWW reactions, 15m edits, delete-for-me/everyone tombstone override, poll dedupe, TTL pruning), safe markdown AST, SSRF URL check, receipt cap `64` |
| `search.rs` | `FfiLocalSearchIndex` | Client-only inverted full-text search index & JSON snapshot export/import |
| `media.rs` | `encrypt_media_bytes`, `decrypt_media_bytes`, `map_plaintext_range_to_ciphertext` | STREAM chunked AEAD (`XChaCha20-Poly1305`) encryption, decryption, and byte-range mapping |
| `push_wake.rs` | `process_background_push_wake` | Validates content-free wake JSON (rejecting unexpected plaintext fields), handles `message_wake`/`call_ring`/`call_cancel`, and decrypts fetched ciphertext into a safe preview |
| `calls.rs` | `FfiCallStateMachine`, `FfiSframeKey` | Deterministic 1:1 call FSM/glare tie-break and epoch SFrame key derivation for native WebRTC encoded-frame transforms |

### Regenerating Kotlin & Swift Bindings

```powershell
$env:RUSTUP_TOOLCHAIN="1.100.1-x86_64-pc-windows-gnu"
$env:CARGO_BUILD_JOBS="2"

cargo build -p stentor-client-ffi
cargo build -p stentor-client-ffi --features cli --bin uniffi-bindgen

.\target\debug\uniffi-bindgen.exe generate `
  --library target/debug/stentor_client_ffi.dll `
  --crate stentor_client_ffi `
  --language kotlin --no-format `
  --out-dir sdks/android/src/main/kotlin

.\target\debug\uniffi-bindgen.exe generate `
  --library target/debug/stentor_client_ffi.dll `
  --crate stentor_client_ffi `
  --language swift --no-format `
  --out-dir sdks/ios/Sources/StentorFFI
```

## 2. Android SDK (`sdks/android/`)

- Generated bindings: `sdks/android/src/main/kotlin/uniffi/stentor_client_ffi/stentor_client_ffi.kt`
- Integration helper: `sdks/android/src/main/kotlin/app/stentor/mobile/StentorPushAndCallIntegration.kt` (covers `FirebaseMessagingService` wake-decrypt flow, optional persistent-WebSocket foreground service, `ConnectionService` calling hook, and WebRTC SFrame frame-transform wiring)
- Gradle scaffold: `build.gradle.kts`, `settings.gradle.kts`, `consumer-rules.pro`
- Build & verification notes: see `sdks/android/README.md`. *(Android NDK/SDK compilation of `libstentor_client_ffi.so`, AAR packaging, R8, and device signing require the Android SDK/NDK and were not run on this Windows host.)*

## 3. iOS SDK (`sdks/ios/`)

- Generated bindings: `sdks/ios/Sources/StentorFFI/stentor_client_ffi.swift`, `stentor_client_ffiFFI.h`, `stentor_client_ffiFFI.modulemap`
- Integration helper: `sdks/ios/Sources/StentorSDK/StentorMobileIntegration.swift` (covers `UNNotificationServiceExtension` wake-decrypt, CallKit + PushKit VoIP ringing, and WebRTC SFrame transform wiring)
- SwiftPM manifest: `sdks/ios/Package.swift`
- Build & verification notes: see `sdks/ios/README.md`. *(iOS background delivery and VoIP ringing require Apple's APNs; Xcode/macOS XCFramework compilation, SwiftPM builds, and device signing were not run on this Windows host.)*

## 4. Tauri v2 Desktop App (`apps/desktop/`)

`apps/desktop/src-tauri` is a **standalone Cargo package** (with its own `[workspace]`) wrapping `apps/reference-web/dist` (`@stentor/ui`) so GUI/WebView2 dependencies stay isolated from the headless server workspace and WASM checks.

### Desktop Ergonomics

- **System tray & hide-to-tray:** Show / Hide / Quit menu with left-click restore; closing the window hides to tray so the persistent WebSocket stays connected.
- **Single-instance lock:** `tauri-plugin-single-instance` focuses the existing window when a second instance launches.
- **Window state persistence:** `tauri-plugin-window-state` plus bounds-clamping JSON helper (`window_bounds.rs`).
- **Decrypted-only native OS notifications:** `show_decrypted_notification` validates length caps, strips control/bidi characters, redacts previews when `show_preview = false`, and logs zero plaintext. It must be invoked **only after client-side E2EE decryption**, never on raw ciphertext or server push payloads.
- **Secure storage adapter hook:** `SecretStore` trait (`get_secret`, `set_secret`, `delete_secret`) with `ZeroizeOnDrop`, key/size validation, `MemorySecretStore`, and an explicitly documented unencrypted `FileKeychainFallback` placeholder for platforms lacking native keyring wiring.
- **Tight CSP & disabled updater:** `tauri.conf.json` locks `default-src 'self'`, `script-src 'self' 'wasm-unsafe-eval'`, `connect-src`, `media-src 'self' blob: data:`, `object-src 'none'`, `base-uri 'self'`, and `frame-ancestors 'none'`. The updater section is intentionally disabled with no fake signing keys or endpoints.

### Running Checks

```powershell
$env:RUSTUP_TOOLCHAIN="1.100.1-x86_64-pc-windows-gnu"
cargo check  --manifest-path apps/desktop/src-tauri/Cargo.toml
cargo clippy --manifest-path apps/desktop/src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test   --manifest-path apps/desktop/src-tauri/Cargo.toml
```

### Honest Limitations

- **Closed-app wake limit:** when the desktop app is fully quit (not hidden in the tray), no background OS daemon wakes it for messages or calls.
- **Windows GNU `cdylib` limit:** `crate-type` is set to `["rlib"]` on `apps/desktop/src-tauri` because Windows GNU `cdylib` linking overflows PE export ordinals (`> 65535`).
- **Bundling & signing:** full installer bundling (`.msi`/NSIS/`.dmg`/`.AppImage`), OS-native keyring integration, GUI runtime smoke launch, and code signing were not executed in this phase.
