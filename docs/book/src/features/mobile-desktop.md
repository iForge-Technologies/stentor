# Mobile & Desktop

A single Rust client engine (`stentor-client-core` + `stentor-crypto`) powers every platform target.

## Key Capabilities

- **Mobile FFI (`crates/stentor-client-ffi`):** UniFFI `0.33.0` boundary exposing identity, MLS, rich messaging, local search, STREAM media, background push-wake decryption, and call/SFrame helpers.
- **Android SDK (`sdks/android/`):** Generated Kotlin bindings plus FCM wake-decrypt, persistent-WS foreground service, `ConnectionService`, and WebRTC SFrame scaffolding.
- **iOS SDK (`sdks/ios/`):** Generated Swift bindings plus `UNNotificationServiceExtension`, CallKit/PushKit, and WebRTC SFrame scaffolding.
- **Desktop (`apps/desktop/`):** Standalone Tauri v2 app wrapping the web UI with hide-to-tray, single-instance lock, clamped window state, decrypted-only native OS notifications, `SecretStore` trait with `ZeroizeOnDrop`, and strict CSP.

Read the full platform guide and honest build limitations: [docs/features/mobile-desktop.md](../../../features/mobile-desktop.md).
