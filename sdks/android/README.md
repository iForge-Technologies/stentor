# Stentor Android SDK (UniFFI Kotlin Bindings)

Kotlin bindings for `stentor-client-ffi` generated with **UniFFI 0.33.0**.

## Layout

- `src/main/kotlin/uniffi/stentor_client_ffi/stentor_client_ffi.kt` — generated UniFFI bindings (identity, safety numbers, MLS 1:1/group E2EE, rich messaging conflict-resolution engine, local search index, STREAM media chunking, content-free push-wake decryption helper, 1:1 call FSM, SFrame helper).
- `src/main/kotlin/app/stentor/mobile/StentorPushAndCallIntegration.kt` — integration helpers and architecture wiring for FCM content-free wake, optional persistent WebSocket foreground service, Android `ConnectionService`, and WebRTC encoded-frame SFrame transforms.
- `build.gradle.kts` / `settings.gradle.kts` — Android library module configuration (requires JNA for UniFFI symbol loading).
- `consumer-rules.pro` — R8/ProGuard keep rules for JNA and generated UniFFI classes.

## Cross-Compiling `libstentor_client_ffi.so`

```sh
rustup target add aarch64-linux-android armv7-linux-androideabi x86_64-linux-android
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -o sdks/android/src/main/jniLibs build --release -p stentor-client-ffi
```

## Regenerating Bindings

```sh
cargo build -p stentor-client-ffi
cargo run -p stentor-client-ffi --features cli --bin uniffi-bindgen -- \
  generate --library target/debug/libstentor_client_ffi.so \
  --crate stentor_client_ffi --language kotlin \
  --out-dir sdks/android/src/main/kotlin
```

(On Windows GNU, pass `target/debug/stentor_client_ffi.dll`.)

## Background Push & De-Googled Options

1. **Optional FCM adapter (`FirebaseMessagingService`)**: Stentor servers emit strictly **content-free** wake envelopes (`{"type":"wake","kind":"message_wake"|"call_ring"|"call_cancel",...}`). Pass the raw JSON to `processBackgroundPushWake(...)` before displaying a notification; unexpected plaintext fields are rejected. Fetch ciphertext over WS/HTTPS and decrypt locally inside the helper.
2. **No-Google / Self-hosted option**: Run a persistent WebSocket inside a user-visible Android Foreground Service (or register a UnifiedPush distributor) so messaging and call signaling work without Google Play Services.
3. **Calls & SFrame E2EE**: Drive `FfiCallStateMachine` alongside Android Telecom `ConnectionService` for system call UI. For group calls, derive epoch keys via `FfiMlsSession.exportSframeSecret` and pass frames through `FfiSframeKey` inside a WebRTC `FrameEncryptor` / `FrameDecryptor`.

## Verification Status & Honest Limitations

- Rust FFI round-trip tests and UniFFI Kotlin binding generation are verified on the Windows GNU host.
- **Not executed on this host:** Android NDK/SDK cross-compilation (`libstentor_client_ffi.so`), Gradle APK/AAR build, ProGuard/R8 shrinking, Android emulator/device testing, and Play/release signing.
