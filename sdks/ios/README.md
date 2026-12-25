# Stentor iOS SDK (UniFFI Swift Bindings)

Swift bindings and C module headers for `stentor-client-ffi` generated with **UniFFI 0.33.0**.

## Layout

- `Package.swift` — Swift Package Manager manifest exposing `StentorFFI` (C modulemap + header) and `StentorSDK`.
- `Sources/StentorFFI/` — generated UniFFI Swift bindings (`stentor_client_ffi.swift`), C header (`stentor_client_ffiFFI.h`), and Clang `module.modulemap`.
- `Sources/StentorSDK/StentorMobileIntegration.swift` — integration helpers and architecture wiring for `UNNotificationServiceExtension`, CallKit + PushKit VoIP wake, and WebRTC SFrame encoded-frame transforms.

## Building an XCFramework (requires macOS + Xcode)

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios
cargo build --release -p stentor-client-ffi --target aarch64-apple-ios
cargo build --release -p stentor-client-ffi --target aarch64-apple-ios-sim
cargo build --release -p stentor-client-ffi --target x86_64-apple-ios
lipo -create \
  target/aarch64-apple-ios-sim/release/libstentor_client_ffi.a \
  target/x86_64-apple-ios/release/libstentor_client_ffi.a \
  -output target/libstentor_client_ffi_sim.a
xcodebuild -create-xcframework \
  -library target/aarch64-apple-ios/release/libstentor_client_ffi.a \
  -headers sdks/ios/Sources/StentorFFI \
  -library target/libstentor_client_ffi_sim.a \
  -headers sdks/ios/Sources/StentorFFI \
  -output sdks/ios/StentorClientFFI.xcframework
```

Then wire `.binaryTarget(name: "StentorClientFFI", path: "StentorClientFFI.xcframework")` into `Package.swift`.

## Regenerating Bindings

```sh
cargo build -p stentor-client-ffi
cargo run -p stentor-client-ffi --features cli --bin uniffi-bindgen -- \
  generate --library target/debug/libstentor_client_ffi.dylib \
  --crate stentor_client_ffi --language swift \
  --out-dir sdks/ios/Sources/StentorFFI
```

(On Windows GNU, pass `target/debug/stentor_client_ffi.dll`.)

## Honest iOS Platform Constraint (APNs)

iOS suspends background sockets aggressively. **There is no supported way to reliably wake a backgrounded or terminated iOS app for messages or incoming VoIP calls without Apple Push Notification service (APNs).**

- Stentor's optional APNs adapter sends strictly **content-free** wake envelopes (`message_wake`, `call_ring`, `call_cancel`) — never message plaintext, sender names, SDP, ICE, or DTLS fingerprints.
- **`UNNotificationServiceExtension`**: Validate incoming wake payloads with `processBackgroundPushWake(...)`, fetch ciphertext over HTTPS/WS, decrypt locally via `FfiMlsSession`, and populate the local notification (respecting `showPreview`).
- **CallKit + PushKit (`PKPushRegistry`)**: Handle `call_ring` / `call_cancel` pushes by immediately reporting the call to `CXProvider` as required by iOS, driving transitions via `FfiCallStateMachine`.
- **Group Call E2EE (SFrame)**: Export epoch secrets with `FfiMlsSession.exportSframeSecret` and transform encoded audio/video frames using `FfiSframeKey` inside `RTCRtpSender` / `RTCRtpReceiver` frame cryptors or custom encoded-frame delegates.

## Verification Status & Honest Limitations

- Rust FFI round-trip tests and UniFFI Swift/header/modulemap generation are verified on the Windows GNU host.
- **Not executed on this host:** macOS/Xcode compilation, SwiftPM build/typecheck, XCFramework creation, iOS Simulator/device runtime verification, APNs entitlement provisioning, and App Store/TestFlight signing.
