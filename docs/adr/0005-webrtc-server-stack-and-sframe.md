# ADR-0005: WebRTC Server Stack, Embedded STUN/TURN Crypto, and SFrame

- Status: Accepted (Phase 6 spike verified against crates.io index and downloaded crate manifests on 2026-12-22; `str0m` / `sframe` integration deferred to Phase 7 per scope discipline)
- Date: 2026-12-22

## Context

Stentor requires self-hosted call infrastructure across two phases:
- **Phase 6 (1:1 calls):** Peer-to-peer WebRTC between clients (browser `RTCPeerConnection` and native platform WebRTC stacks), E2EE signaling with DTLS fingerprint binding, and an embedded **STUN/TURN** server (UDP/TCP 3478, TLS 5349 or 443 topology per ADR-0016) issuing ephemeral `draft-uberti-behave-turn-rest-00` HMAC-SHA1 credentials.
- **Phase 7 (group calls):** A Rust **SFU** that forwards RTP **without decoding**, supports simulcast, TWCC/BWE, NACK/RTX, PLI/FIR, audio level (RFC 6464), AV1 Dependency Descriptor (DD), and Video Frame Marking (RFC 9626), paired with **SFrame (RFC 9605)** E2EE keyed via `openmls` MLS exporter secrets.

Stentor also enforces strict build and supply-chain constraints:
- `#![forbid(unsafe_code)]` outside `stentor-client-ffi` (`AGENTS.md` Rule 7).
- **No home-made cryptography** (`AGENTS.md` Rule 3).
- **Windows GNU (`1.100.1-x86_64-pc-windows-gnu`)** compatibility in local CI without C/CMake/OpenSSL build traps.
- **MSRV `1.98`** (edition 2024, ADR-0012).
- **Permissive licensing** (`MIT OR Apache-2.0` compatible per `deny.toml`).

## Options Considered

1. **`str0m` (sans-I/O) + `str0m-rust-crypto` for SFU, with `sframe` (`rust-crypto`) for media E2EE**
   - Pure sans-I/O state machine with `#![forbid(unsafe_code)]` and explicit `rust-crypto` backend (`dimpl` + RustCrypto — zero OpenSSL, zero `aws-lc-rs`, zero CMake/NASM).
   - Supports both frame-level (`Event::MediaData` / `Writer`) and raw RTP forwarding (`Rtc::direct_api()`), so the SFU never decodes media.
   - Built-in TWCC, BWE, NACK/RTX, PLI, REMB, simulcast RID/MID mapping, RFC 6464 `AudioLevel`, AV1 Dependency Descriptor, and extensible `Extension::with_serializer` for final RFC 9626 Frame Marking.
   - Requires writing our own room/subscriber forwarding layer (~500–1,000 LoC) rather than adopting a turnkey SFU crate.

2. **`webrtc-rs` ecosystem (`rtc` sans-I/O core + `sfu` / `webrtc` async wrapper)**
   - Turnkey `sfu` crate exists, and `rtc` decouples protocol state machines from async I/O (`webrtc` wraps `rtc` with Tokio/smol).
   - However, `rtc`, `webrtc`, `rtc-stun`, and `rtc-turn` **lack a pure RustCrypto backend**: they only expose `crypto-ring` (default) or `crypto-aws-lc-rs` (both require C/assembly compilation via `cc` or CMake).
   - `sfu 0.5.0` pins `rtc = "0.21.0-rc.2"` (lagging `rtc 0.21.5`).
   - `rtc` / `sfu` expose less explicit pure-Rust crypto alignment with Stentor's existing `openmls` / RustCrypto lockfile and do not declare a documented `#![forbid(unsafe_code)]` invariant comparable to `str0m`.

3. **Embedded STUN/TURN implementation strategy (Phase 6)**
   - **3a. Minimal embedded STUN/TURN server (`server/turn.rs`)** using audited RustCrypto crates already present in `Cargo.lock` (`hmac = "=0.13.0"`, `sha1 = "=0.11.0"`, `crc32fast = "=1.5.6"`) + existing `tokio`/`rustls` for UDP/TCP/TLS listeners. Zero new transitive crates, zero C builds, no home-made crypto, full control over per-account quotas, SSRF-safe relay peer filters, and `draft-uberti-behave-turn-rest-00` credentials.
   - **3b. `rtc-turn 0.21.5` + `rtc-stun 0.21.5`** (includes both `client` and `server` modules + `tls` feature). Richer RFC 5766 coverage out of the box, but pulls `rtc-crypto` + `ring` (or `aws-lc-rs`) with C/asm build requirements.
   - **3c. Legacy `webrtc-stun 0.1.13` / `webrtc-turn 0.1.3`.** Rejected: superseded by the `rtc-*` sans-I/O line.

## Evidence & Version Verification

All versions, licenses, MSRVs, feature flags, and internal details below were verified directly against the crates.io index and downloaded crate manifests via `cargo search` / `cargo info` on **2026-12-22** (Rule 5).

| Crate | Verified Version | License | Edition / MSRV | Key Features & Crypto Notes |
|---|---|---|---|---|
| `str0m` | `0.26.0` | `MIT OR Apache-2.0` | 2024 / `1.89.0` | `#![forbid(unsafe_code)]`. `default = ["aws-lc-rs", "examples"]` — **must** set `default-features = false, features = ["rust-crypto"]` to drop `aws-lc-rs` and `rouille`. |
| `str0m-rust-crypto` | `0.7.0` | `MIT OR Apache-2.0` | 2024 / `1.89.0` | Pure RustCrypto + `dimpl 0.9.0` (`features = ["rust-crypto", "rcgen"]`). Deps: `aes 0.9`, `aes-gcm 0.11`, `ctr 0.10`, `hmac 0.13`, `p256 0.14`, `sha1 0.11`, `sha2 0.11`, `str0m-proto 0.8.0`, `time 0.3.47`. Zero C/OpenSSL deps. |
| `rtc` | `0.21.5` | `MIT/Apache-2.0` | — / unknown | Sans-I/O core (`webrtc-rs/rtc`). Crypto features: `crypto-ring` (default), `crypto-aws-lc-rs`. **No `rust-crypto` feature.** |
| `webrtc` | `0.21.5` | `MIT/Apache-2.0` | — / unknown | Async wrapper over `rtc`. `default = ["runtime-tokio", "crypto-ring"]`. |
| `sfu` | `0.5.0` | `MIT OR Apache-2.0` | 2024 / unknown | `webrtc-rs/sfu`; depends on `rtc = "0.21.0-rc.2"` (pre-release pin), `sansio 1.0.1`, `rand 0.10.1`. |
| `rtc-stun` | `0.21.5` | `MIT/Apache-2.0` | — / unknown | STUN protocol; `crypto-ring` or `crypto-aws-lc-rs`. |
| `rtc-turn` | `0.21.5` | `MIT/Apache-2.0` | — / unknown | TURN `client` + `server` + `tls` (`rustls` + `rcgen`); `crypto-ring` or `crypto-aws-lc-rs`. |
| `sframe` | `2.1.1` | `MIT/Apache-2.0` | 2024 / `1.89` | `TobTheRock/sframe-rs`, pure Rust RFC 9605. `default = ["ring"]`; `default-features = false, features = ["rust-crypto"]` uses `aes-gcm 0.11.0`, `hkdf 0.13`, `sha2 0.11`, `cipher 0.5`, `ctr 0.10`, `getrandom 0.4`, `thiserror 2.0`, `zeroize 1.8`. `build.rs` uses only `cfg_aliases` (zero C code). Includes `MlsKeyIdBitRange` (RFC 9605 §5.2), `KeyStore`, replay protection, zero-copy views, and `wasm32` support. |
| `hmac` | `0.13.0` | `MIT OR Apache-2.0` | — / `1.85` | **Already in `Cargo.lock` (line 1438).** Matches `str0m-rust-crypto 0.7.0`. |
| `sha1` | `0.11.0` | `MIT OR Apache-2.0` | — / `1.85` | **Already in `Cargo.lock` (line 3456).** Matches `str0m-rust-crypto 0.7.0`. |
| `crc32fast` | `1.5.6` | `MIT OR Apache-2.0` | — / `1.63` | **Already in `Cargo.lock` (line 646).** Used for STUN `FINGERPRINT` (CRC-32 XOR `0x5354554e`). |

### Evaluation Matrix (`str0m 0.26.0` vs `webrtc-rs` `rtc 0.21.5` / `sfu 0.5.0`)

| Criterion | `str0m 0.26.0` + `str0m-rust-crypto 0.7.0` | `webrtc-rs` (`rtc 0.21.5` / `sfu 0.5.0`) |
|---|---|---|
| Setup ergonomics | Pure sans-I/O (`Rtc::poll_output` / `handle_input`); deterministic time & testing with zero runtime coupling. | `rtc` is sans-I/O; `webrtc` couples async runtime (`tokio`/`smol`). `sfu 0.5.0` pins `rtc 0.21.0-rc.2`. |
| RTP forwarding (no decode) | Frame-level (`Event::MediaData` / `Writer`) **and** raw RTP-level (`Rtc::direct_api()`, verified by `tests/rtp-direct-*.rs`). | Supported via `sfu` (`forward.rs`, `rtcp_forwarder.rs`, payload-type & ext-id translation). |
| Simulcast / BWE / TWCC | Built-in (`tests/bwe/`, `tests/twcc.rs`, `tests/remb.rs`, `tests/nack.rs`, `tests/pli-feedback.rs`, `tests/simulcast-rid-mapping.rs`). | Present in `rtc`/`sfu` pipeline, but less mature/documented in `sfu 0.5.0`. |
| AV1 DD & RFC 9626 Frame Marking | **AV1 DD built in** (`str0m::rtp::dependency_descriptor::{DependencyDescriptor, Serializer, URI}`, `tests/dependency-descriptor.rs`). **Note:** `Extension::FrameMarking` currently maps to the draft URI `http://tools.ietf.org/html/draft-ietf-avtext-framemarking-07`. Final RFC 9626 (`urn:ietf:params:rtp-hdrext:framemarking`) can be registered via `Extension::with_serializer` + `UserExtensionValues`. | Requires manual RTP header-extension parsing/mapping inside `sfu` forwarding layer. |
| Windows GNU (`1.100.1-x86_64-pc-windows-gnu`) | **Clean pure-Rust build** when `default-features = false, features = ["rust-crypto"]` (no `aws-lc-rs`, no OpenSSL, no CMake). | `ring` / `aws-lc-rs` require C/asm compilation via MinGW or CMake (higher CI/Windows friction). |
| `unsafe_code` hygiene | `#![forbid(unsafe_code)]` at crate root (`src/lib.rs:669`). | Not declared `#![forbid(unsafe_code)]` in checked stack. |
| Lockfile / RustCrypto alignment | Exact match with `hmac 0.13`, `sha1 0.11`, `sha2 0.11` (and `sframe`'s `aes-gcm 0.11`, `ctr 0.10`, `hkdf 0.13`). | Introduces separate `ring` or `aws-lc-rs` crypto stack. |
| `sframe` (RFC 9605) readiness | Independent crate; `sframe 2.1.1` (`rust-crypto`) shares `aes-gcm 0.11`, `ctr 0.10`, `sha2 0.11`, `hkdf 0.13` and exposes `MlsKeyIdBitRange` for `openmls` exporter keys. | Same (orthogonal to transport crate). |

## Decision

1. **SFU WebRTC stack (Phase 7):** Adopt **`str0m = "=0.26.0"`** with **`default-features = false, features = ["rust-crypto"]`** (pulling **`str0m-rust-crypto = "=0.7.0"`**), wrapped behind Stentor's internal `MediaEngine` trait.
   - Register **both** `Extension::FrameMarking` (legacy `-07` draft compatibility) and a custom RFC 9626 `urn:ietf:params:rtp-hdrext:framemarking` serializer via `Extension::with_serializer`, plus `str0m::rtp::dependency_descriptor::{DependencyDescriptor, Serializer, URI}` for AV1 DD so the SFU switches simulcast layers and requests keyframes on opaque SFrame payloads.
   - Keep `str0m` **out of Phase 6** dependencies: Phase 6 1:1 calls are P2P between client WebRTC stacks (`plan.md` §6.6).
2. **Media E2EE (Phase 7):** Adopt **`sframe = "=2.1.1"`** with **`default-features = false, features = ["rust-crypto"]`** for RFC 9605 test-vector verification, native/bot endpoints, and WASM transforms, keyed from `openmls` via `MLS-Exporter("SFrame 1.0 MLS", ...)` (RFC 9605 §5.2 `MlsKeyIdBitRange` + bounded `epoch - 1` grace window zeroized on eviction).
3. **Embedded STUN/TURN crypto (Phase 6):** Use audited RustCrypto / standard checksum crates **already in `Cargo.lock`** — **never** home-made crypto:
   ```toml
   hmac = "=0.13.0"
   sha1 = "=0.11.0"
   crc32fast = "=1.5.6"
   ```
   - `hmac` + `sha1`: RFC 5389/5766/8489 `MESSAGE-INTEGRITY` and `draft-uberti-behave-turn-rest-00` ephemeral credential verification (with constant-time comparison via existing `subtle::ConstantTimeEq`).
   - `crc32fast`: RFC 5389 `FINGERPRINT` attribute (`CRC-32 XOR 0x5354554e`).
   - Keep `rtc-turn = "=0.21.5"` as a documented fallback only if Phase 6/7 interop reveals edge cases (e.g., complex TCP-framing/channel-binding quirks) that outweigh its `ring` C-build cost.
4. **Optional external fallback:** Keep the `plan.md` §6.6 optional LiveKit / coturn adapter slots behind configuration (`calls.turn = "coturn"`, `calls.sfu = "livekit"`), off by default.

## `MediaEngine` Trait Boundary Sketch

Wrap `str0m` behind a narrow, sans-I/O-friendly internal port so the transport stack remains swappable (and `stentor-sfu` can be split out as a Stage B crate per ADR-0012 if compile times grow):

```rust
use std::net::SocketAddr;
use std::time::Instant;

/// Opaque identifier for a peer WebRTC session inside a room.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct SessionId(pub u128);

/// Cleartext forwarding hints extracted from RTP header extensions without decoding media.
#[derive(Clone, Copy, Debug, Default)]
pub struct FrameMetadata {
    /// RFC 9626 / draft-07 Video Frame Marking or AV1 DD keyframe/independent marker.
    pub is_keyframe: bool,
    /// Temporal layer ID (0..=7), if signaled.
    pub temporal_id: Option<u8>,
    /// Spatial / decode-target layer ID, if signaled.
    pub spatial_id: Option<u8>,
    /// RFC 6464 audio level (0..=127 dBov) for active-speaker selection.
    pub audio_level: Option<u8>,
}

/// Forwarded RTP packet carrying opaque (possibly SFrame-encrypted) payload bytes.
pub struct ForwardedRtp {
    pub mid: String,
    pub rid: Option<String>,
    pub payload_type: u8,
    pub seq_no: u64,
    pub rtp_time: u32,
    pub metadata: FrameMetadata,
    pub payload: Vec<u8>,
}

/// High-level events produced by a `MediaEngine` poll step.
pub enum MediaEvent {
    Transmit { to: SocketAddr, from: SocketAddr, bytes: Vec<u8> },
    MediaIn { session: SessionId, packet: ForwardedRtp },
    KeyframeRequest { session: SessionId, mid: String, rid: Option<String> },
    BandwidthEstimate { session: SessionId, bps: u64 },
    IceConnected { session: SessionId },
    IceDisconnected { session: SessionId },
    Timeout(Instant),
}

/// Swappable server-side WebRTC media engine (implemented with `str0m` in Phase 7).
pub trait MediaEngine: Send {
    fn accept_offer(&mut self, session: SessionId, sdp_offer: &str, now: Instant) -> Result<String, MediaEngineError>;
    fn handle_datagram(&mut self, from: SocketAddr, to: SocketAddr, bytes: &[u8], now: Instant) -> Result<(), MediaEngineError>;
    fn handle_timeout(&mut self, now: Instant) -> Result<(), MediaEngineError>;
    fn forward_rtp(&mut self, target: SessionId, packet: &ForwardedRtp, now: Instant) -> Result<(), MediaEngineError>;
    fn request_keyframe(&mut self, source: SessionId, mid: &str, rid: Option<&str>, now: Instant) -> Result<(), MediaEngineError>;
    fn poll_event(&mut self) -> Option<MediaEvent>;
    fn close_session(&mut self, session: SessionId);
}
```

## Consequences

- **Pure-Rust supply chain & Windows GNU green CI:** Avoiding `aws-lc-rs`, OpenSSL, and `ring` in the SFU, SFrame, and embedded STUN/TURN paths keeps `cargo build`, `cargo nextest`, and `cargo deny check` fast and reliable on `1.100.1-x86_64-pc-windows-gnu` and Linux musl targets alike.
- **Zero new dependencies in Phase 6 STUN/TURN crypto:** `hmac 0.13.0`, `sha1 0.11.0`, and `crc32fast 1.5.6` are already resolved in `Cargo.lock` and match `str0m-rust-crypto 0.7.0`.
- **Minor `cargo deny` note:** `openmls_rust_crypto 0.6.0` still depends on older RustCrypto series (`chacha20poly1305 0.10.1`, `sha2 0.10.9` transitively), while `str0m-rust-crypto 0.7.0` and `sframe 2.1.1` use `aes-gcm 0.11` / `sha2 0.11` / `hkdf 0.13` / `hmac 0.13` / `sha1 0.11`. This triggers only `multiple-versions = "warn"` (not a denial) and converges as `openmls_rust_crypto` upgrades.
- **More control, small SFU code budget:** Using `str0m` requires writing Stentor's room router, active-speaker selector, last-N filter, and RFC 9626 extension serializer directly (~500–1,000 LoC), which we keep isolated behind `MediaEngine`.
- **Security honesty:** Neither `str0m` nor `sframe` has been independently audited as part of Stentor. Both are pre-1.0 / fast-moving (`str0m`) or specialized (`sframe`); versions must be exact-pinned (`=`) and verified with known-answer tests, RFC 9605 test vectors, and fuzzing.

## Revisit Triggers

Re-evaluate this decision if any of the following occurs:
1. Phase 7 SFU load/quality gate misses §12 targets (e.g., audio/video latency, simulcast switch time, or packet loss recovery under `tc netem`) — evaluate `rtc-turn` / `sfu` or enable the optional LiveKit adapter fallback.
2. `str0m` ships native RFC 9626 URI support (removing the custom `Extension::with_serializer` wrapper) or makes breaking API changes requiring migration.
3. Embedded STUN/TURN hits browser/NAT interop failures (e.g., symmetric NAT TCP-TLS framing or IPv6 relay edge cases) — re-benchmark `rtc-turn 0.21.5` or recommend `coturn` as the deployment adapter.
4. `webrtc-rs` adds a pure `rust-crypto` backend to `rtc` / `rtc-turn` / `sfu` and `sfu` tracks stable `rtc` releases (no `-rc` pin).
5. External security audit identifies blocking issues in `str0m`, `dimpl`, `str0m-rust-crypto`, or `sframe`.
