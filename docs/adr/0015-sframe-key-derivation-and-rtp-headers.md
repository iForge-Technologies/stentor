# ADR-0015: SFrame (RFC 9605) Key Derivation, Epoch Grace Window, and RTP Header Extension Policy

- Status: Accepted (Phase 7 Wave 1 design)
- Date: 2026-12-22

## Context

Phase 7 introduces Stentor's single-node SFU for group audio/video calls and screen sharing. To preserve Stentor's **blind-server invariant** (`AGENTS.md` Rule 2) while supporting codec-agnostic selective forwarding, simulcast layer switching, and PLI/FIR keyframe routing, media payloads MUST be encrypted end-to-end above SRTP (DTLS-SRTP only terminates at the SFU hop).

Three concrete technical decisions govern the protocol boundary between MLS clients and the `str0m`-based SFU (ADR-0005):

1. **Key derivation & epoch lifecycle:** how group media keys derive from the MLS group epoch secret (`openmls 0.9.2`), how in-flight RTP frames survive concurrent MLS commits without stalling video, and how evicted members are cut off cryptographically and at the transport layer.
2. **Replay protection ordering:** verifying SFrame frame tokens without letting unauthenticated/replayed packets corrupt the receiver's replay window or burn unnecessary AEAD work.
3. **Cleartext RTP metadata for opaque forwarding:** `str0m 0.26.0` ships `Extension::FrameMarking` mapped to the legacy draft URI (`http://tools.ietf.org/html/draft-ietf-avtext-framemarking-07`), whereas modern browsers and RFC 9626 negotiate `urn:ietf:params:rtp-hdrext:framemarking`. AV1 Dependency Descriptor (DD) headers also travel unencrypted outside the SFrame payload for codec-agnostic switching.

## Decision

### 1. SFrame (RFC 9605) Key Derivation from MLS Exporter Secret

- Use **`sframe = "=2.1.1"`** (`default-features = false, features = ["rust-crypto"]`), matching Stentor's pure-Rust Crypto stack (`aes-gcm 0.11`, `ctr 0.10`, `hkdf 0.13`, `sha2 0.11`, `zeroize 1.8`, no C/OpenSSL/ring dependencies, clean on `wasm32-unknown-unknown`).
- Default cipher suite: **`CipherSuiteVariant::AesGcm128Sha256`** (RFC 9605 mandatory-to-implement; interoperable with WebRTC Encoded Transform implementations).
- Each MLS epoch derives a 32-byte SFrame group base secret via RFC 9420 `MLS-Exporter`:
  - `label = "SFrame 1.0 MLS"` (per RFC 9605 §5.2)
  - `context = group_id_bytes || epoch_be_u64`
  - `length = 32`
- Each participant derives its sender/receiver SFrame key using RFC 9605 §5.2 `MlsKeyIdBitRange` encoding `(epoch_id, sender_id)` into the SFrame Key ID (`KID`), avoiding key reuse across senders or epochs without out-of-band per-sender key distribution.
- **No home-made cryptography:** key expansion (`sframe_key` / `sframe_salt`), AES-GCM framing, authentication tags, and counter management are delegated exclusively to `sframe = "=2.1.1"`.

### 2. Epoch Transition Grace Window & Member Removal Rekey

- Receivers retain decryption keys for **at most two epochs simultaneously**: the current `epoch` and `epoch - 1` (the **grace window**, bounded to a configurable duration, default 5 seconds after commit merge).
- In-flight packets carrying an `epoch - 1` key ID decrypt cleanly during commit propagation so active video/audio does not stall.
- Packets from `epoch - 2` or older are **rejected immediately**.
- When the grace window expires or the group advances again, retired epoch key material is removed from the `sframe` `KeyStore` and zeroized (`zeroize`).
- **Member removal / kick:**
  - Remaining members immediately merge the MLS `Remove` commit, advance to `epoch + 1`, derive fresh SFrame keys from the new exporter secret, and **do not accept post-rekey frames from the removed sender**.
  - On the server side, the removal commit triggers instant SFU peer eviction, SSRC teardown, and a `MemberEvicted` event (zero lingering tasks or forwarding subscriptions). Because the SFU never holds SFrame keys, transport eviction and cryptographic rekey enforce defense in depth.

### 3. Replay Protection (`FrameValidation` Pipeline)

Every incoming encrypted frame on the receiver passes strictly through:

```text
screen (validate KID / epoch window / frame bounds)
  -> Token (extract/check SFrame header & replay token)
  -> decrypt (AEAD open via sframe::Receiver)
  -> record (commit counter into replay window only on AEAD success)
```

- Unauthenticated, truncated, wrong-epoch, or tampered frames **never** advance the replay window, preventing denial-of-service desynchronization by an active network or SFU attacker.
- Replayed valid frames with already-recorded counters are rejected after screening/token validation.

### 4. RTP Header Extension Policy (RFC 9626 Frame Marking + AV1 DD)

The SFU MUST route simulcast layers and issue PLI/FIR keyframe requests **without decoding media or touching SFrame payloads**:

1. **Final RFC 9626 Frame Marking (`urn:ietf:params:rtp-hdrext:framemarking`):**
   - Registered in `str0m` via `Extension::with_serializer` and parsed/re-serialized into `UserExtensionValues` in `crates/stentor/src/server/sfu.rs`.
   - Extracts cleartext `is_keyframe` (`I` bit), `temporal_id` (`TID`), `base_layer_sync` (`B`), `end_of_frame` (`E`), `discardable` (`D`), and `layer_id` (`LID`).
2. **Legacy draft-07 Frame Marking (`http://tools.ietf.org/html/draft-ietf-avtext-framemarking-07`):**
   - Also negotiated via `str0m`'s built-in `Extension::FrameMarking` for interoperability with older endpoints.
3. **AV1 Dependency Descriptor (DD):**
   - Passed through via `str0m::rtp::dependency_descriptor::{DependencyDescriptor, Serializer, URI}` so AV1/SVC clients can perform codec-agnostic selective forwarding over encrypted payloads.
4. **Audio Level (RFC 6464):**
   - Cleartext client-to-mixer audio level extension (`Extension::AudioLevel`) drives active-speaker detection and `last-N` video selection without inspecting Opus payloads.

### 5. Room Admission & Eviction Invariant

- Joining an SFU group call room (`GroupCallJoin`) requires verifying the authenticated account is currently a member of `group_id` in Stentor's group routing state (`MailboxStore::list_conversation_members`). Non-members receive `ERROR_CODE_FORBIDDEN`.
- On membership removal (`remove_conversation_member` / `POST /v1/groups/{group_id}/commit` with `removed_accounts`), the server evicts all active SFU peer sessions for that account immediately, broadcasts `MemberEvicted` and an updated `RoomRoster` to remaining peers, and drops all forwarding subscriptions for that peer's SSRCs.
- WebSocket disconnect also triggers immediate SFU peer cleanup.

### 6. Per-Platform Encoded-Frame Transform Matrix

| Platform | Hook / Mechanism | Status |
|---|---|---|
| Web (Chromium / Edge) | `RTCRtpScriptTransform` with fallback to `createEncodedStreams()` (WebRTC Insertable Streams) wired to `stentor-client-wasm` SFrame bindings | Phase 7 |
| Web (Firefox / Safari) | `RTCRtpScriptTransform` (verify in Phase 9 cross-browser QA) | Planned |
| Android (Kotlin) | WebRTC native `FrameEncryptorInterface` / `FrameDecryptorInterface` via `stentor-client-ffi` | Phase 9 |
| iOS (Swift) | WebRTC native `RTCFrameCryptor` / `FrameEncryptorInterface` via `stentor-client-ffi` | Phase 9 |
| Native Rust / Testkit / Bots | `stentor-crypto::sframe` directly over RTP payloads | Phase 7 |

## Consequences

- **SFrame is pure-Rust, zero-C:** `sframe = "=2.1.1"` (`default-features = false, features = ["rust-crypto"]`) compiles cleanly on Windows GNU, Linux musl, and `wasm32-unknown-unknown` with zero `ring`, `aws-lc-rs`, or OpenSSL dependencies.
- **Upstream `dimpl 0.9.0` caveat (verified via `cargo tree -e features`):** although `str0m = "=0.26.0"` is configured with `default-features = false, features = ["rust-crypto"]`, `str0m-rust-crypto 0.7.0` enables `dimpl/rcgen`, and `dimpl 0.9.0`'s `rcgen` feature transitively enables `dimpl/aws-lc-rs` (`prebuilt-nasm`). Runtime crypto in `str0m` stays configured on `rust-crypto`; revisit when `dimpl` decouples `rcgen` from `aws-lc-rs`.
- **Provable blind server:** the SFU only sees RTP headers (RFC 9626 / draft-07 Frame Marking, AV1 DD, RFC 6464 audio level, MID/RID, SSRC/seq) and opaque SFrame ciphertext.
- **No silent downgrade:** frames without a valid SFrame key/epoch/counter are dropped at the receiver, and evicted members lose both SFU access and cryptographic keys.
- **Explicit security caveat:** neither `sframe 2.1.1` nor `str0m 0.26.0` has undergone an independent audit as part of Stentor. Both are exact-pinned (`=`) and covered by unit/integration tests and planned fuzzing campaigns (Phase 12).

## Revisit Triggers

- Upstream `str0m` natively maps `Extension::FrameMarking` to `urn:ietf:params:rtp-hdrext:framemarking`, retiring our custom `Extension::with_serializer` wrapper.
- Phase 7/9 browser interop testing uncovers WebRTC Encoded Transform differences requiring a dedicated Worker transform wrapper.
- External audit or upstream security advisory affecting `sframe`, `str0m`, `dimpl`, or `str0m-rust-crypto`.
