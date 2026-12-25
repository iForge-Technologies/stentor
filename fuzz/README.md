# Stentor Fuzz Targets (`cargo-fuzz` / `libFuzzer`)

Four coverage-guided fuzz targets cover Stentor's untrusted wire, crypto-glue,
media, and outbound URL/SSRF parsing surfaces.

## Targets

| Target | Entry Point | Surfaces Covered |
| --- | --- | --- |
| `decode_envelope` | `fuzz_targets/decode_envelope.rs` | `stentor_proto::decode_envelope` (default + 64-byte caps), `SendRequest::decode`, `SealedSenderEnvelope::decode`, `validate_uuid_bytes` |
| `mls_decrypt_and_pad` | `fuzz_targets/mls_decrypt_and_pad.rs` | `pad_payload`/`unpad_payload`, `MlsClient::process_incoming`, `StreamDecryptor::{decrypt_chunk, decrypt_all}`, `plaintext_len_for_ciphertext`, `SendRequest::decode`, `SealedSenderEnvelope::decode` |
| `media_sframe_rtp` | `fuzz_targets/media_sframe_rtp.rs` | `Rfc9626FrameMarking::{parse, encode}`, `SframeSession::{decrypt_frame, decrypt_frame_with_metadata}`, `stun_fingerprint`, `verify_turn_credential`, `Str0mMediaEngine::{accept_offer, handle_datagram}` |
| `ssrf_urls` | `fuzz_targets/ssrf_urls.rs` | `parse_webhook_url`, `validate_webhook_url`, `is_forbidden_webhook_ip`, `parse_push_url`, `validate_registration_url`, redirect `Location` checks |

## Running on Linux (`nightly` + `cargo-fuzz`)

Install `cargo-fuzz` and a nightly toolchain:

```bash
rustup toolchain install nightly
cargo install cargo-fuzz
```

Create corpus directories (seed with valid samples where available) and run each target:

```bash
mkdir -p fuzz/corpus/{decode_envelope,mls_decrypt_and_pad,media_sframe_rtp,ssrf_urls}

# AddressSanitizer (default) — 10-minute smoke per target
cargo +nightly fuzz run decode_envelope fuzz/corpus/decode_envelope -- -max_total_time=600
cargo +nightly fuzz run mls_decrypt_and_pad fuzz/corpus/mls_decrypt_and_pad -- -max_total_time=600
cargo +nightly fuzz run media_sframe_rtp fuzz/corpus/media_sframe_rtp -- -max_total_time=600
cargo +nightly fuzz run ssrf_urls fuzz/corpus/ssrf_urls -- -max_total_time=600

# UndefinedBehaviorSanitizer pass (optional, slower)
cargo +nightly fuzz run -s undefined decode_envelope fuzz/corpus/decode_envelope -- -max_total_time=300
```

Minimize a corpus after a campaign or replay a crash artifact:

```bash
cargo +nightly fuzz cmin decode_envelope fuzz/corpus/decode_envelope
cargo +nightly fuzz run decode_envelope fuzz/artifacts/decode_envelope/<crash-file>
```

## Windows Host Alternative (Deterministic Corpus)

`libFuzzer` requires Linux/macOS with nightly LLVM instrumentation. On Windows
(and in offline CI), run the deterministic malformed-input regression suite:

```powershell
$env:RUSTUP_TOOLCHAIN="1.100.1-x86_64-pc-windows-gnu"
cargo test -p stentor-testkit --test fuzz_corpus_phase12
```

Every minimized crash input discovered by `cargo-fuzz` should be promoted into
a permanent regression case in `crates/stentor-testkit/tests/fuzz_corpus_phase12.rs`.
