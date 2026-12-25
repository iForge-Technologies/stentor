#![no_main]

use libfuzzer_sys::fuzz_target;
use prost::Message;
use stentor_proto::{
    DEFAULT_MAX_FRAME_BYTES, SealedSenderEnvelope, SendRequest, decode_envelope,
    validate_uuid_bytes,
};

fuzz_target!(|data: &[u8]| {
    // 1. Top-level wire envelope decoding with default and tight caps.
    let _ = decode_envelope(data, DEFAULT_MAX_FRAME_BYTES);
    let _ = decode_envelope(data, 64);

    // 2. Direct protobuf message decoding for SendRequest and SealedSenderEnvelope.
    let _ = SendRequest::decode(data);
    let _ = SealedSenderEnvelope::decode(data);

    // 3. UUID field length validation.
    let _ = validate_uuid_bytes("fuzz_id", data);
});
