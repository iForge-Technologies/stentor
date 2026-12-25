#![no_main]

use libfuzzer_sys::fuzz_target;
use prost::Message;
use stentor_core::{AccountId, ConversationId, DeviceId};
use stentor_crypto::{
    MlsClient, STREAM_KEY_SIZE, STREAM_NONCE_PREFIX_LEN, StreamDecryptor, StreamKey, pad_payload,
    plaintext_len_for_ciphertext, unpad_payload,
};
use stentor_proto::{SealedSenderEnvelope, SendRequest};

fuzz_target!(|data: &[u8]| {
    // 1. Padding decoder (and bounded round-trip) must never panic on arbitrary bytes.
    let _ = unpad_payload(data);
    if data.len() <= 4096 {
        if let Ok(padded) = pad_payload(data) {
            let roundtrip = unpad_payload(&padded);
            debug_assert_eq!(roundtrip.as_deref(), Ok(data));
        }
    }

    // 2. Protobuf inner message decoders must never panic on arbitrary bytes.
    let _ = SendRequest::decode(data);
    let _ = SealedSenderEnvelope::decode(data);

    // 3. STREAM chunked AEAD header/frame length & decryptor paths must never panic.
    let chunk_size = data
        .first()
        .map_or(64usize, |b| usize::from(*b).max(1) * 16);
    let _ = plaintext_len_for_ciphertext(data.len() as u64, chunk_size);
    if data.len() >= STREAM_NONCE_PREFIX_LEN + 2 {
        let mut nonce_prefix = [0u8; STREAM_NONCE_PREFIX_LEN];
        nonce_prefix.copy_from_slice(&data[..STREAM_NONCE_PREFIX_LEN]);
        let chunk_idx = u64::from(data[STREAM_NONCE_PREFIX_LEN]);
        let is_final = (data[STREAM_NONCE_PREFIX_LEN + 1] & 1) != 0;
        let payload = &data[STREAM_NONCE_PREFIX_LEN + 2..];
        let key = StreamKey::from_bytes([0x42u8; STREAM_KEY_SIZE]);
        if let Ok(dec) = StreamDecryptor::new(&key, nonce_prefix, chunk_size) {
            let _ = dec.decrypt_chunk(chunk_idx, is_final, payload);
            let _ = dec.decrypt_all(payload, None);
            let mut fake_hash = [0u8; 32];
            let copy_len = payload.len().min(32);
            fake_hash[..copy_len].copy_from_slice(&payload[..copy_len]);
            let _ = dec.decrypt_all(payload, Some(&fake_hash));
        }
    }

    // 4. MLS incoming message decrypt/decode path must never panic on arbitrary bytes.
    let conv = ConversationId::from_bytes([1u8; 16]);
    if let Ok(mut client) = MlsClient::new(
        AccountId::from_bytes([2u8; 16]),
        DeviceId::from_bytes([3u8; 16]),
    ) {
        if client.create_group(conv).is_ok() {
            let _ = client.process_incoming(conv, data);
        }
    }
});
