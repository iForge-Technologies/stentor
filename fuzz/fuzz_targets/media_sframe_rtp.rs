#![no_main]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Instant;

use libfuzzer_sys::fuzz_target;
use stentor::server::sfu::{Rfc9626FrameMarking, Str0mMediaEngine};
use stentor::server::turn::{stun_fingerprint, verify_turn_credential};
use stentor_core::media_engine::{MediaEngine, SessionId};
use stentor_crypto::{SFRAME_DEFAULT_EPOCH_GRACE_MS, SFRAME_SECRET_LEN, SframeSession};

fuzz_target!(|data: &[u8]| {
    // 1. RFC 9626 Video Frame Marking extension parsing & encode round-trip.
    if let Some(fm) = Rfc9626FrameMarking::parse(data) {
        let mut out = [0u8; 3];
        let written = fm.encode(&mut out);
        debug_assert!(written == 1 || written == 3);
        let reparsed = Rfc9626FrameMarking::parse(&out[..written]);
        debug_assert_eq!(reparsed, Some(fm));
    }

    // 2. SFrame header parsing, key ID dispatch, replay screening, and AEAD decrypt.
    let secret = [0x33u8; SFRAME_SECRET_LEN];
    if let Ok(mut session) = SframeSession::new(2, 0, &secret, SFRAME_DEFAULT_EPOCH_GRACE_MS) {
        let _ = session.register_remote_sender(1);
        let now_ms = data
            .first()
            .map_or(100u64, |b| u64::from(*b).saturating_mul(100));
        let _ = session.decrypt_frame(data, now_ms);
        if let Some((meta, ct)) = data.split_at_checked(data.len().min(8)) {
            let _ = session.decrypt_frame_with_metadata(ct, meta, now_ms);
        }
    }

    // 3. STUN fingerprint helper & credential verifier must never panic.
    let _ = stun_fingerprint(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = verify_turn_credential(b"fuzz-secret", text, text, 1_700_000_000);
    }

    // 4. Sans-I/O str0m SFU engine: SDP offer parsing & ICE/STUN/DTLS/RTP datagrams.
    let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3478);
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40000);
    let mut engine = Str0mMediaEngine::new(local, 4);
    let now = Instant::now();
    let _ = engine.handle_datagram(peer, local, data, now);
    if data.len() <= 8192 {
        if let Ok(sdp) = std::str::from_utf8(data) {
            let _ = engine.accept_offer(SessionId(1), sdp, now);
        }
    }
});
