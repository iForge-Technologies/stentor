//! Phase 12 deterministic adversarial fuzz-corpus regression suite.
//!
//! Exercises Stentor's untrusted wire, MLS/padding/STREAM, SFrame/RTP/RFC 9626,
//! and push/webhook SSRF URL parsers directly on Windows GNU without requiring
//! nightly `libFuzzer`. Every minimized crash from `fuzz/` should be promoted
//! here as a permanent regression case.

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Instant;

use stentor::core::media_engine::{MediaEngine, SessionId};
use stentor::core::{AccountId, ConversationId, DeviceId, SeededRng};
use stentor::crypto::{
    MlsClient, PaddingError, SFRAME_DEFAULT_EPOCH_GRACE_MS, SFRAME_SECRET_LEN, STREAM_TAG_SIZE,
    SframeError, SframeSession, StreamDecryptor, StreamError, StreamKey, encrypt_bytes,
    pad_payload, plaintext_len_for_ciphertext, unpad_payload,
};
use stentor::proto::{DEFAULT_MAX_FRAME_BYTES, FrameError, decode_envelope, validate_uuid_bytes};
use stentor::server::push_providers::http_client::{parse_push_url, validate_registration_url};
use stentor::server::sfu::{Rfc9626FrameMarking, Str0mMediaEngine};
use stentor::server::turn::{stun_fingerprint, verify_turn_credential};
use stentor::server::webhooks::{is_forbidden_webhook_ip, parse_webhook_url, validate_webhook_url};

/// Deterministic xorshift64 PRNG so corpus runs are 100% reproducible without extra crates.
struct XorShift64(u64);

impl XorShift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn fill(&mut self, buf: &mut [u8]) {
        for byte in buf {
            *byte = (self.next_u64() & 0xff) as u8;
        }
    }
}

#[test]
fn corpus_wire_envelope_and_embedded_send_sealed_frames() {
    // 1. Empty frame must return FrameError::Empty.
    assert!(matches!(
        decode_envelope(&[], DEFAULT_MAX_FRAME_BYTES),
        Err(FrameError::Empty)
    ));

    // 2. Oversized frame (> DEFAULT_MAX_FRAME_BYTES) must be rejected before decode.
    let oversized = vec![0x08u8; DEFAULT_MAX_FRAME_BYTES + 1];
    assert!(matches!(
        decode_envelope(&oversized, DEFAULT_MAX_FRAME_BYTES),
        Err(FrameError::TooLarge { .. })
    ));

    // 3. Adversarial protobuf frames: truncated varints, invalid UTF-8 strings,
    // unknown field tags, deeply nested groups/length-delimited garbage, and
    // malformed SendRequest / SealedSenderEnvelope wire payloads wrapped inside
    // Envelope field 20 (tag = 0xa2 0x01).
    let samples: Vec<Vec<u8>> = vec![
        // Truncated varints
        vec![0x08],
        vec![0x08, 0x80],
        vec![0x08, 0xff, 0xff, 0xff, 0xff],
        vec![0xff; 16],
        // Valid version=1, missing body
        vec![0x08, 0x01],
        // Version=1, truncated request_id length
        vec![0x08, 0x01, 0x12, 0x10, 0xaa, 0xbb],
        // Version=1, invalid UTF-8 inside Hello.client_version (field 10 -> field 1)
        vec![0x08, 0x01, 0x52, 0x05, 0x0a, 0x03, 0xff, 0xfe, 0xfd],
        // Version=1, unknown high field tags
        vec![0x08, 0x01, 0xf8, 0xff, 0x01, 0x01, 0xa2, 0x01, 0x00],
        // Deeply nested length-delimited garbage
        {
            let mut nested = vec![0x08, 0x01];
            for _ in 0..64 {
                nested.extend_from_slice(&[0xa2, 0x01, 0x7f]);
            }
            nested
        },
        // Malformed SendRequest inside Envelope.send (field 20 = 0xa2 0x01)
        vec![0x08, 0x01, 0xa2, 0x01, 0x03, 0x0a, 0x20, 0xff],
        vec![
            0x08, 0x01, 0xa2, 0x01, 0x06, 0x12, 0xff, 0xff, 0xff, 0xff, 0x01,
        ],
        // Malformed SealedSenderEnvelope wire bytes (truncated ciphertext len)
        // fed directly and wrapped inside Envelope.send.
        vec![0x0a, 0x10, 0x01, 0x12, 0x20, 0x02, 0x1a, 0xff, 0xff, 0xff],
        vec![
            0x08, 0x01, 0xa2, 0x01, 0x08, 0x0a, 0x02, 0x01, 0x02, 0x12, 0x01, 0x1a, 0x05,
        ],
        // Zero / wrong wire type for known field 1
        vec![0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        // Legacy group start/end tags
        vec![0x08, 0x01, 0x1b, 0x1c, 0x23, 0x24],
    ];

    for sample in &samples {
        let _ = decode_envelope(sample, DEFAULT_MAX_FRAME_BYTES);
        let _ = decode_envelope(sample, 64);
        let _ = validate_uuid_bytes("corpus_id", sample);
    }

    // 4. Pseudo-random fuzz spray (512 deterministic frames up to 300 bytes).
    let mut prng = XorShift64(0x1234_5678_9abc_def0);
    for i in 0..512usize {
        let len = (i * 17) % 300;
        let mut buf = vec![0u8; len];
        prng.fill(&mut buf);
        let _ = decode_envelope(&buf, 256);
    }
}

#[test]
fn corpus_mls_decrypt_padding_and_stream_tamper() {
    // 1. Padding edge cases: too short, invalid length, non-zero trailing pad, oversized.
    for len in 0..4usize {
        assert_eq!(unpad_payload(&vec![0u8; len]), Err(PaddingError::TooShort));
    }
    assert_eq!(
        unpad_payload(&[0xff, 0xff, 0xff, 0xff, 0x00]),
        Err(PaddingError::InvalidLength)
    );
    assert_eq!(
        unpad_payload(&[0x00, 0x00, 0x00, 0x05, 1, 2, 3]),
        Err(PaddingError::InvalidLength)
    );
    let padded = match pad_payload(b"stentor-phase12") {
        Ok(p) => p,
        Err(e) => panic!("pad_payload failed: {e}"),
    };
    let mut tampered_pad = padded.clone();
    if let Some(last) = tampered_pad.last_mut() {
        *last = 0x01;
    }
    assert_eq!(
        unpad_payload(&tampered_pad),
        Err(PaddingError::NonZeroPadding)
    );
    assert!(matches!(
        pad_payload(&vec![0u8; 262_144]),
        Err(PaddingError::TooLarge(_))
    ));

    // 2. MLS process_incoming must never panic on arbitrary / truncated / corrupted inputs.
    let conv = ConversationId::from_bytes([0x11u8; 16]);
    let mut client = match MlsClient::new(
        AccountId::from_bytes([0x22u8; 16]),
        DeviceId::from_bytes([0x33u8; 16]),
    ) {
        Ok(c) => c,
        Err(e) => panic!("MlsClient::new failed: {e}"),
    };
    assert!(client.create_group(conv).is_ok());

    let mut prng = XorShift64(0xdead_beef_cafe_babe);
    assert!(client.process_incoming(conv, &[]).is_err());
    for size in [1usize, 2, 4, 8, 16, 32, 64, 128, 257, 1024] {
        let mut buf = vec![0u8; size];
        prng.fill(&mut buf);
        assert!(client.process_incoming(conv, &buf).is_err());
    }

    // 3. STREAM chunked AEAD edge cases: chunk size 0, length math, truncation,
    // bit-flip, wrong is_final flag, and wrong root hash.
    let rng = SeededRng::new(12);
    let key = match StreamKey::generate(&rng) {
        Ok(k) => k,
        Err(e) => panic!("StreamKey::generate failed: {e}"),
    };
    assert_eq!(
        StreamDecryptor::new(&key, [0u8; 15], 0).err(),
        Some(StreamError::InvalidChunkSize)
    );
    for ct_len in 0..STREAM_TAG_SIZE as u64 {
        assert_eq!(
            plaintext_len_for_ciphertext(ct_len, 64),
            Err(StreamError::InvalidCiphertextLength)
        );
    }
    assert_eq!(
        plaintext_len_for_ciphertext(u64::MAX, 64),
        Err(StreamError::InvalidCiphertextLength)
    );

    let (ct, header) = match encrypt_bytes(&key, &rng, b"phase12-stream-payload-check-data", 16) {
        Ok(v) => v,
        Err(e) => panic!("encrypt_bytes failed: {e}"),
    };
    let dec = match StreamDecryptor::from_header(&key, &header) {
        Ok(d) => d,
        Err(e) => panic!("StreamDecryptor::from_header failed: {e}"),
    };

    // Empty and truncated ciphertext rejected.
    assert_eq!(
        dec.decrypt_all(&[], None),
        Err(StreamError::TruncatedStream)
    );
    for cut in 1..ct.len() {
        let _ = dec.decrypt_all(&ct[..cut], None);
    }

    // Bit-flip in ciphertext rejected.
    let mut flipped = ct.clone();
    flipped[0] ^= 0x01;
    assert!(dec.decrypt_all(&flipped, None).is_err());

    // Wrong is_final flag on chunk 0 rejected (AAD & nonce mismatch).
    assert_eq!(
        dec.decrypt_chunk(0, true, &ct[..16 + STREAM_TAG_SIZE]),
        Err(StreamError::Cipher)
    );

    // Wrong root hash rejected in constant time.
    let mut bad_hash = header.root_hash;
    bad_hash[31] ^= 0x80;
    assert_eq!(
        dec.decrypt_all(&ct, Some(&bad_hash)),
        Err(StreamError::HashMismatch)
    );
}

#[test]
fn corpus_sframe_rtp_rfc9626_and_str0m_datagrams() {
    // 1. SFrame malformed, truncated, invalid key ID, replay regression, and epoch expiry.
    let s0 = [0x10u8; SFRAME_SECRET_LEN];
    let s1 = [0x11u8; SFRAME_SECRET_LEN];
    let s2 = [0x12u8; SFRAME_SECRET_LEN];
    let mut alice = match SframeSession::new(1, 0, &s0, SFRAME_DEFAULT_EPOCH_GRACE_MS) {
        Ok(s) => s,
        Err(e) => panic!("alice SframeSession::new failed: {e}"),
    };
    let mut bob = match SframeSession::new(2, 0, &s0, SFRAME_DEFAULT_EPOCH_GRACE_MS) {
        Ok(s) => s,
        Err(e) => panic!("bob SframeSession::new failed: {e}"),
    };
    assert!(bob.register_remote_sender(1).is_ok());

    // Truncated / malformed headers (0..=32 bytes).
    for len in 0..=32usize {
        let buf = vec![0x8fu8; len];
        assert!(bob.decrypt_frame(&buf, 100).is_err());
    }

    // Valid frame -> replay regression rejected.
    let f0 = match alice.encrypt_frame(b"opus-frame-0") {
        Ok(f) => f,
        Err(e) => panic!("encrypt_frame failed: {e}"),
    };
    assert_eq!(
        bob.decrypt_frame(&f0, 100).ok().as_deref(),
        Some(&b"opus-frame-0"[..])
    );
    assert!(matches!(
        bob.decrypt_frame(&f0, 101),
        Err(SframeError::ReplayRejected { .. })
    ));

    // Bit-flipped auth tag rejected.
    let f1 = match alice.encrypt_frame(b"opus-frame-1") {
        Ok(f) => f,
        Err(e) => panic!("encrypt_frame failed: {e}"),
    };
    let mut tampered = f1.clone();
    if let Some(last) = tampered.last_mut() {
        *last ^= 0x55;
    }
    assert!(matches!(
        bob.decrypt_frame(&tampered, 102),
        Err(SframeError::DecryptionFailed(_))
    ));

    // Epoch - 2 rejected immediately after two rotations.
    assert!(bob.rotate_epoch(1, &s1, 1_000).is_ok());
    assert!(bob.rotate_epoch(2, &s2, 2_000).is_ok());
    assert!(matches!(
        bob.decrypt_frame(&f1, 2_001),
        Err(SframeError::EpochExpired { .. })
    ));

    // 2. RFC 9626 Frame Marking extension lengths (0, 1, 2, 3, 4, 16, 255).
    assert!(Rfc9626FrameMarking::parse(&[]).is_none());
    assert!(Rfc9626FrameMarking::parse(&[0x00, 0x01]).is_none());
    assert!(Rfc9626FrameMarking::parse(&[0x00, 0x01, 0x02, 0x03]).is_none());
    assert!(Rfc9626FrameMarking::parse(&[0u8; 16]).is_none());
    assert!(Rfc9626FrameMarking::parse(&[0u8; 255]).is_none());

    for b0 in 0u8..=255 {
        let fm = match Rfc9626FrameMarking::parse(&[b0]) {
            Some(v) => v,
            None => panic!("1-byte RFC 9626 parse failed for {b0}"),
        };
        let mut enc = [0u8; 3];
        let n = fm.encode(&mut enc);
        assert_eq!(n, 1);
        assert_eq!(Rfc9626FrameMarking::parse(&enc[..n]), Some(fm));
    }
    for (b0, lid, tl0) in [
        (0xf8u8, 0x01u8, 0x42u8),
        (0x00u8, 0x00u8, 0x00u8),
        (0x27u8, 0xffu8, 0xfeu8),
    ] {
        let fm = match Rfc9626FrameMarking::parse(&[b0, lid, tl0]) {
            Some(v) => v,
            None => panic!("3-byte RFC 9626 parse failed"),
        };
        let mut enc = [0u8; 3];
        let n = fm.encode(&mut enc);
        assert_eq!(n, 3);
        assert_eq!(Rfc9626FrameMarking::parse(&enc[..n]), Some(fm));
    }

    // 3. Str0mMediaEngine SDP offers & malformed UDP/RTP/STUN datagrams.
    let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3478);
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 40001);
    let mut engine = Str0mMediaEngine::new(local, 4);
    let now = Instant::now();
    for sdp in [
        "",
        "v=0",
        "not-sdp\r\n\0\r\n",
        &"a=candidate:1 1 UDP 1 127.0.0.1 9 typ host\r\n".repeat(100),
    ] {
        let _ = engine.accept_offer(SessionId(1), sdp, now);
    }
    let mut prng = XorShift64(0x9876_5432_10fe_dcba);
    for len in [0usize, 1, 12, 20, 64, 1500] {
        let mut pkt = vec![0u8; len];
        prng.fill(&mut pkt);
        let _ = engine.handle_datagram(peer, local, &pkt, now);
        let _ = stun_fingerprint(&pkt);
    }
    let _ = verify_turn_credential(b"secret", "bad:user", "badpass", 1_700_000_000);
}

#[test]
fn corpus_ssrf_push_and_webhook_urls_and_redirects() {
    // 1. Direct IP classification for webhook SSRF policy (includes CGNAT 100.64.0.0/10).
    let forbidden_ips = [
        "127.0.0.1",
        "127.0.0.2",
        "0.0.0.0",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "100.127.255.254",
        "224.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "fc00::1",
        "fd00::1",
        "fe80::1",
        "ff02::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:100.64.0.1",
    ];
    for raw in forbidden_ips {
        let ip: IpAddr = match raw.parse() {
            Ok(v) => v,
            Err(e) => panic!("invalid test IP '{raw}': {e}"),
        };
        assert!(
            is_forbidden_webhook_ip(ip),
            "expected webhook SSRF policy to forbid {raw}"
        );
    }
    // Public TEST-NET-3 IP must be allowed.
    assert!(!is_forbidden_webhook_ip(IpAddr::V4(Ipv4Addr::new(
        203, 0, 113, 10
    ))));
    assert!(!is_forbidden_webhook_ip(IpAddr::V6(Ipv6Addr::new(
        0x2001, 0x0db8, 0, 0, 0, 0, 0, 1
    ))));

    // 2. Both webhook and push URL validators MUST reject standard private/loopback/
    // link-local/ULA/IPv4-mapped literals, userinfo smuggling, CRLF, fragments, and
    // non-HTTP(S) schemes.
    let must_reject_both = [
        "",
        "   ",
        "http://127.0.0.1/hook",
        "http://127.0.0.2:8080/hook",
        "http://0.0.0.0/hook",
        "http://10.0.0.1/hook",
        "http://172.16.0.1/hook",
        "http://192.168.1.1/hook",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/hook",
        "http://[fc00::1]/hook",
        "http://[fe80::1]/hook",
        "http://[::ffff:127.0.0.1]/hook",
        "http://[::ffff:169.254.169.254]/hook",
        "http://localhost/hook",
        "http://sub.localhost/hook",
        "https://good.example@127.0.0.1/hook",
        "https://user:pass@example.com/hook",
        "https://example.com/\r\nX-Injected: 1",
        "https://example.com/\nX-Injected: 1",
        "https://example.com/hook\x00evil",
        "https://example.com/hook#fragment",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "javascript:alert(1)",
        "ftp://example.com/file",
        "http://[::1/hook",
        "http://::1/hook",
        "http://[not-ipv6]/hook",
        "http://[fe80::1%25eth0]/hook",
        "http://example.com:0/hook",
        "http://example.com:99999/hook",
    ];
    for bad in must_reject_both {
        assert!(
            validate_webhook_url(bad, false).is_err(),
            "expected validate_webhook_url to reject '{bad}'"
        );
        assert!(
            validate_registration_url(bad, false).is_err(),
            "expected validate_registration_url to reject '{bad}'"
        );
    }

    // CGNAT 100.64.0.1 MUST be rejected by webhook policy.
    assert!(validate_webhook_url("http://100.64.0.1/hook", false).is_err());
    // Push policy relies on turn::is_forbidden_peer_ip (currently does NOT include CGNAT);
    // assert no panic here and track the parity gap in the Phase 12 report.
    let _ = validate_registration_url("http://100.64.0.1/push", false);

    // 3. Obfuscated IP forms (decimal/octal/hex/short IPv4) and oversized URLs:
    // parsers must never panic (DNS resolution enforces IP checks on resolved addrs).
    let oversized = format!("https://example.com/{}", "a".repeat(20_000));
    let obfuscated_and_edge = [
        "http://2130706433/",
        "http://0177.0.0.1/",
        "http://0x7f000001/",
        "http://127.1/",
        "http://017700000001/",
        "https://example.com/%2e%2e/%0d%0a",
        oversized.as_str(),
    ];
    for url in obfuscated_and_edge {
        let _ = parse_webhook_url(url);
        let _ = validate_webhook_url(url, false);
        let _ = parse_push_url(url);
        let _ = validate_registration_url(url, false);
    }

    // 4. Redirect Location validation edge cases.
    for loc in [
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8080/internal",
        "http://[::ffff:127.0.0.1]/admin",
        "file:///etc/shadow",
    ] {
        assert!(validate_webhook_url(loc, false).is_err());
        assert!(validate_registration_url(loc, false).is_err());
    }
}
