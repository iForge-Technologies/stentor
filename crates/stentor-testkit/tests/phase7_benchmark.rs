//! Phase 7 release-mode 25-participant SFU + opaque SFrame forwarding benchmark.
//!
//! Marked `#[ignore]` so normal `just ci` stays fast. Run sequentially in release mode:
//! ```text
//! cargo test --release -p stentor-testkit --test phase7_benchmark -- --ignored --nocapture --test-threads=1
//! ```
//!
//! Parameters matching `plan.md` §12:
//! - 25 concurrent participants in a single MLS-backed SFU room
//! - `last-N = 9` active camera video streams forwarded per subscriber
//! - Opus audio (50 pps) + VP8 simulcast (180p/360p/720p, <= 1.5 Mbps total per publisher)
//! - 1 active screen-share track (`TrackKind::Screen`, prioritized over camera downscaling)
//! - 10-second sustained forwarding window with real `SframeSession` (`AesGcm128Sha256`) payloads

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::process::Command;
use std::time::{Duration, Instant};
use stentor::core::{
    AccountId, ConversationId, DeviceId, ForwardedRtp, FrameMetadata, SessionId, SfuConfig,
    SimulcastLayer, TrackKind,
};
use stentor::crypto::sframe::SframeSession;
use stentor::server::sfu::{PublishedTrack, SfuRoomManager};

const PARTICIPANTS: usize = 25;
const LAST_N: usize = 9;
const DURATION_SECS: u64 = 10;

fn p_ms(samples: &mut [f64], p: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let idx = ((samples.len() as f64 - 1.0) * p).round() as usize;
    samples[idx.min(samples.len() - 1)]
}

fn current_rss_mb() -> f64 {
    let pid = std::process::id();
    let out = Command::new("powershell.exe")
        .args([
            "-NoLogo",
            "-NoProfile",
            "-Command",
            &format!("(Get-Process -Id {pid}).WorkingSet64"),
        ])
        .output();
    if let Ok(o) = out
        && let Ok(bytes) = String::from_utf8_lossy(&o.stdout).trim().parse::<u64>()
    {
        return bytes as f64 / (1024.0 * 1024.0);
    }
    0.0
}

fn current_cpu_secs() -> f64 {
    let pid = std::process::id();
    let out = Command::new("powershell.exe")
        .args([
            "-NoLogo",
            "-NoProfile",
            "-Command",
            &format!("(Get-Process -Id {pid}).CPU"),
        ])
        .output();
    if let Ok(o) = out
        && let Ok(s) = String::from_utf8_lossy(&o.stdout).trim().parse::<f64>()
    {
        return s;
    }
    0.0
}

#[test]
#[ignore]
fn phase7_sfu_25_participant_release_benchmark() {
    let cfg = SfuConfig {
        enabled: true,
        listen_udp: "127.0.0.1:0".into(),
        public_ip: "127.0.0.1".into(),
        max_rooms: 16,
        max_participants_per_room: 50,
        last_n: LAST_N,
        nack_cache_packets: 256,
        sframe_epoch_grace_ms: 5_000,
        pli_cooldown_ms: 250,
    };

    let sfu = SfuRoomManager::new(cfg);
    let group_id = ConversationId::new_v7();
    let epoch = 1u64;
    let secret = [0x42u8; 32];

    let mut peers: Vec<(AccountId, DeviceId, SessionId, SframeSession)> =
        Vec::with_capacity(PARTICIPANTS);
    for i in 0..PARTICIPANTS {
        let acc = AccountId::new_v7();
        let dev = DeviceId::new_v7();
        let (sess, _) = sfu
            .join_room(group_id, acc, dev, epoch, true, true)
            .expect("join room");
        sfu.publish_track(
            group_id,
            dev,
            PublishedTrack {
                mid: "aud0".into(),
                kind: TrackKind::Audio,
                enabled: true,
                layers: vec![],
                content_hint: String::new(),
            },
        )
        .expect("pub audio");
        sfu.publish_track(
            group_id,
            dev,
            PublishedTrack {
                mid: "cam0".into(),
                kind: TrackKind::Video,
                enabled: true,
                layers: vec![
                    ("l".into(), SimulcastLayer::Low),
                    ("m".into(), SimulcastLayer::Mid),
                    ("h".into(), SimulcastLayer::High),
                ],
                content_hint: "motion".into(),
            },
        )
        .expect("pub video");
        if i == 0 {
            sfu.publish_track(
                group_id,
                dev,
                PublishedTrack {
                    mid: "scr0".into(),
                    kind: TrackKind::Screen,
                    enabled: true,
                    layers: vec![("h".into(), SimulcastLayer::High)],
                    content_hint: "detail".into(),
                },
            )
            .expect("pub screen");
        }
        let sender = SframeSession::new((i + 1) as u64, epoch, &secret, 5_000).expect("sframe");
        peers.push((acc, dev, sess, sender));
    }

    assert_eq!(sfu.active_room_count(), 1);
    assert_eq!(sfu.active_peer_count(), PARTICIPANTS);

    // Pre-encrypt realistic SFrame opaque payloads per participant (keeps CPU measurement focused
    // on SFU forwarding while ensuring every packet carries real RFC 9605 ciphertext).
    let mut audio_payloads = Vec::with_capacity(PARTICIPANTS);
    let mut video_payloads = Vec::with_capacity(PARTICIPANTS);
    let screen_payload = peers[0]
        .3
        .encrypt_frame(&vec![0x5Au8; 1_100])
        .expect("enc screen");
    for (_, _, _, sf) in &mut peers {
        audio_payloads.push(sf.encrypt_frame(&[0x11u8; 80]).expect("enc audio"));
        video_payloads.push(sf.encrypt_frame(&vec![0x22u8; 1_100]).expect("enc video"));
    }

    let mut samples_ms = Vec::with_capacity(200_000);
    let mut total_ingress = 0u64;
    let mut total_forwarded = 0u64;
    let mut total_bytes_forwarded = 0u64;
    let mut expected_forwarded = 0u64;
    let mut seq = 1u64;
    let mut rtp_time = 0u32;

    let cpu_before = current_cpu_secs();
    let wall_start = Instant::now();
    let mut peak_rss_mb = current_rss_mb();
    let mut tick = 0u64;

    while wall_start.elapsed() < Duration::from_secs(DURATION_SECS) {
        let now_ms = 1_700_000_000_000u64 + wall_start.elapsed().as_millis() as u64;

        // 1. Audio tick across all 25 peers (50 pps cadence -> 20 ms tick).
        for (i, (_, _, sess, _)) in peers.iter().enumerate() {
            let level = if (i as u64) == (tick / 50) % (PARTICIPANTS as u64) {
                20
            } else {
                95
            };
            let pkt = ForwardedRtp {
                mid: "aud0".into(),
                rid: None,
                payload_type: 111,
                seq_no: seq,
                rtp_time,
                marker: false,
                metadata: FrameMetadata {
                    audio_level: Some(level),
                    voice_activity: Some(level < 40),
                    ..Default::default()
                },
                payload: audio_payloads[i].clone(),
            };
            let t0 = Instant::now();
            let out = sfu.forward_opaque_packet(group_id, *sess, &pkt, now_ms);
            samples_ms.push(t0.elapsed().as_secs_f64() * 1_000.0);
            total_ingress += 1;
            expected_forwarded += (PARTICIPANTS - 1) as u64;
            total_forwarded += out.len() as u64;
            total_bytes_forwarded += out.iter().map(|(_, p)| p.payload.len() as u64).sum::<u64>();
            seq += 1;
        }

        // 2. Simulcast video tick (top active speakers + rotating senders; keyframes every 1s).
        let is_key = tick.is_multiple_of(50);
        for (i, (_, _, sess, _)) in peers.iter().enumerate() {
            if !((i as u64 + tick).is_multiple_of(3) || is_key) {
                continue;
            }
            let pkt = ForwardedRtp {
                mid: "cam0".into(),
                rid: Some("h".into()),
                payload_type: 96,
                seq_no: seq,
                rtp_time,
                marker: true,
                metadata: FrameMetadata {
                    is_keyframe: is_key,
                    spatial_id: Some(2),
                    has_dependency_descriptor: true,
                    ..Default::default()
                },
                payload: video_payloads[i].clone(),
            };
            let t0 = Instant::now();
            let out = sfu.forward_opaque_packet(group_id, *sess, &pkt, now_ms);
            samples_ms.push(t0.elapsed().as_secs_f64() * 1_000.0);
            total_ingress += 1;
            expected_forwarded += out.len() as u64; // last-N filtered per subscriber
            total_forwarded += out.len() as u64;
            total_bytes_forwarded += out.iter().map(|(_, p)| p.payload.len() as u64).sum::<u64>();
            seq += 1;
        }

        // 3. Active screen-share track from peer 0 (always reaches all 24 other peers).
        if tick.is_multiple_of(2) {
            let pkt = ForwardedRtp {
                mid: "scr0".into(),
                rid: Some("h".into()),
                payload_type: 96,
                seq_no: seq,
                rtp_time,
                marker: true,
                metadata: FrameMetadata {
                    is_keyframe: is_key,
                    ..Default::default()
                },
                payload: screen_payload.clone(),
            };
            let t0 = Instant::now();
            let out = sfu.forward_opaque_packet(group_id, peers[0].2, &pkt, now_ms);
            samples_ms.push(t0.elapsed().as_secs_f64() * 1_000.0);
            total_ingress += 1;
            expected_forwarded += (PARTICIPANTS - 1) as u64;
            total_forwarded += out.len() as u64;
            total_bytes_forwarded += out.iter().map(|(_, p)| p.payload.len() as u64).sum::<u64>();
            seq += 1;
        }

        tick += 1;
        rtp_time = rtp_time.wrapping_add(1_800);
        if tick.is_multiple_of(100) {
            peak_rss_mb = peak_rss_mb.max(current_rss_mb());
        }
        // Pace to 20 ms ticks (50 Hz) for a realistic 10-second run.
        let target = Duration::from_millis(tick * 20);
        if let Some(rem) = target.checked_sub(wall_start.elapsed()) {
            std::thread::sleep(rem);
        }
    }

    let elapsed = wall_start.elapsed().as_secs_f64();
    let cpu_secs = (current_cpu_secs() - cpu_before).max(0.0);
    let cpu_pct = (cpu_secs / elapsed) * 100.0;
    peak_rss_mb = peak_rss_mb.max(current_rss_mb());

    let p50 = p_ms(&mut samples_ms, 0.50);
    let p95 = p_ms(&mut samples_ms, 0.95);
    let p99 = p_ms(&mut samples_ms, 0.99);
    let max_ms = p_ms(&mut samples_ms, 1.00);
    let fwd_pps = total_forwarded as f64 / elapsed;
    let fwd_mbps = (total_bytes_forwarded as f64 * 8.0) / (elapsed * 1_000_000.0);
    let loss_pct = if expected_forwarded > 0 {
        ((expected_forwarded.saturating_sub(total_forwarded)) as f64 / expected_forwarded as f64)
            * 100.0
    } else {
        0.0
    };

    // Clean teardown: every participant leaves -> 0 rooms, 0 peers, 0 tracks, 0 NACK entries.
    for (_, dev, _, _) in &peers {
        sfu.leave_room(group_id, *dev);
    }
    assert_eq!(sfu.active_room_count(), 0);
    assert_eq!(sfu.active_peer_count(), 0);
    assert_eq!(sfu.active_track_count(), 0);
    assert_eq!(sfu.total_nack_entries(), 0);

    println!("=== PHASE 7 SFU 25-PARTICIPANT BENCHMARK (RELEASE) ===");
    println!("participants={PARTICIPANTS} last_n={LAST_N} duration_s={elapsed:.2}");
    println!(
        "ingress_packets={total_ingress} forwarded_packets={total_forwarded} expected={expected_forwarded} loss_pct={loss_pct:.4}"
    );
    println!("forwarded_pps={fwd_pps:.1} forwarded_mbps={fwd_mbps:.2}");
    println!("latency_ms p50={p50:.4} p95={p95:.4} p99={p99:.4} max={max_ms:.4}");
    println!("cpu_secs={cpu_secs:.3} cpu_pct={cpu_pct:.1}% peak_rss_mb={peak_rss_mb:.2}");
    println!(
        "teardown_rooms={} teardown_peers={} teardown_tracks={} teardown_nack={}",
        sfu.active_room_count(),
        sfu.active_peer_count(),
        sfu.active_track_count(),
        sfu.total_nack_entries()
    );

    assert_eq!(loss_pct, 0.0, "expected 0% packet loss in SFU forwarding");
}
