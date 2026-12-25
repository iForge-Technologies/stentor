//! Single-node WebRTC SFU built on `str0m` (sans-I/O) with opaque SFrame forwarding.
//!
//! **Blind server invariant (ADR-0005, ADR-0015):** this module never decodes
//! media payloads, never holds SFrame keys, and never logs SDP, ICE candidates,
//! join tokens, or media bytes. All selective forwarding decisions (simulcast
//! switching, PLI/FIR generation, active speaker detection, `last-N` camera
//! capping, and screen-share prioritization) rely solely on cleartext RTP
//! header extensions (RFC 9626 Frame Marking, legacy draft-07 Frame Marking,
//! AV1 Dependency Descriptor, and RFC 6464 Audio Level).

use bytes::Bytes;
use dashmap::DashMap;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use stentor_core::{
    AccountId, ConversationId, DeviceId, Redacted,
    config::SfuConfig,
    media_engine::{
        ForwardedRtp, FrameMetadata, MediaEngine, MediaEngineError, MediaEvent, SessionId,
        SimulcastLayer, TrackKind,
    },
};
use stentor_proto::{self as proto, encode_envelope, envelope, make_envelope, validate_uuid_bytes};
use stentor_storage::Storage;
use str0m::bwe::{Bitrate, BweKind};
use str0m::change::SdpOffer;
use str0m::media::{KeyframeRequestKind, Mid, Pt, Rid};
use str0m::net::{Protocol, Receive};
use str0m::rtp::{
    Extension, ExtensionMap, ExtensionSerializer, ExtensionValues, RtpWrite, SeqNo, Ssrc,
    dependency_descriptor::{DependencyDescriptor, Serializer as DdSerializer, URI as AV1_DD_URI},
};
use str0m::{Candidate, Event, IceConnectionState, Input, Output, Rtc, RtcConfig};
use thiserror::Error;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::server::{AppState, ServerError};

/// Final RFC 9626 Video Frame Marking RTP header extension URI.
pub const RFC9626_FRAME_MARKING_URI: &str = "urn:ietf:params:rtp-hdrext:framemarking";

/// Legacy draft-07 Video Frame Marking RTP header extension URI (`str0m::Extension::FrameMarking`).
pub const LEGACY_FRAME_MARKING_URI: &str =
    "http://tools.ietf.org/html/draft-ietf-avtext-framemarking-07";

/// AV1 Dependency Descriptor RTP header extension URI.
pub const AV1_DEPENDENCY_DESCRIPTOR_URI: &str = AV1_DD_URI;

/// Extension ID reserved for legacy draft-07 Frame Marking (within RFC 8285 one-byte range 1..=14).
const EXT_ID_LEGACY_FRAME_MARKING: u8 = 5;
/// Extension ID reserved for final RFC 9626 Frame Marking (within RFC 8285 one-byte range 1..=14).
const EXT_ID_RFC9626_FRAME_MARKING: u8 = 6;
/// Extension ID reserved for AV1 Dependency Descriptor (within RFC 8285 one-byte range 1..=14).
const EXT_ID_AV1_DD: u8 = 7;

/// Maximum UDP datagram buffer size for the SFU media socket.
const SFU_UDP_BUFFER_BYTES: usize = 2_048;

/// Default initial bitrate hint passed to `str0m`'s BWE estimator.
const DEFAULT_INITIAL_BWE_KBPS: u64 = 1_000;

/// RFC 9626 §3.1 Video Frame Marking RTP header extension value.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Rfc9626FrameMarking {
    /// `S` bit: start of frame.
    pub start_of_frame: bool,
    /// `E` bit: end of frame.
    pub end_of_frame: bool,
    /// `I` bit: independent frame (keyframe / intra-coded).
    pub independent: bool,
    /// `D` bit: discardable frame (safe to drop without breaking subsequent decode).
    pub discardable: bool,
    /// `B` bit: base layer sync (present in 3-byte scalable form).
    pub base_layer_sync: bool,
    /// `TID` (0..=7): temporal layer ID (present in 3-byte scalable form).
    pub temporal_id: u8,
    /// `LID`: spatial / quality layer ID (present in 3-byte scalable form).
    pub layer_id: Option<u8>,
    /// `TL0PICIDX`: temporal layer 0 picture index (present in 3-byte scalable form).
    pub tl0_pic_idx: Option<u8>,
}

impl Rfc9626FrameMarking {
    /// Returns `true` if this value uses the 3-byte scalable RFC 9626 layout.
    #[must_use]
    pub fn is_scalable(&self) -> bool {
        self.base_layer_sync
            || self.temporal_id != 0
            || self.layer_id.is_some()
            || self.tl0_pic_idx.is_some()
    }

    /// Parse an RFC 9626 Frame Marking payload (1-byte non-scalable or 3-byte scalable).
    ///
    /// Returns `None` for empty or malformed lengths (`buf.len() != 1 && buf.len() != 3`).
    #[must_use]
    pub fn parse(buf: &[u8]) -> Option<Self> {
        match buf.len() {
            1 => {
                let b0 = buf[0];
                Some(Self {
                    start_of_frame: (b0 & 0x80) != 0,
                    end_of_frame: (b0 & 0x40) != 0,
                    independent: (b0 & 0x20) != 0,
                    discardable: (b0 & 0x10) != 0,
                    base_layer_sync: false,
                    temporal_id: 0,
                    layer_id: None,
                    tl0_pic_idx: None,
                })
            }
            3 => {
                let b0 = buf[0];
                Some(Self {
                    start_of_frame: (b0 & 0x80) != 0,
                    end_of_frame: (b0 & 0x40) != 0,
                    independent: (b0 & 0x20) != 0,
                    discardable: (b0 & 0x10) != 0,
                    base_layer_sync: (b0 & 0x08) != 0,
                    temporal_id: b0 & 0x07,
                    layer_id: Some(buf[1]),
                    tl0_pic_idx: Some(buf[2]),
                })
            }
            _ => None,
        }
    }

    /// Serialize this RFC 9626 Frame Marking value into `buf`.
    ///
    /// Returns the number of bytes written (1 or 3), or `0` if `buf` is too small.
    #[must_use]
    pub fn encode(&self, buf: &mut [u8]) -> usize {
        let mut b0 = 0u8;
        if self.start_of_frame {
            b0 |= 0x80;
        }
        if self.end_of_frame {
            b0 |= 0x40;
        }
        if self.independent {
            b0 |= 0x20;
        }
        if self.discardable {
            b0 |= 0x10;
        }
        if self.is_scalable() {
            if buf.len() < 3 {
                return 0;
            }
            if self.base_layer_sync {
                b0 |= 0x08;
            }
            b0 |= self.temporal_id & 0x07;
            buf[0] = b0;
            buf[1] = self.layer_id.unwrap_or(0);
            buf[2] = self.tl0_pic_idx.unwrap_or(0);
            3
        } else {
            if buf.is_empty() {
                return 0;
            }
            buf[0] = b0;
            1
        }
    }
}

/// Custom `str0m` RTP header extension serializer for final RFC 9626 Frame Marking.
#[derive(Clone, Copy, Debug, Default)]
pub struct Rfc9626FrameMarkingSerializer;

impl ExtensionSerializer for Rfc9626FrameMarkingSerializer {
    fn write_to(&self, buf: &mut [u8], ev: &ExtensionValues) -> usize {
        let Some(fm) = ev.user_values.get::<Rfc9626FrameMarking>() else {
            return 0;
        };
        fm.encode(buf)
    }

    fn parse_value(&self, buf: &[u8], ev: &mut ExtensionValues) -> bool {
        let Some(fm) = Rfc9626FrameMarking::parse(buf) else {
            return false;
        };
        ev.user_values.set(fm);
        true
    }

    fn is_video(&self) -> bool {
        true
    }

    fn is_audio(&self) -> bool {
        false
    }
}

/// Build the SFU `ExtensionMap` with RFC 6464 Audio Level, legacy draft-07 Frame Marking,
/// final RFC 9626 Frame Marking, and AV1 Dependency Descriptor registered.
#[must_use]
pub fn build_sfu_extension_map() -> ExtensionMap {
    let mut map = ExtensionMap::standard();
    map.set(EXT_ID_LEGACY_FRAME_MARKING, Extension::FrameMarking);
    map.set(
        EXT_ID_RFC9626_FRAME_MARKING,
        Extension::with_serializer(RFC9626_FRAME_MARKING_URI, Rfc9626FrameMarkingSerializer),
    );
    map.set(
        EXT_ID_AV1_DD,
        Extension::with_serializer(AV1_DD_URI, DdSerializer),
    );
    map
}

/// Build a `str0m::RtcConfig` configured for opaque RTP forwarding and SFU header extensions.
#[must_use]
pub fn build_sfu_rtc_config(ice_lite: bool) -> RtcConfig {
    RtcConfig::new()
        .set_rtp_mode(true)
        .set_ice_lite(ice_lite)
        .set_extension_map(build_sfu_extension_map())
        .enable_bwe(Some(Bitrate::kbps(DEFAULT_INITIAL_BWE_KBPS)))
        .set_bwe_smoothing(false)
}

/// Extract cleartext [`FrameMetadata`] from RTP header extensions without decoding media.
#[must_use]
pub fn extract_frame_metadata(ev: &ExtensionValues) -> FrameMetadata {
    let mut meta = FrameMetadata::default();

    if let Some(fm) = ev.user_values.get::<Rfc9626FrameMarking>() {
        meta.is_keyframe = fm.independent;
        meta.temporal_id = fm.is_scalable().then_some(fm.temporal_id);
        meta.spatial_id = fm.layer_id;
        meta.end_of_frame = fm.end_of_frame;
        meta.discardable = fm.discardable;
        meta.base_layer_sync = fm.base_layer_sync;
    } else if let Some(raw_fm) = ev.frame_mark {
        let bytes = raw_fm.to_be_bytes();
        let b0 = bytes[0];
        meta.end_of_frame = (b0 & 0x40) != 0;
        meta.is_keyframe = (b0 & 0x20) != 0;
        meta.discardable = (b0 & 0x10) != 0;
        meta.base_layer_sync = (b0 & 0x08) != 0;
        meta.temporal_id = Some(b0 & 0x07);
        meta.spatial_id = Some(bytes[1]);
    }

    if let Some(dd) = ev.user_values.get::<DependencyDescriptor>() {
        meta.has_dependency_descriptor = true;
        if let Ok(parsed) = dd.parse(None)
            && let Some(structure) = &parsed.attached_structure
        {
            meta.is_keyframe = true;
            if let Some(template) = structure.template(parsed.template_id) {
                if meta.spatial_id.is_none() {
                    meta.spatial_id = Some(template.spatial_layer_id);
                }
                if meta.temporal_id.is_none() {
                    meta.temporal_id = Some(template.temporal_layer_id);
                }
            }
        }
        if !meta.end_of_frame && dd.is_last_packet() {
            meta.end_of_frame = true;
        }
    }

    // str0m stores RFC 6464 audio level as negative dBov (0 = max, -127 = silence).
    meta.audio_level = ev.audio_level.map(|lvl| lvl.unsigned_abs().min(127));
    meta.voice_activity = ev.voice_activity;

    meta
}

fn build_extension_values_from_metadata(packet: &ForwardedRtp) -> ExtensionValues {
    let mut ev = ExtensionValues::default();
    if !packet.mid.is_empty() {
        ev.mid = Some(Mid::from(packet.mid.as_str()));
    }
    if let Some(rid) = &packet.rid {
        ev.rid = Some(Rid::from(rid.as_str()));
    }
    if let Some(level) = packet.metadata.audio_level {
        let clamped = i8::try_from(level.min(127)).unwrap_or(127);
        ev.audio_level = Some(-clamped);
        ev.voice_activity = Some(packet.metadata.voice_activity.unwrap_or(level < 100));
    }
    let meta = packet.metadata;
    if meta.is_keyframe
        || meta.temporal_id.is_some()
        || meta.spatial_id.is_some()
        || meta.end_of_frame
        || meta.discardable
        || meta.base_layer_sync
    {
        let fm = Rfc9626FrameMarking {
            start_of_frame: meta.is_keyframe,
            end_of_frame: meta.end_of_frame,
            independent: meta.is_keyframe,
            discardable: meta.discardable,
            base_layer_sync: meta.base_layer_sync,
            temporal_id: meta.temporal_id.unwrap_or(0),
            layer_id: meta.spatial_id,
            tl0_pic_idx: meta.spatial_id.map(|_| 0),
        };
        ev.user_values.set(fm);
        let mut legacy = [0u8; 4];
        let mut b0 = 0u8;
        if fm.start_of_frame {
            b0 |= 0x80;
        }
        if fm.end_of_frame {
            b0 |= 0x40;
        }
        if fm.independent {
            b0 |= 0x20;
        }
        if fm.discardable {
            b0 |= 0x10;
        }
        if fm.base_layer_sync {
            b0 |= 0x08;
        }
        b0 |= fm.temporal_id & 0x07;
        legacy[0] = b0;
        legacy[1] = fm.layer_id.unwrap_or(0);
        ev.frame_mark = Some(u32::from_be_bytes(legacy));
    }
    ev
}

struct PeerSession {
    rtc: Rtc,
    mids: HashSet<Mid>,
    tx_ssrcs: HashMap<(Mid, Option<Rid>), Ssrc>,
    rx_ssrc_to_midrid: HashMap<Ssrc, (Mid, Option<Rid>)>,
}

impl PeerSession {
    fn new(rtc: Rtc) -> Self {
        Self {
            rtc,
            mids: HashSet::new(),
            tx_ssrcs: HashMap::new(),
            rx_ssrc_to_midrid: HashMap::new(),
        }
    }
}

/// Sans-I/O `str0m`-backed [`MediaEngine`] forwarding opaque RTP packets without decoding.
pub struct Str0mMediaEngine {
    sessions: HashMap<SessionId, PeerSession>,
    addr_to_session: HashMap<SocketAddr, SessionId>,
    events: VecDeque<MediaEvent>,
    local_addr: SocketAddr,
    max_sessions: usize,
    ice_lite: bool,
    last_timeout: Option<Instant>,
}

impl Str0mMediaEngine {
    /// Create a new `str0m` media engine advertising `local_addr` as its host ICE candidate.
    #[must_use]
    pub fn new(local_addr: SocketAddr, max_sessions: usize) -> Self {
        Self {
            sessions: HashMap::new(),
            addr_to_session: HashMap::new(),
            events: VecDeque::new(),
            local_addr,
            max_sessions: max_sessions.max(1),
            ice_lite: true,
            last_timeout: None,
        }
    }

    /// Enable or disable ICE-Lite mode for newly created peer sessions.
    pub fn set_ice_lite(&mut self, ice_lite: bool) {
        self.ice_lite = ice_lite;
    }

    /// Number of currently open WebRTC peer sessions.
    #[must_use]
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Returns `true` if `session` is currently tracked and alive.
    #[must_use]
    pub fn is_session_open(&self, session: SessionId) -> bool {
        self.sessions
            .get(&session)
            .is_some_and(|p| p.rtc.is_alive())
    }

    /// Return the negotiated RTP header extensions `(id, uri)` across a session's media lines.
    #[must_use]
    pub fn negotiated_extensions(&self, session: SessionId) -> Option<Vec<(u8, String)>> {
        let peer = self.sessions.get(&session)?;
        let mut by_id: HashMap<u8, String> = HashMap::new();
        for mid in &peer.mids {
            if let Some(media) = peer.rtc.media(*mid) {
                for (id, ext) in media.remote_extmap().iter() {
                    by_id.entry(id).or_insert_with(|| ext.as_uri().to_string());
                }
            }
        }
        let mut out: Vec<(u8, String)> = by_id.into_iter().collect();
        out.sort_by_key(|(id, _)| *id);
        Some(out)
    }

    fn drain_session(
        session_id: SessionId,
        peer: &mut PeerSession,
        events: &mut VecDeque<MediaEvent>,
        next_timeout: &mut Option<Instant>,
    ) {
        loop {
            match peer.rtc.poll_output() {
                Ok(Output::Timeout(t)) => {
                    *next_timeout = Some(match *next_timeout {
                        Some(prev) => prev.min(t),
                        None => t,
                    });
                    break;
                }
                Ok(Output::Transmit(tx)) => {
                    events.push_back(MediaEvent::Transmit {
                        to: tx.destination,
                        from: tx.source,
                        bytes: tx.contents.to_vec(),
                    });
                }
                Ok(Output::Event(Event::Connected)) => {
                    events.push_back(MediaEvent::IceConnected {
                        session: session_id,
                    });
                }
                Ok(Output::Event(Event::IceConnectionStateChange(
                    IceConnectionState::Disconnected,
                )))
                | Ok(Output::Event(Event::Closed)) => {
                    events.push_back(MediaEvent::IceDisconnected {
                        session: session_id,
                    });
                }
                Ok(Output::Event(Event::MediaAdded(added))) => {
                    peer.mids.insert(added.mid);
                }
                Ok(Output::Event(Event::RtpPacket(pkt))) => {
                    let ssrc = pkt.header.ssrc;
                    let mid = pkt
                        .header
                        .ext_vals
                        .mid
                        .or_else(|| peer.rx_ssrc_to_midrid.get(&ssrc).map(|(m, _)| *m))
                        .unwrap_or_else(|| Mid::from(""));
                    let rid = pkt
                        .header
                        .ext_vals
                        .rid
                        .or_else(|| peer.rx_ssrc_to_midrid.get(&ssrc).and_then(|(_, r)| *r));
                    if !mid.is_empty() {
                        peer.mids.insert(mid);
                        peer.rx_ssrc_to_midrid.insert(ssrc, (mid, rid));
                    }
                    let mid_str = mid.to_string();
                    let rid_str = rid.map(|r| r.to_string());
                    let seq_no = *pkt.seq_no;
                    let metadata = extract_frame_metadata(&pkt.header.ext_vals);
                    events.push_back(MediaEvent::MediaIn {
                        session: session_id,
                        packet: ForwardedRtp {
                            mid: mid_str,
                            rid: rid_str,
                            payload_type: *pkt.header.payload_type,
                            seq_no,
                            rtp_time: pkt.header.timestamp,
                            marker: pkt.header.marker,
                            metadata,
                            payload: pkt.payload.to_vec(),
                        },
                    });
                }
                Ok(Output::Event(Event::KeyframeRequest(req))) => {
                    events.push_back(MediaEvent::KeyframeRequest {
                        session: session_id,
                        mid: req.mid.to_string(),
                        rid: req.rid.map(|r| r.to_string()),
                    });
                }
                Ok(Output::Event(Event::EgressBitrateEstimate(bwe))) => {
                    let bps = match bwe {
                        BweKind::Twcc { estimate, .. } | BweKind::Remb { estimate, .. } => {
                            estimate.as_u64()
                        }
                        _ => continue,
                    };
                    events.push_back(MediaEvent::BandwidthEstimate {
                        session: session_id,
                        bps,
                    });
                }
                Ok(Output::Event(_)) => {}
                Err(err) => {
                    warn!(error = %err, "str0m poll_output error; disconnecting session");
                    peer.rtc.disconnect();
                    events.push_back(MediaEvent::IceDisconnected {
                        session: session_id,
                    });
                    break;
                }
            }
        }
    }

    fn emit_timeout(&mut self, timeout: Option<Instant>) {
        if let Some(t) = timeout
            && self.last_timeout != Some(t)
        {
            self.last_timeout = Some(t);
            self.events.push_back(MediaEvent::Timeout(t));
        }
    }

    fn candidate_addr(&self) -> SocketAddr {
        if self.local_addr.ip().is_unspecified() {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), self.local_addr.port())
        } else {
            self.local_addr
        }
    }
}

impl MediaEngine for Str0mMediaEngine {
    fn accept_offer(
        &mut self,
        session: SessionId,
        sdp_offer: &str,
        now: Instant,
    ) -> Result<String, MediaEngineError> {
        let is_new = !self.sessions.contains_key(&session);
        if is_new && self.sessions.len() >= self.max_sessions {
            return Err(MediaEngineError::CapacityExceeded(format!(
                "max media sessions ({}) reached",
                self.max_sessions
            )));
        }

        let offer = SdpOffer::from_sdp_string(sdp_offer)
            .map_err(|e| MediaEngineError::Sdp(e.to_string()))?;

        if is_new {
            let mut rtc = build_sfu_rtc_config(self.ice_lite).build(now);
            let cand_addr = self.candidate_addr();
            if let Ok(candidate) = Candidate::host(cand_addr, "udp") {
                rtc.add_local_candidate(candidate);
            }
            self.sessions.insert(session, PeerSession::new(rtc));
        }

        let Some(peer) = self.sessions.get_mut(&session) else {
            return Err(MediaEngineError::UnknownSession(session));
        };

        let answer = peer.rtc.sdp_api().accept_offer(offer).map_err(|e| {
            if is_new {
                peer.rtc.disconnect();
            }
            MediaEngineError::Sdp(e.to_string())
        });

        let answer = match answer {
            Ok(a) => a,
            Err(err) => {
                if is_new {
                    self.sessions.remove(&session);
                }
                return Err(err);
            }
        };

        let answer_sdp = answer.to_sdp_string();
        for line in answer_sdp.lines() {
            if let Some(mid_str) = line.strip_prefix("a=mid:") {
                let trimmed = mid_str.trim();
                if !trimmed.is_empty() {
                    peer.mids.insert(Mid::from(trimmed));
                }
            }
        }

        let mut next_timeout = None;
        Self::drain_session(session, peer, &mut self.events, &mut next_timeout);
        self.emit_timeout(next_timeout);

        Ok(answer_sdp)
    }

    fn handle_datagram(
        &mut self,
        from: SocketAddr,
        to: SocketAddr,
        bytes: &[u8],
        now: Instant,
    ) -> Result<(), MediaEngineError> {
        let receive = Receive::new(Protocol::Udp, from, to, bytes)
            .map_err(|e| MediaEngineError::InvalidDatagram(e.to_string()))?;
        let input = Input::Receive(now, receive);

        let target_session = if let Some(id) = self.addr_to_session.get(&from).copied() {
            if self.sessions.contains_key(&id) {
                Some(id)
            } else {
                self.addr_to_session.remove(&from);
                None
            }
        } else {
            None
        };

        let resolved = match target_session {
            Some(id) => Some(id),
            None => self
                .sessions
                .iter()
                .find(|(_, peer)| peer.rtc.accepts(&input))
                .map(|(id, _)| *id),
        };

        let Some(session_id) = resolved else {
            return Err(MediaEngineError::InvalidDatagram(
                "no active media session accepted datagram".into(),
            ));
        };

        self.addr_to_session.insert(from, session_id);
        let Some(peer) = self.sessions.get_mut(&session_id) else {
            return Err(MediaEngineError::UnknownSession(session_id));
        };

        peer.rtc
            .handle_input(input)
            .map_err(|e| MediaEngineError::Internal(e.to_string()))?;

        let mut next_timeout = None;
        Self::drain_session(session_id, peer, &mut self.events, &mut next_timeout);
        self.emit_timeout(next_timeout);
        Ok(())
    }

    fn handle_timeout(&mut self, now: Instant) -> Result<(), MediaEngineError> {
        let mut next_timeout = None;
        let ids: Vec<SessionId> = self.sessions.keys().copied().collect();
        for id in ids {
            let Some(peer) = self.sessions.get_mut(&id) else {
                continue;
            };
            if !peer.rtc.is_alive() {
                continue;
            }
            if let Err(err) = peer.rtc.handle_input(Input::Timeout(now)) {
                warn!(error = %err, "str0m timeout error; closing session");
                peer.rtc.disconnect();
                self.events
                    .push_back(MediaEvent::IceDisconnected { session: id });
                continue;
            }
            Self::drain_session(id, peer, &mut self.events, &mut next_timeout);
        }
        self.emit_timeout(next_timeout);
        Ok(())
    }

    fn forward_rtp(
        &mut self,
        target: SessionId,
        packet: &ForwardedRtp,
        now: Instant,
    ) -> Result<(), MediaEngineError> {
        let Some(peer) = self.sessions.get_mut(&target) else {
            return Err(MediaEngineError::UnknownSession(target));
        };

        let mid = Mid::from(packet.mid.as_str());
        let rid = packet.rid.as_deref().map(Rid::from);

        if peer.rtc.media(mid).is_none() {
            return Err(MediaEngineError::TrackUnavailable(format!(
                "mid '{}' not negotiated on target session",
                packet.mid
            )));
        }

        let key = (mid, rid);
        let ssrc = match peer.tx_ssrcs.get(&key).copied() {
            Some(s) => s,
            None => {
                let ssrc = peer.rtc.direct_api().new_ssrc();
                peer.rtc
                    .direct_api()
                    .declare_stream_tx(ssrc, None, mid, rid);
                peer.tx_ssrcs.insert(key, ssrc);
                ssrc
            }
        };

        let ext_vals = build_extension_values_from_metadata(packet);

        let pt = Pt::from(packet.payload_type);
        let seq_no = SeqNo::from(packet.seq_no);
        let write = RtpWrite::new(
            pt,
            seq_no,
            packet.rtp_time,
            now,
            Arc::<[u8]>::from(packet.payload.as_slice()),
        )
        .marker(packet.marker)
        .ext_vals(ext_vals)
        .nackable(true);

        if let Some(stream_tx) = peer.rtc.direct_api().stream_tx(&ssrc) {
            stream_tx.write_rtp(write);
        } else {
            return Err(MediaEngineError::TrackUnavailable(format!(
                "tx stream missing for mid '{}'",
                packet.mid
            )));
        }

        let mut next_timeout = None;
        Self::drain_session(target, peer, &mut self.events, &mut next_timeout);
        self.emit_timeout(next_timeout);
        Ok(())
    }

    fn request_keyframe(
        &mut self,
        source: SessionId,
        mid: &str,
        rid: Option<&str>,
        _now: Instant,
    ) -> Result<(), MediaEngineError> {
        let Some(peer) = self.sessions.get_mut(&source) else {
            return Err(MediaEngineError::UnknownSession(source));
        };
        let mid_id = Mid::from(mid);
        let rid_id = rid.map(Rid::from);
        let mut direct = peer.rtc.direct_api();
        let Some(stream_rx) = direct.stream_rx_by_mid(mid_id, rid_id) else {
            return Err(MediaEngineError::TrackUnavailable(format!(
                "rx stream missing for mid '{mid}'"
            )));
        };
        stream_rx.request_keyframe(KeyframeRequestKind::Pli);

        let mut next_timeout = None;
        Self::drain_session(source, peer, &mut self.events, &mut next_timeout);
        self.emit_timeout(next_timeout);
        Ok(())
    }

    fn poll_event(&mut self) -> Option<MediaEvent> {
        self.events.pop_front()
    }

    fn close_session(&mut self, session: SessionId) {
        if let Some(mut peer) = self.sessions.remove(&session) {
            peer.rtc.disconnect();
            self.addr_to_session.retain(|_, id| *id != session);
            self.events
                .push_back(MediaEvent::IceDisconnected { session });
        }
    }
}

/// Return payload produced when evicting a single disconnected device from a room.
pub type DeviceEvictionResult = (
    ConversationId,
    Vec<(DeviceId, proto::MemberEvicted)>,
    Option<proto::RoomRoster>,
);

/// Errors returned by [`SfuRoom`] / [`SfuRoomManager`].
#[derive(Debug, Clone, Error, Eq, PartialEq)]
pub enum SfuError {
    /// Authenticated account is not a member of the requested MLS group.
    #[error("forbidden: account is not a member of this group call")]
    Forbidden,
    /// Configured node room cap reached.
    #[error("room capacity reached")]
    RoomLimitReached,
    /// Configured per-room participant cap reached.
    #[error("room participant limit reached")]
    RoomFull,
    /// Group call room does not exist.
    #[error("room not found")]
    RoomNotFound,
    /// Device is not currently joined in the room.
    #[error("peer not found in room")]
    PeerNotFound,
    /// Malformed signaling request.
    #[error("invalid SFU request: {0}")]
    InvalidRequest(String),
}

/// Metadata for a track published by a room participant.
#[derive(Debug, Clone)]
pub struct PublishedTrack {
    /// SDP media ID (`mid`).
    pub mid: String,
    /// Logical media kind (`Audio`, `Video`, or `Screen`).
    pub kind: TrackKind,
    /// Whether the track is currently unmuted/enabled.
    pub enabled: bool,
    /// Declared simulcast `(rid, layer)` mappings, if any.
    pub layers: Vec<(String, SimulcastLayer)>,
    /// Optional content hint (e.g. `"motion"`, `"detail"`).
    pub content_hint: String,
}

/// Subscriber preferences for a specific `(publisher_device, mid)` track.
#[derive(Debug, Clone, Default)]
pub struct TrackSubscriptionPref {
    /// Highest simulcast layer the subscriber wants to receive.
    pub max_layer: Option<SimulcastLayer>,
    /// Pinned tracks are prioritized ahead of dynamic active-speaker rotation.
    pub pinned: bool,
}

/// Per-subscriber routing preferences inside a room.
#[derive(Debug, Clone)]
pub struct SubscriberPrefs {
    /// Requested `last-N` camera video stream cap (clamped to server `config.last_n`).
    pub last_n: usize,
    /// Per-track simulcast and pinning preferences keyed by `(publisher_device, mid)`.
    pub track_prefs: HashMap<(DeviceId, String), TrackSubscriptionPref>,
}

/// Rate-limited PLI keyframe request emitted when a subscriber joins or switches layers.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct KeyframeTrigger {
    /// Session ID of the publisher that should emit a keyframe.
    pub publisher_session: SessionId,
    /// Device ID of the publisher.
    pub publisher_device: DeviceId,
    /// Track media ID (`mid`).
    pub mid: String,
    /// Optional simulcast RID.
    pub rid: Option<String>,
}

/// Combined forwarding result for a single inbound opaque RTP packet.
#[derive(Debug, Clone)]
pub struct ForwardOutcome {
    /// Target `(session_id, packet)` pairs with opaque payloads strictly preserved verbatim.
    pub targets: Vec<(SessionId, ForwardedRtp)>,
    /// Rate-limited PLI keyframe requests triggered by layer switching or new subscribers.
    pub pli_requests: Vec<KeyframeTrigger>,
}

/// Snapshot of a room's bounded runtime state (useful for tests & observability).
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct RoomSnapshot {
    /// Group conversation ID.
    pub group_id: ConversationId,
    /// Current MLS epoch advertised for this room.
    pub mls_epoch: u64,
    /// Active peer sessions in the room.
    pub peer_count: usize,
    /// Active published tracks across all peers.
    pub track_count: usize,
    /// Total packets held in NACK retransmission caches across all tracks.
    pub nack_entries: usize,
    /// Current active speaker `(account_id, device_id)`, if any.
    pub active_speaker: Option<(AccountId, DeviceId)>,
}

struct NackCache {
    capacity: usize,
    order: VecDeque<u64>,
    packets: HashMap<u64, ForwardedRtp>,
}

impl NackCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            order: VecDeque::new(),
            packets: HashMap::new(),
        }
    }

    fn insert(&mut self, seq_no: u64, packet: &ForwardedRtp) {
        if self.capacity == 0 {
            return;
        }
        if let std::collections::hash_map::Entry::Occupied(mut e) = self.packets.entry(seq_no) {
            e.insert(packet.clone());
            return;
        }
        while self.order.len() >= self.capacity {
            if let Some(evicted_seq) = self.order.pop_front() {
                self.packets.remove(&evicted_seq);
            }
        }
        self.order.push_back(seq_no);
        self.packets.insert(seq_no, packet.clone());
    }

    fn get(&self, seq_no: u64) -> Option<ForwardedRtp> {
        self.packets.get(&seq_no).cloned()
    }

    fn len(&self) -> usize {
        self.packets.len()
    }
}

#[derive(Default)]
struct LayerSwitchState {
    active_layer: Option<SimulcastLayer>,
    pending_layer: Option<SimulcastLayer>,
}

struct PeerState {
    session: SessionId,
    account_id: AccountId,
    device_id: DeviceId,
    mls_epoch: u64,
    join_seq: u64,
    audio_enabled: bool,
    video_enabled: bool,
    tracks: HashMap<String, PublishedTrack>,
    seen_layers: HashMap<String, HashSet<SimulcastLayer>>,
    last_audio_level: u8,
    speaking: bool,
    last_spoke_ms: u64,
    prefs: SubscriberPrefs,
    /// Per `(publisher_session, mid)` active/pending simulcast switching state.
    layer_states: HashMap<(SessionId, String), LayerSwitchState>,
}

type NackKey = (SessionId, String, Option<String>);
type PliKey = (SessionId, String, Option<String>);

/// Single group-call room state machine handling selective forwarding, simulcast,
/// `last-N` camera capping, screen-share prioritization, NACK caching, and eviction.
pub struct SfuRoom {
    group_id: ConversationId,
    mls_epoch: u64,
    config: SfuConfig,
    next_join_seq: u64,
    peers: HashMap<SessionId, PeerState>,
    device_to_session: HashMap<DeviceId, SessionId>,
    nack_caches: HashMap<NackKey, NackCache>,
    last_pli_ms: HashMap<PliKey, u64>,
}

impl SfuRoom {
    /// Create an empty room bound to `group_id`.
    #[must_use]
    pub fn new(group_id: ConversationId, config: SfuConfig) -> Self {
        Self {
            group_id,
            mls_epoch: 0,
            config,
            next_join_seq: 0,
            peers: HashMap::new(),
            device_to_session: HashMap::new(),
            nack_caches: HashMap::new(),
            last_pli_ms: HashMap::new(),
        }
    }

    /// Add or refresh a peer in this room.
    pub fn add_peer(
        &mut self,
        session: SessionId,
        account_id: AccountId,
        device_id: DeviceId,
        mls_epoch: u64,
        audio_enabled: bool,
        video_enabled: bool,
    ) -> Result<proto::RoomRoster, SfuError> {
        // Re-joining from the same device replaces its previous session cleanly.
        if let Some(old_session) = self.device_to_session.remove(&device_id) {
            self.drop_session_state(old_session);
        }
        if self.peers.len() >= self.config.max_participants_per_room {
            return Err(SfuError::RoomFull);
        }
        self.mls_epoch = self.mls_epoch.max(mls_epoch);
        let join_seq = self.next_join_seq;
        self.next_join_seq = self.next_join_seq.wrapping_add(1);

        self.peers.insert(
            session,
            PeerState {
                session,
                account_id,
                device_id,
                mls_epoch,
                join_seq,
                audio_enabled,
                video_enabled,
                tracks: HashMap::new(),
                seen_layers: HashMap::new(),
                last_audio_level: 127,
                speaking: false,
                last_spoke_ms: 0,
                prefs: SubscriberPrefs {
                    last_n: self.config.last_n,
                    track_prefs: HashMap::new(),
                },
                layer_states: HashMap::new(),
            },
        );
        self.device_to_session.insert(device_id, session);
        Ok(self.build_roster())
    }

    /// Remove a device from this room, purging all of its tracks, NACK entries, and subscriptions.
    pub fn remove_device(&mut self, device_id: DeviceId) -> Option<(SessionId, proto::RoomRoster)> {
        let session = self.device_to_session.remove(&device_id)?;
        self.drop_session_state(session);
        Some((session, self.build_roster()))
    }

    /// Immediately evict all sessions belonging to `account_id` (e.g., on MLS member removal).
    pub fn evict_account(
        &mut self,
        account_id: AccountId,
        new_mls_epoch: u64,
        reason: &str,
    ) -> (
        Vec<SessionId>,
        Vec<(DeviceId, proto::MemberEvicted)>,
        proto::RoomRoster,
    ) {
        self.mls_epoch = self.mls_epoch.max(new_mls_epoch);
        let victims: Vec<(SessionId, DeviceId)> = self
            .peers
            .values()
            .filter(|p| p.account_id == account_id)
            .map(|p| (p.session, p.device_id))
            .collect();

        let mut evicted_sessions = Vec::with_capacity(victims.len());
        let mut evicted_devices = Vec::with_capacity(victims.len());
        for (session, device_id) in victims {
            self.device_to_session.remove(&device_id);
            self.drop_session_state(session);
            evicted_sessions.push(session);
            evicted_devices.push(device_id);
        }

        let remaining_devices: Vec<DeviceId> = self.device_to_session.keys().copied().collect();
        let mut notices = Vec::with_capacity(evicted_devices.len() * (remaining_devices.len() + 1));
        for evicted_device in evicted_devices {
            let msg = proto::MemberEvicted {
                group_id: Bytes::from(self.group_id.to_vec()),
                evicted_account: Bytes::from(account_id.to_vec()),
                evicted_device: Bytes::from(evicted_device.to_vec()),
                new_mls_epoch,
                reason: reason.to_string(),
            };
            // Notify both the evicted device (so it tears down media immediately) and remaining peers.
            notices.push((evicted_device, msg.clone()));
            for &recipient_device in &remaining_devices {
                notices.push((recipient_device, msg.clone()));
            }
        }

        (evicted_sessions, notices, self.build_roster())
    }

    fn drop_session_state(&mut self, session: SessionId) {
        self.peers.remove(&session);
        self.nack_caches
            .retain(|(pub_sess, _, _), _| *pub_sess != session);
        self.last_pli_ms
            .retain(|(pub_sess, _, _), _| *pub_sess != session);
        for peer in self.peers.values_mut() {
            peer.layer_states
                .retain(|(pub_sess, _), _| *pub_sess != session);
        }
    }

    /// Register or update a published track for `device_id`.
    pub fn publish_track(
        &mut self,
        device_id: DeviceId,
        track: PublishedTrack,
    ) -> Result<proto::RoomRoster, SfuError> {
        let Some(&session) = self.device_to_session.get(&device_id) else {
            return Err(SfuError::PeerNotFound);
        };
        let Some(peer) = self.peers.get_mut(&session) else {
            return Err(SfuError::PeerNotFound);
        };
        let mid = track.mid.clone();
        let layers = track.layers.clone();
        peer.tracks.insert(mid.clone(), track);
        if !layers.is_empty() {
            let set = peer.seen_layers.entry(mid).or_default();
            for (_, layer) in layers {
                set.insert(layer);
            }
        }
        peer.audio_enabled = peer
            .tracks
            .values()
            .any(|t| t.kind == TrackKind::Audio && t.enabled)
            || peer.audio_enabled;
        peer.video_enabled = peer
            .tracks
            .values()
            .any(|t| t.kind == TrackKind::Video && t.enabled);
        Ok(self.build_roster())
    }

    /// Update a subscriber's `last-N` cap and per-track simulcast/pin preferences.
    ///
    /// Returns rate-limited PLI requests for any desired simulcast layer transitions.
    pub fn update_subscription(
        &mut self,
        subscriber_device: DeviceId,
        last_n: Option<usize>,
        prefs: Vec<(DeviceId, String, Option<SimulcastLayer>, bool)>,
        now_ms: u64,
    ) -> Result<Vec<KeyframeTrigger>, SfuError> {
        let Some(&sub_session) = self.device_to_session.get(&subscriber_device) else {
            return Err(SfuError::PeerNotFound);
        };

        let mut pending_plis = Vec::new();
        let mut requested_switches = Vec::new();

        {
            let Some(sub) = self.peers.get_mut(&sub_session) else {
                return Err(SfuError::PeerNotFound);
            };
            if let Some(n) = last_n {
                sub.prefs.last_n = if n == 0 {
                    self.config.last_n
                } else {
                    n.min(self.config.last_n)
                };
            }
            for (target_dev, mid, max_layer, pinned) in prefs {
                sub.prefs.track_prefs.insert(
                    (target_dev, mid.clone()),
                    TrackSubscriptionPref { max_layer, pinned },
                );
                if let Some(layer) = max_layer {
                    requested_switches.push((target_dev, mid, layer));
                }
            }
        }

        for (target_dev, mid, requested_layer) in requested_switches {
            let Some(&pub_session) = self.device_to_session.get(&target_dev) else {
                continue;
            };
            let rid = self.rid_for_layer(pub_session, &mid, requested_layer);
            let mut needs_pli = false;
            if let Some(sub) = self.peers.get_mut(&sub_session) {
                let state = sub
                    .layer_states
                    .entry((pub_session, mid.clone()))
                    .or_default();
                if state.active_layer != Some(requested_layer) {
                    state.pending_layer = Some(requested_layer);
                    needs_pli = true;
                }
            }
            if needs_pli && self.allow_pli(pub_session, &mid, rid.as_deref(), now_ms) {
                pending_plis.push(KeyframeTrigger {
                    publisher_session: pub_session,
                    publisher_device: target_dev,
                    mid,
                    rid,
                });
            }
        }

        Ok(pending_plis)
    }

    /// Route an inbound opaque RTP packet from `from_session` to eligible subscribers.
    ///
    /// Payload bytes are copied verbatim without inspection or modification.
    pub fn forward_opaque_packet(
        &mut self,
        from_session: SessionId,
        packet: &ForwardedRtp,
        now_ms: u64,
    ) -> ForwardOutcome {
        let Some((pub_device, track_kind, track_enabled)) =
            self.peers.get(&from_session).map(|p| {
                let (kind, enabled) = match p.tracks.get(&packet.mid) {
                    Some(t) => (t.kind, t.enabled),
                    None => (infer_track_kind(packet), true),
                };
                (p.device_id, kind, enabled)
            })
        else {
            return ForwardOutcome {
                targets: Vec::new(),
                pli_requests: Vec::new(),
            };
        };

        // Store in bounded per-track NACK cache before filtering subscribers.
        let nack_key = (from_session, packet.mid.clone(), packet.rid.clone());
        self.nack_caches
            .entry(nack_key)
            .or_insert_with(|| NackCache::new(self.config.nack_cache_packets))
            .insert(packet.seq_no, packet);

        if !track_enabled {
            return ForwardOutcome {
                targets: Vec::new(),
                pli_requests: Vec::new(),
            };
        }

        // Update active speaker state from cleartext RFC 6464 audio level.
        if track_kind == TrackKind::Audio
            && let Some(level) = packet.metadata.audio_level
            && let Some(pub_peer) = self.peers.get_mut(&from_session)
        {
            pub_peer.last_audio_level = level;
            let voice = packet.metadata.voice_activity.unwrap_or(level < 100);
            pub_peer.speaking = voice && level < 100;
            if pub_peer.speaking {
                pub_peer.last_spoke_ms = now_ms;
            }
        }

        // Resolve simulcast layer from declared map, RID, or spatial_id.
        let pkt_layer = self.resolve_packet_layer(from_session, packet);
        if let Some(layer) = pkt_layer
            && let Some(pub_peer) = self.peers.get_mut(&from_session)
        {
            pub_peer
                .seen_layers
                .entry(packet.mid.clone())
                .or_default()
                .insert(layer);
        }

        let subscriber_ids: Vec<SessionId> = self
            .peers
            .keys()
            .copied()
            .filter(|id| *id != from_session)
            .collect();

        // Pre-collect video-publishing peer metadata once per packet so last-N
        // checks avoid rebuilding & scanning all peers for every subscriber.
        let video_peers: Vec<(SessionId, DeviceId, bool, u8, u64, u64)> =
            if track_kind == TrackKind::Video {
                self.peers
                    .values()
                    .filter(|p| {
                        p.video_enabled
                            || p.tracks
                                .values()
                                .any(|t| t.kind == TrackKind::Video && t.enabled)
                    })
                    .map(|p| {
                        (
                            p.session,
                            p.device_id,
                            p.speaking,
                            p.last_audio_level,
                            p.last_spoke_ms,
                            p.join_seq,
                        )
                    })
                    .collect()
            } else {
                Vec::new()
            };

        let mut targets = Vec::with_capacity(subscriber_ids.len());
        let mut pli_requests = Vec::new();
        let mut pli_dedup: Option<HashSet<(SessionId, String, Option<String>)>> = None;

        for sub_id in subscriber_ids {
            let should_forward_kind = match track_kind {
                // Audio and screen-share tracks ALWAYS bypass camera last-N downscaling.
                TrackKind::Audio | TrackKind::Screen => true,
                TrackKind::Video => {
                    self.is_in_subscriber_last_n_fast(sub_id, from_session, &video_peers)
                }
            };
            if !should_forward_kind {
                continue;
            }

            if track_kind == TrackKind::Video
                && let Some(layer) = pkt_layer
            {
                let desired =
                    self.effective_desired_layer(sub_id, pub_device, from_session, &packet.mid);
                let (forward_now, request_pli_layer) = {
                    let Some(sub) = self.peers.get_mut(&sub_id) else {
                        continue;
                    };
                    let state = sub
                        .layer_states
                        .entry((from_session, packet.mid.clone()))
                        .or_default();

                    if state.active_layer == Some(layer) {
                        if let Some(des) = desired
                            && des != layer
                        {
                            state.pending_layer = Some(des);
                            // Keep forwarding current layer smoothly while waiting for keyframe on desired layer.
                            (true, Some(des))
                        } else {
                            state.pending_layer = None;
                            (true, None)
                        }
                    } else if desired == Some(layer) {
                        if packet.metadata.is_keyframe {
                            // Clean keyframe-aligned layer switch!
                            state.active_layer = Some(layer);
                            state.pending_layer = None;
                            (true, None)
                        } else {
                            state.pending_layer = Some(layer);
                            (false, Some(layer))
                        }
                    } else if state.active_layer.is_none() && desired.is_none() {
                        if packet.metadata.is_keyframe {
                            state.active_layer = Some(layer);
                            (true, None)
                        } else {
                            (false, Some(layer))
                        }
                    } else {
                        (false, None)
                    }
                };

                if let Some(target_layer) = request_pli_layer {
                    let rid = self
                        .rid_for_layer(from_session, &packet.mid, target_layer)
                        .or_else(|| packet.rid.clone());
                    let pli_key = (from_session, packet.mid.clone(), rid.clone());
                    let is_new = pli_dedup.get_or_insert_with(HashSet::new).insert(pli_key);
                    if is_new && self.allow_pli(from_session, &packet.mid, rid.as_deref(), now_ms) {
                        pli_requests.push(KeyframeTrigger {
                            publisher_session: from_session,
                            publisher_device: pub_device,
                            mid: packet.mid.clone(),
                            rid,
                        });
                    }
                }

                if !forward_now {
                    continue;
                }
            }

            targets.push((sub_id, packet.clone()));
        }

        ForwardOutcome {
            targets,
            pli_requests,
        }
    }

    /// Look up a cached RTP packet for NACK retransmission.
    #[must_use]
    pub fn lookup_nack(
        &self,
        publisher_session: SessionId,
        mid: &str,
        rid: Option<&str>,
        seq_no: u64,
    ) -> Option<ForwardedRtp> {
        let key = (publisher_session, mid.to_string(), rid.map(str::to_string));
        self.nack_caches.get(&key)?.get(seq_no)
    }

    /// Return the current active speaker `(account_id, device_id)`, if any peer is speaking.
    #[must_use]
    pub fn active_speaker(&self) -> Option<(AccountId, DeviceId)> {
        self.peers
            .values()
            .filter(|p| p.speaking)
            .min_by_key(|p| {
                (
                    p.last_audio_level,
                    std::cmp::Reverse(p.last_spoke_ms),
                    p.join_seq,
                )
            })
            .map(|p| (p.account_id, p.device_id))
    }

    /// Build the current protobuf [`proto::RoomRoster`] for broadcast.
    #[must_use]
    pub fn build_roster(&self) -> proto::RoomRoster {
        let mut participants: Vec<&PeerState> = self.peers.values().collect();
        participants.sort_by_key(|p| p.join_seq);

        let active = self.active_speaker();
        proto::RoomRoster {
            group_id: Bytes::from(self.group_id.to_vec()),
            mls_epoch: self.mls_epoch,
            participants: participants
                .into_iter()
                .map(|p| proto::RoomParticipant {
                    account_id: Bytes::from(p.account_id.to_vec()),
                    device_id: Bytes::from(p.device_id.to_vec()),
                    audio_enabled: p.audio_enabled,
                    video_enabled: p.video_enabled,
                    screen_sharing: p
                        .tracks
                        .values()
                        .any(|t| t.kind == TrackKind::Screen && t.enabled),
                    speaking: p.speaking,
                    mls_epoch: p.mls_epoch,
                })
                .collect(),
            active_speaker_account: active
                .map(|(a, _)| Bytes::from(a.to_vec()))
                .unwrap_or_default(),
            active_speaker_device: active
                .map(|(_, d)| Bytes::from(d.to_vec()))
                .unwrap_or_default(),
        }
    }

    /// Return a summary snapshot of room resource counts.
    #[must_use]
    pub fn snapshot(&self) -> RoomSnapshot {
        RoomSnapshot {
            group_id: self.group_id,
            mls_epoch: self.mls_epoch,
            peer_count: self.peers.len(),
            track_count: self.peers.values().map(|p| p.tracks.len()).sum(),
            nack_entries: self.nack_caches.values().map(NackCache::len).sum(),
            active_speaker: self.active_speaker(),
        }
    }

    /// Return the session ID bound to `device_id` in this room, if joined.
    #[must_use]
    pub fn session_of_device(&self, device_id: DeviceId) -> Option<SessionId> {
        self.device_to_session.get(&device_id).copied()
    }

    /// Return all currently connected device IDs in this room.
    #[must_use]
    pub fn devices(&self) -> Vec<DeviceId> {
        self.device_to_session.keys().copied().collect()
    }

    /// Returns `true` if no peers remain in this room.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }

    fn resolve_packet_layer(
        &self,
        pub_session: SessionId,
        packet: &ForwardedRtp,
    ) -> Option<SimulcastLayer> {
        if let Some(rid) = packet.rid.as_deref() {
            if let Some(peer) = self.peers.get(&pub_session)
                && let Some(track) = peer.tracks.get(&packet.mid)
                && let Some((_, layer)) = track.layers.iter().find(|(r, _)| r == rid)
            {
                return Some(*layer);
            }
            if let Some(layer) = layer_from_rid(rid) {
                return Some(layer);
            }
        }
        packet.metadata.spatial_id.map(|sid| match sid {
            0 => SimulcastLayer::Low,
            1 => SimulcastLayer::Mid,
            _ => SimulcastLayer::High,
        })
    }

    fn rid_for_layer(
        &self,
        pub_session: SessionId,
        mid: &str,
        layer: SimulcastLayer,
    ) -> Option<String> {
        let peer = self.peers.get(&pub_session)?;
        let track = peer.tracks.get(mid)?;
        track
            .layers
            .iter()
            .find(|(_, l)| *l == layer)
            .map(|(r, _)| r.clone())
    }

    fn effective_desired_layer(
        &self,
        sub_session: SessionId,
        pub_device: DeviceId,
        pub_session: SessionId,
        mid: &str,
    ) -> Option<SimulcastLayer> {
        let sub = self.peers.get(&sub_session)?;
        let cap = sub
            .prefs
            .track_prefs
            .get(&(pub_device, mid.to_string()))
            .and_then(|p| p.max_layer)
            .unwrap_or(SimulcastLayer::High);

        let seen = self
            .peers
            .get(&pub_session)
            .and_then(|p| p.seen_layers.get(mid));
        match seen {
            Some(layers) if !layers.is_empty() => layers
                .iter()
                .copied()
                .filter(|l| *l <= cap)
                .max()
                .or_else(|| layers.iter().copied().min()),
            _ => Some(cap),
        }
    }

    fn is_in_subscriber_last_n_fast(
        &self,
        sub_session: SessionId,
        pub_session: SessionId,
        video_peers: &[(SessionId, DeviceId, bool, u8, u64, u64)],
    ) -> bool {
        let Some(sub) = self.peers.get(&sub_session) else {
            return false;
        };
        let last_n = sub.prefs.last_n.min(self.config.last_n);
        if last_n == 0 {
            return false;
        }
        let Some(&(_, pub_dev, pub_speaking, pub_level, pub_spoke_ms, pub_join_seq)) =
            video_peers.iter().find(|c| c.0 == pub_session)
        else {
            return false;
        };

        // Fast O(P) rank count without allocating or sorting: count how many
        // other eligible video peers strictly outrank `pub_session`.
        let pinned_devs: Option<HashSet<DeviceId>> =
            if sub.prefs.track_prefs.values().any(|pref| pref.pinned) {
                Some(
                    sub.prefs
                        .track_prefs
                        .iter()
                        .filter(|(_, pref)| pref.pinned)
                        .map(|((dev, _), _)| *dev)
                        .collect(),
                )
            } else {
                None
            };
        let is_pinned = |dev: DeviceId| pinned_devs.as_ref().is_some_and(|s| s.contains(&dev));
        let pub_key = (
            std::cmp::Reverse(is_pinned(pub_dev)),
            std::cmp::Reverse(pub_speaking),
            pub_level,
            std::cmp::Reverse(pub_spoke_ms),
            pub_join_seq,
        );

        let mut better = 0usize;
        for &(cand_sess, cand_dev, cand_speaking, cand_level, cand_spoke_ms, cand_join_seq) in
            video_peers
        {
            if cand_sess == sub_session || cand_sess == pub_session {
                continue;
            }
            let cand_key = (
                std::cmp::Reverse(is_pinned(cand_dev)),
                std::cmp::Reverse(cand_speaking),
                cand_level,
                std::cmp::Reverse(cand_spoke_ms),
                cand_join_seq,
            );
            if cand_key < pub_key {
                better += 1;
                if better >= last_n {
                    return false;
                }
            }
        }
        true
    }

    fn allow_pli(
        &mut self,
        pub_session: SessionId,
        mid: &str,
        rid: Option<&str>,
        now_ms: u64,
    ) -> bool {
        let key = (pub_session, mid.to_string(), rid.map(str::to_string));
        let cooldown = self.config.pli_cooldown_ms;
        if let Some(&prev) = self.last_pli_ms.get(&key)
            && now_ms.saturating_sub(prev) < cooldown
        {
            return false;
        }
        self.last_pli_ms.insert(key, now_ms);
        true
    }
}

fn layer_from_rid(rid: &str) -> Option<SimulcastLayer> {
    match rid.to_ascii_lowercase().as_str() {
        "l" | "low" | "q" => Some(SimulcastLayer::Low),
        "m" | "mid" | "h0" => Some(SimulcastLayer::Mid),
        "h" | "high" | "f" => Some(SimulcastLayer::High),
        _ => None,
    }
}

fn infer_track_kind(packet: &ForwardedRtp) -> TrackKind {
    if packet.metadata.audio_level.is_some() || packet.mid.starts_with("audio") {
        TrackKind::Audio
    } else if packet.mid.starts_with("screen") {
        TrackKind::Screen
    } else {
        TrackKind::Video
    }
}

fn proto_track_kind_to_core(kind: i32) -> Result<TrackKind, SfuError> {
    match proto::TrackKind::try_from(kind).unwrap_or(proto::TrackKind::Unspecified) {
        proto::TrackKind::Audio => Ok(TrackKind::Audio),
        proto::TrackKind::Video => Ok(TrackKind::Video),
        proto::TrackKind::Screen => Ok(TrackKind::Screen),
        proto::TrackKind::Unspecified => Err(SfuError::InvalidRequest("missing track kind".into())),
    }
}

fn proto_layer_to_core(layer: i32) -> Option<SimulcastLayer> {
    match proto::SimulcastLayer::try_from(layer).unwrap_or(proto::SimulcastLayer::Unspecified) {
        proto::SimulcastLayer::Low => Some(SimulcastLayer::Low),
        proto::SimulcastLayer::Mid => Some(SimulcastLayer::Mid),
        proto::SimulcastLayer::High => Some(SimulcastLayer::High),
        proto::SimulcastLayer::Unspecified => None,
    }
}

/// Thread-safe manager of bounded SFU rooms, membership checks, eviction, and Prometheus metrics.
pub struct SfuRoomManager {
    config: SfuConfig,
    rooms: RwLock<HashMap<ConversationId, SfuRoom>>,
    device_rooms: DashMap<DeviceId, HashSet<ConversationId>>,
    next_session_id: AtomicU64,
    media_engine: Mutex<Option<Str0mMediaEngine>>,
    session_to_room: RwLock<HashMap<SessionId, ConversationId>>,
}

impl SfuRoomManager {
    /// Create a new bounded [`SfuRoomManager`] from [`SfuConfig`].
    #[must_use]
    pub fn new(config: SfuConfig) -> Self {
        let local_addr = config
            .listen_udp
            .parse::<SocketAddr>()
            .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3480));
        let max_sessions = config
            .max_rooms
            .saturating_mul(config.max_participants_per_room)
            .max(1);
        let engine = config
            .enabled
            .then(|| Str0mMediaEngine::new(local_addr, max_sessions));
        Self {
            config,
            rooms: RwLock::new(HashMap::new()),
            device_rooms: DashMap::new(),
            next_session_id: AtomicU64::new(1),
            media_engine: Mutex::new(engine),
            session_to_room: RwLock::new(HashMap::new()),
        }
    }

    /// Borrow the active [`SfuConfig`].
    #[must_use]
    pub fn config(&self) -> &SfuConfig {
        &self.config
    }

    fn alloc_session_id(&self) -> SessionId {
        SessionId(u128::from(
            self.next_session_id.fetch_add(1, Ordering::Relaxed),
        ))
    }

    fn update_gauges_from_rooms(&self, rooms: &HashMap<ConversationId, SfuRoom>) {
        let room_count = rooms.len();
        let peer_count: usize = rooms.values().map(|r| r.peers.len()).sum();
        let track_count: usize = rooms
            .values()
            .flat_map(|r| r.peers.values())
            .map(|p| p.tracks.len())
            .sum();
        metrics::gauge!("stentor_sfu_rooms_active").set(room_count as f64);
        metrics::gauge!("stentor_sfu_peers_active").set(peer_count as f64);
        metrics::gauge!("stentor_sfu_tracks_active").set(track_count as f64);
    }

    /// Join a room synchronously (caller is responsible for prior membership verification).
    pub fn join_room(
        &self,
        group_id: ConversationId,
        account_id: AccountId,
        device_id: DeviceId,
        mls_epoch: u64,
        audio_enabled: bool,
        video_enabled: bool,
    ) -> Result<(SessionId, proto::RoomRoster), SfuError> {
        let session = self.alloc_session_id();
        let (roster, old_session) = {
            let mut rooms = self.rooms.write().unwrap_or_else(|e| e.into_inner());
            if !rooms.contains_key(&group_id) && rooms.len() >= self.config.max_rooms {
                return Err(SfuError::RoomLimitReached);
            }
            let room = rooms
                .entry(group_id)
                .or_insert_with(|| SfuRoom::new(group_id, self.config.clone()));
            let old = room.session_of_device(device_id);
            let roster = room.add_peer(
                session,
                account_id,
                device_id,
                mls_epoch,
                audio_enabled,
                video_enabled,
            )?;
            self.update_gauges_from_rooms(&rooms);
            (roster, old)
        };

        self.device_rooms
            .entry(device_id)
            .or_default()
            .insert(group_id);
        {
            let mut s2r = self
                .session_to_room
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(old) = old_session {
                s2r.remove(&old);
            }
            s2r.insert(session, group_id);
        }
        if let Some(old) = old_session
            && let Some(engine) = self
                .media_engine
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_mut()
        {
            engine.close_session(old);
        }
        Ok((session, roster))
    }

    /// Join a room after verifying `account_id` belongs to `group_id` in persistent storage.
    ///
    /// Returns [`SfuError::Forbidden`] if `account_id` is not a member of `group_id`.
    pub async fn join_room_checked(
        &self,
        storage: &dyn Storage,
        group_id: ConversationId,
        account_id: AccountId,
        device_id: DeviceId,
        mls_epoch: u64,
        audio_enabled: bool,
        video_enabled: bool,
    ) -> Result<(SessionId, proto::RoomRoster), SfuError> {
        let members = storage
            .list_conversation_members(group_id)
            .await
            .map_err(|_| SfuError::Forbidden)?;
        if !members.contains(&account_id) {
            return Err(SfuError::Forbidden);
        }
        self.join_room(
            group_id,
            account_id,
            device_id,
            mls_epoch,
            audio_enabled,
            video_enabled,
        )
    }

    /// Remove `device_id` from `group_id` and return the updated roster if the room still exists.
    pub fn leave_room(
        &self,
        group_id: ConversationId,
        device_id: DeviceId,
    ) -> Option<proto::RoomRoster> {
        let (removed_session, roster) = {
            let mut rooms = self.rooms.write().unwrap_or_else(|e| e.into_inner());
            let room = rooms.get_mut(&group_id)?;
            let (session, roster) = room.remove_device(device_id)?;
            let roster_out = if room.is_empty() {
                rooms.remove(&group_id);
                None
            } else {
                Some(roster)
            };
            self.update_gauges_from_rooms(&rooms);
            (session, roster_out)
        };

        if let Some(mut set) = self.device_rooms.get_mut(&device_id) {
            set.remove(&group_id);
            if set.is_empty() {
                drop(set);
                self.device_rooms.remove(&device_id);
            }
        }
        self.session_to_room
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&removed_session);
        if let Some(engine) = self
            .media_engine
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_mut()
        {
            engine.close_session(removed_session);
        }
        roster
    }

    /// Register or update a published track for `device_id` inside `group_id`.
    pub fn publish_track(
        &self,
        group_id: ConversationId,
        device_id: DeviceId,
        track: PublishedTrack,
    ) -> Result<proto::RoomRoster, SfuError> {
        let mut rooms = self.rooms.write().unwrap_or_else(|e| e.into_inner());
        let room = rooms.get_mut(&group_id).ok_or(SfuError::RoomNotFound)?;
        let roster = room.publish_track(device_id, track)?;
        self.update_gauges_from_rooms(&rooms);
        Ok(roster)
    }

    /// Update subscriber `last-N` cap, pinning, and simulcast preferences.
    pub fn update_subscription(
        &self,
        group_id: ConversationId,
        subscriber_device: DeviceId,
        last_n: Option<usize>,
        prefs: Vec<(DeviceId, String, Option<SimulcastLayer>, bool)>,
        now_ms: u64,
    ) -> Result<Vec<KeyframeTrigger>, SfuError> {
        let mut rooms = self.rooms.write().unwrap_or_else(|e| e.into_inner());
        let room = rooms.get_mut(&group_id).ok_or(SfuError::RoomNotFound)?;
        let plis = room.update_subscription(subscriber_device, last_n, prefs, now_ms)?;
        if !plis.is_empty() {
            metrics::counter!("stentor_sfu_pli_requests_total").increment(plis.len() as u64);
        }
        Ok(plis)
    }

    /// Forward an opaque RTP packet to eligible subscribers and return only the targets.
    pub fn forward_opaque_packet(
        &self,
        group_id: ConversationId,
        from_session: SessionId,
        packet: &ForwardedRtp,
        now_ms: u64,
    ) -> Vec<(SessionId, ForwardedRtp)> {
        self.forward_opaque_packet_with_pli(group_id, from_session, packet, now_ms)
            .targets
    }

    /// Forward an opaque RTP packet and return both target packets and triggered PLIs.
    pub fn forward_opaque_packet_with_pli(
        &self,
        group_id: ConversationId,
        from_session: SessionId,
        packet: &ForwardedRtp,
        now_ms: u64,
    ) -> ForwardOutcome {
        let outcome = {
            let mut rooms = self.rooms.write().unwrap_or_else(|e| e.into_inner());
            let Some(room) = rooms.get_mut(&group_id) else {
                return ForwardOutcome {
                    targets: Vec::new(),
                    pli_requests: Vec::new(),
                };
            };
            room.forward_opaque_packet(from_session, packet, now_ms)
        };

        if !outcome.targets.is_empty() {
            let total_bytes: u64 = outcome
                .targets
                .iter()
                .map(|(_, p)| p.payload.len() as u64)
                .sum();
            metrics::counter!("stentor_sfu_rtp_packets_forwarded_total")
                .increment(outcome.targets.len() as u64);
            metrics::counter!("stentor_sfu_rtp_bytes_forwarded_total").increment(total_bytes);
        }
        if !outcome.pli_requests.is_empty() {
            metrics::counter!("stentor_sfu_pli_requests_total")
                .increment(outcome.pli_requests.len() as u64);
        }
        outcome
    }

    /// Look up a cached RTP packet for NACK retransmission.
    #[must_use]
    pub fn lookup_nack(
        &self,
        group_id: ConversationId,
        publisher_session: SessionId,
        mid: &str,
        rid: Option<&str>,
        seq_no: u64,
    ) -> Option<ForwardedRtp> {
        let hit = self
            .rooms
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&group_id)?
            .lookup_nack(publisher_session, mid, rid, seq_no);
        if hit.is_some() {
            metrics::counter!("stentor_sfu_nack_hits_total").increment(1);
        }
        hit
    }

    /// Immediately evict all sessions belonging to `account_id` from `group_id`.
    ///
    /// Returns `(eviction_notices, updated_roster)` for broadcasting over the WS hub.
    pub fn evict_member(
        &self,
        group_id: ConversationId,
        account_id: AccountId,
        new_mls_epoch: u64,
        reason: &str,
    ) -> (
        Vec<(DeviceId, proto::MemberEvicted)>,
        Option<proto::RoomRoster>,
    ) {
        let (evicted_sessions, notices, roster) = {
            let mut rooms = self.rooms.write().unwrap_or_else(|e| e.into_inner());
            let Some(room) = rooms.get_mut(&group_id) else {
                return (Vec::new(), None);
            };
            let (sessions, notices, roster) = room.evict_account(account_id, new_mls_epoch, reason);
            let roster_out = if room.is_empty() {
                rooms.remove(&group_id);
                None
            } else {
                Some(roster)
            };
            self.update_gauges_from_rooms(&rooms);
            (sessions, notices, roster_out)
        };

        if !evicted_sessions.is_empty() {
            metrics::counter!("stentor_sfu_evictions_total")
                .increment(evicted_sessions.len() as u64);
        }

        // Remove evicted devices from device_rooms map.
        for (_, ev) in &notices {
            if let Ok(dev_bytes) = validate_uuid_bytes("evicted_device", &ev.evicted_device) {
                let dev = DeviceId::from_bytes(dev_bytes);
                if let Some(mut set) = self.device_rooms.get_mut(&dev) {
                    set.remove(&group_id);
                    if set.is_empty() {
                        drop(set);
                        self.device_rooms.remove(&dev);
                    }
                }
            }
        }
        {
            let mut s2r = self
                .session_to_room
                .write()
                .unwrap_or_else(|e| e.into_inner());
            for s in &evicted_sessions {
                s2r.remove(s);
            }
        }
        if let Some(engine) = self
            .media_engine
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_mut()
        {
            for s in evicted_sessions {
                engine.close_session(s);
            }
        }
        (notices, roster)
    }

    /// Evict a single disconnected device from every room it belongs to.
    pub fn evict_device(&self, device_id: DeviceId, reason: &str) -> Vec<DeviceEvictionResult> {
        let group_ids: Vec<ConversationId> = self
            .device_rooms
            .remove(&device_id)
            .map(|(_, set)| set.into_iter().collect())
            .unwrap_or_default();

        let mut results = Vec::with_capacity(group_ids.len());
        for group_id in group_ids {
            let (removed, notices, roster) = {
                let mut rooms = self.rooms.write().unwrap_or_else(|e| e.into_inner());
                let Some(room) = rooms.get_mut(&group_id) else {
                    continue;
                };
                let Some(session) = room.session_of_device(device_id) else {
                    continue;
                };
                let Some(account_id) = room.peers.get(&session).map(|p| p.account_id) else {
                    continue;
                };
                let epoch = room.mls_epoch;
                let Some((_, roster)) = room.remove_device(device_id) else {
                    continue;
                };
                let recipients = room.devices();
                let msg = proto::MemberEvicted {
                    group_id: Bytes::from(group_id.to_vec()),
                    evicted_account: Bytes::from(account_id.to_vec()),
                    evicted_device: Bytes::from(device_id.to_vec()),
                    new_mls_epoch: epoch,
                    reason: reason.to_string(),
                };
                let notices: Vec<(DeviceId, proto::MemberEvicted)> =
                    recipients.into_iter().map(|d| (d, msg.clone())).collect();
                let roster_out = if room.is_empty() {
                    rooms.remove(&group_id);
                    None
                } else {
                    Some(roster)
                };
                self.update_gauges_from_rooms(&rooms);
                (session, notices, roster_out)
            };

            metrics::counter!("stentor_sfu_evictions_total").increment(1);
            self.session_to_room
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&removed);
            if let Some(engine) = self
                .media_engine
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_mut()
            {
                engine.close_session(removed);
            }
            results.push((group_id, notices, roster));
        }
        results
    }

    /// Evict an account from a room and broadcast `MemberEvicted` + updated `RoomRoster`.
    pub async fn evict_member_and_broadcast(
        &self,
        state: &AppState,
        group_id: ConversationId,
        account_id: AccountId,
        new_mls_epoch: u64,
        reason: &str,
    ) {
        let (notices, roster) = self.evict_member(group_id, account_id, new_mls_epoch, reason);
        let max_frame = state.config.gateway.max_frame_bytes;
        for (recipient, ev) in notices {
            let env = make_envelope(Bytes::new(), envelope::Body::MemberEvicted(ev));
            if let Ok(frame) = encode_envelope(&env, max_frame) {
                let _ = state.hub.try_send(recipient, frame);
            }
        }
        if let Some(roster) = roster {
            broadcast_roster(state, group_id, roster);
        }
    }

    /// Evict a disconnected device from all active rooms and broadcast updated rosters.
    pub async fn evict_device_and_broadcast(&self, state: &AppState, device_id: DeviceId) {
        let results = self.evict_device(device_id, "disconnect");
        let max_frame = state.config.gateway.max_frame_bytes;
        for (group_id, notices, roster) in results {
            for (recipient, ev) in notices {
                let env = make_envelope(Bytes::new(), envelope::Body::MemberEvicted(ev));
                if let Ok(frame) = encode_envelope(&env, max_frame) {
                    let _ = state.hub.try_send(recipient, frame);
                }
            }
            if let Some(roster) = roster {
                broadcast_roster(state, group_id, roster);
            }
        }
    }

    /// Return the current [`proto::RoomRoster`] for `group_id`.
    #[must_use]
    pub fn room_roster(&self, group_id: ConversationId) -> Option<proto::RoomRoster> {
        self.rooms
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&group_id)
            .map(SfuRoom::build_roster)
    }

    /// Return a summary [`RoomSnapshot`] for `group_id`.
    #[must_use]
    pub fn room_snapshot(&self, group_id: ConversationId) -> Option<RoomSnapshot> {
        self.rooms
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&group_id)
            .map(SfuRoom::snapshot)
    }

    /// Return the active speaker `(account_id, device_id)` in `group_id`, if any.
    #[must_use]
    pub fn active_speaker(&self, group_id: ConversationId) -> Option<(AccountId, DeviceId)> {
        self.rooms
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&group_id)
            .and_then(SfuRoom::active_speaker)
    }

    /// Return the session ID for `device_id` inside `group_id`, if joined.
    #[must_use]
    pub fn session_of_device(
        &self,
        group_id: ConversationId,
        device_id: DeviceId,
    ) -> Option<SessionId> {
        self.rooms
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&group_id)
            .and_then(|r| r.session_of_device(device_id))
    }

    /// Return all connected device IDs currently in `group_id`.
    #[must_use]
    pub fn room_devices(&self, group_id: ConversationId) -> Vec<DeviceId> {
        self.rooms
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&group_id)
            .map(SfuRoom::devices)
            .unwrap_or_default()
    }

    /// Total number of active rooms on this node.
    #[must_use]
    pub fn active_room_count(&self) -> usize {
        self.rooms.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Total number of active peer sessions across all rooms.
    #[must_use]
    pub fn active_peer_count(&self) -> usize {
        self.rooms
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|r| r.peers.len())
            .sum()
    }

    /// Total number of active published tracks across all rooms.
    #[must_use]
    pub fn active_track_count(&self) -> usize {
        self.rooms
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .flat_map(|r| r.peers.values())
            .map(|p| p.tracks.len())
            .sum()
    }

    /// Total cached packets held across all room NACK caches.
    #[must_use]
    pub fn total_nack_entries(&self) -> usize {
        self.rooms
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .flat_map(|r| r.nack_caches.values())
            .map(NackCache::len)
            .sum()
    }

    /// Accept an SDP offer on the embedded `Str0mMediaEngine` and return the SDP answer.
    pub fn accept_sdp_offer(
        &self,
        session: SessionId,
        sdp_offer: &str,
        now: Instant,
    ) -> Result<String, MediaEngineError> {
        let mut guard = self.media_engine.lock().unwrap_or_else(|e| e.into_inner());
        let Some(engine) = guard.as_mut() else {
            return Err(MediaEngineError::Internal(
                "SFU media engine disabled".into(),
            ));
        };
        engine.accept_offer(session, sdp_offer, now)
    }

    fn process_udp_datagram(
        &self,
        from: SocketAddr,
        to: SocketAddr,
        bytes: &[u8],
        now: Instant,
        now_ms: u64,
    ) -> Vec<(SocketAddr, Vec<u8>)> {
        let mut transmits = Vec::new();
        let events = {
            let mut guard = self.media_engine.lock().unwrap_or_else(|e| e.into_inner());
            let Some(engine) = guard.as_mut() else {
                return transmits;
            };
            if engine.handle_datagram(from, to, bytes, now).is_err() {
                return transmits;
            }
            let mut evs = Vec::new();
            while let Some(ev) = engine.poll_event() {
                evs.push(ev);
            }
            evs
        };

        self.dispatch_media_events(events, now, now_ms, &mut transmits);
        transmits
    }

    fn process_timeouts(&self, now: Instant, now_ms: u64) -> Vec<(SocketAddr, Vec<u8>)> {
        let mut transmits = Vec::new();
        let events = {
            let mut guard = self.media_engine.lock().unwrap_or_else(|e| e.into_inner());
            let Some(engine) = guard.as_mut() else {
                return transmits;
            };
            let _ = engine.handle_timeout(now);
            let mut evs = Vec::new();
            while let Some(ev) = engine.poll_event() {
                evs.push(ev);
            }
            evs
        };

        self.dispatch_media_events(events, now, now_ms, &mut transmits);
        transmits
    }

    fn dispatch_media_events(
        &self,
        events: Vec<MediaEvent>,
        now: Instant,
        now_ms: u64,
        transmits: &mut Vec<(SocketAddr, Vec<u8>)>,
    ) {
        for ev in events {
            match ev {
                MediaEvent::Transmit { to, bytes, .. } => transmits.push((to, bytes)),
                MediaEvent::MediaIn { session, packet } => {
                    let group_id = self
                        .session_to_room
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&session)
                        .copied();
                    let Some(group_id) = group_id else {
                        continue;
                    };
                    let outcome =
                        self.forward_opaque_packet_with_pli(group_id, session, &packet, now_ms);
                    let mut guard = self.media_engine.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(engine) = guard.as_mut() {
                        for (target_session, fwd) in outcome.targets {
                            let _ = engine.forward_rtp(target_session, &fwd, now);
                        }
                        for pli in outcome.pli_requests {
                            let _ = engine.request_keyframe(
                                pli.publisher_session,
                                &pli.mid,
                                pli.rid.as_deref(),
                                now,
                            );
                        }
                        while let Some(MediaEvent::Transmit { to, bytes, .. }) = engine.poll_event()
                        {
                            transmits.push((to, bytes));
                        }
                    }
                }
                MediaEvent::KeyframeRequest { session, mid, rid } => {
                    let mut guard = self.media_engine.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(engine) = guard.as_mut() {
                        let _ = engine.request_keyframe(session, &mid, rid.as_deref(), now);
                        while let Some(MediaEvent::Transmit { to, bytes, .. }) = engine.poll_event()
                        {
                            transmits.push((to, bytes));
                        }
                    }
                }
                MediaEvent::BandwidthEstimate { .. }
                | MediaEvent::IceConnected { .. }
                | MediaEvent::IceDisconnected { .. }
                | MediaEvent::Timeout(_) => {}
            }
        }
    }
}

/// Handle for a running SFU UDP media listener task.
pub struct SfuServerHandle {
    /// Bound local UDP socket address.
    pub addr: SocketAddr,
    task: JoinHandle<()>,
}

impl SfuServerHandle {
    /// Wait for the SFU UDP listener task to terminate after shutdown is signalled.
    pub async fn stop(self) {
        let _ = self.task.await;
    }
}

/// Bind the SFU UDP media socket and spawn its cooperative sans-I/O driver loop.
pub async fn spawn_udp_listener(
    config: &SfuConfig,
    manager: Arc<SfuRoomManager>,
    clock: Arc<dyn stentor_core::Clock>,
    shutdown: CancellationToken,
) -> Result<SfuServerHandle, ServerError> {
    let socket = UdpSocket::bind(&config.listen_udp).await?;
    let addr = socket.local_addr()?;
    info!(%addr, "SFU UDP media listener bound");

    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; SFU_UDP_BUFFER_BYTES];
        let mut tick = tokio::time::interval(Duration::from_millis(50));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = shutdown.cancelled() => {
                    debug!("SFU UDP listener shutting down");
                    break;
                }
                _ = tick.tick() => {
                    let out = manager.process_timeouts(Instant::now(), clock.now_ms());
                    for (to, bytes) in out {
                        let _ = socket.send_to(&bytes, to).await;
                    }
                }
                recv = socket.recv_from(&mut buf) => {
                    let Ok((n, from)) = recv else {
                        continue;
                    };
                    let out = manager.process_udp_datagram(from, addr, &buf[..n], Instant::now(), clock.now_ms());
                    for (to, bytes) in out {
                        let _ = socket.send_to(&bytes, to).await;
                    }
                }
            }
        }
    });

    Ok(SfuServerHandle { addr, task })
}

fn send_ws_error(
    state: &AppState,
    dest_device: DeviceId,
    req_id: Bytes,
    code: proto::ErrorCode,
    message: impl Into<String>,
) {
    let env = make_envelope(
        req_id,
        envelope::Body::Error(proto::Error {
            code: code as i32,
            message: message.into(),
            retryable: false,
            retry_after_ms: 0,
        }),
    );
    if let Ok(frame) = encode_envelope(&env, state.config.gateway.max_frame_bytes) {
        let _ = state.hub.try_send(dest_device, frame);
    }
}

fn broadcast_roster(state: &AppState, group_id: ConversationId, roster: proto::RoomRoster) {
    let recipients = state.sfu.room_devices(group_id);
    if recipients.is_empty() {
        return;
    }
    let env = make_envelope(Bytes::new(), envelope::Body::RoomRoster(roster));
    let Ok(frame) = encode_envelope(&env, state.config.gateway.max_frame_bytes) else {
        return;
    };
    for dev in recipients {
        let _ = state.hub.try_send(dev, frame.clone());
    }
}

/// Handle WebSocket `GroupCallJoin` with MLS group-membership admission control.
pub async fn handle_ws_group_call_join(
    state: &AppState,
    account_id: AccountId,
    device_id: DeviceId,
    req_id: Bytes,
    msg: proto::GroupCallJoin,
) {
    let group_id = match validate_uuid_bytes("group_id", &msg.group_id) {
        Ok(b) => ConversationId::from_bytes(b),
        Err(err) => {
            send_ws_error(
                state,
                device_id,
                req_id,
                proto::ErrorCode::InvalidFrame,
                err.to_string(),
            );
            return;
        }
    };

    match state
        .sfu
        .join_room_checked(
            state.storage.as_ref(),
            group_id,
            account_id,
            device_id,
            msg.mls_epoch,
            msg.audio_enabled,
            msg.video_enabled,
        )
        .await
    {
        Ok((_session, roster)) => {
            debug!(
                group = %Redacted(group_id.as_bytes()),
                device = %Redacted(device_id.as_bytes()),
                "peer joined SFU room"
            );
            broadcast_roster(state, group_id, roster);
        }
        Err(SfuError::Forbidden) => {
            send_ws_error(
                state,
                device_id,
                req_id,
                proto::ErrorCode::Forbidden,
                "not a member of group call",
            );
        }
        Err(SfuError::RoomFull | SfuError::RoomLimitReached) => {
            send_ws_error(
                state,
                device_id,
                req_id,
                proto::ErrorCode::RateLimited,
                "group call room capacity reached",
            );
        }
        Err(err) => {
            send_ws_error(
                state,
                device_id,
                req_id,
                proto::ErrorCode::InvalidFrame,
                err.to_string(),
            );
        }
    }
}

/// Handle WebSocket `GroupCallLeave`.
pub async fn handle_ws_group_call_leave(
    state: &AppState,
    _account_id: AccountId,
    device_id: DeviceId,
    req_id: Bytes,
    msg: proto::GroupCallLeave,
) {
    let group_id = match validate_uuid_bytes("group_id", &msg.group_id) {
        Ok(b) => ConversationId::from_bytes(b),
        Err(err) => {
            send_ws_error(
                state,
                device_id,
                req_id,
                proto::ErrorCode::InvalidFrame,
                err.to_string(),
            );
            return;
        }
    };

    if let Some(roster) = state.sfu.leave_room(group_id, device_id) {
        broadcast_roster(state, group_id, roster);
    }
}

/// Handle WebSocket `GroupCallSignal` (blind to SDP/ICE contents — never logged).
pub async fn handle_ws_group_call_signal(
    state: &AppState,
    _account_id: AccountId,
    device_id: DeviceId,
    req_id: Bytes,
    msg: proto::GroupCallSignal,
) {
    let group_id = match validate_uuid_bytes("group_id", &msg.group_id) {
        Ok(b) => ConversationId::from_bytes(b),
        Err(err) => {
            send_ws_error(
                state,
                device_id,
                req_id,
                proto::ErrorCode::InvalidFrame,
                err.to_string(),
            );
            return;
        }
    };

    let Some(session) = state.sfu.session_of_device(group_id, device_id) else {
        send_ws_error(
            state,
            device_id,
            req_id,
            proto::ErrorCode::Forbidden,
            "must join group call room before signaling",
        );
        return;
    };

    let kind = proto::GroupCallSignalKind::try_from(msg.kind)
        .unwrap_or(proto::GroupCallSignalKind::Unspecified);
    match kind {
        proto::GroupCallSignalKind::Offer | proto::GroupCallSignalKind::Renegotiate => {
            match state
                .sfu
                .accept_sdp_offer(session, &msg.sdp_or_candidate, Instant::now())
            {
                Ok(answer_sdp) => {
                    let reply = make_envelope(
                        req_id,
                        envelope::Body::GroupCallSignal(proto::GroupCallSignal {
                            group_id: Bytes::from(group_id.to_vec()),
                            kind: proto::GroupCallSignalKind::Answer as i32,
                            sdp_or_candidate: answer_sdp,
                            mls_epoch: msg.mls_epoch,
                        }),
                    );
                    if let Ok(frame) = encode_envelope(&reply, state.config.gateway.max_frame_bytes)
                    {
                        let _ = state.hub.try_send(device_id, frame);
                    }
                }
                Err(err) => {
                    send_ws_error(
                        state,
                        device_id,
                        req_id,
                        proto::ErrorCode::InvalidFrame,
                        err.to_string(),
                    );
                }
            }
        }
        proto::GroupCallSignalKind::Answer | proto::GroupCallSignalKind::IceCandidate => {
            // Trickle ICE candidates and client answers accepted silently (no SDP/ICE logging).
        }
        proto::GroupCallSignalKind::Unspecified => {
            send_ws_error(
                state,
                device_id,
                req_id,
                proto::ErrorCode::InvalidFrame,
                "unspecified group call signal kind",
            );
        }
    }
}

/// Handle WebSocket `TrackPublish`.
pub async fn handle_ws_track_publish(
    state: &AppState,
    _account_id: AccountId,
    device_id: DeviceId,
    req_id: Bytes,
    msg: proto::TrackPublish,
) {
    let group_id = match validate_uuid_bytes("group_id", &msg.group_id) {
        Ok(b) => ConversationId::from_bytes(b),
        Err(err) => {
            send_ws_error(
                state,
                device_id,
                req_id,
                proto::ErrorCode::InvalidFrame,
                err.to_string(),
            );
            return;
        }
    };

    let kind = match proto_track_kind_to_core(msg.kind) {
        Ok(k) => k,
        Err(err) => {
            send_ws_error(
                state,
                device_id,
                req_id,
                proto::ErrorCode::InvalidFrame,
                err.to_string(),
            );
            return;
        }
    };

    let layers: Vec<(String, SimulcastLayer)> = msg
        .layers
        .into_iter()
        .filter_map(|spec| proto_layer_to_core(spec.layer).map(|l| (spec.rid, l)))
        .collect();

    let track = PublishedTrack {
        mid: msg.mid,
        kind,
        enabled: msg.enabled,
        layers,
        content_hint: msg.content_hint,
    };

    match state.sfu.publish_track(group_id, device_id, track) {
        Ok(roster) => broadcast_roster(state, group_id, roster),
        Err(SfuError::RoomNotFound | SfuError::PeerNotFound) => {
            send_ws_error(
                state,
                device_id,
                req_id,
                proto::ErrorCode::Forbidden,
                "must join group call room before publishing tracks",
            );
        }
        Err(err) => {
            send_ws_error(
                state,
                device_id,
                req_id,
                proto::ErrorCode::InvalidFrame,
                err.to_string(),
            );
        }
    }
}

/// Handle WebSocket `SubscriptionUpdate`.
pub async fn handle_ws_subscription_update(
    state: &AppState,
    _account_id: AccountId,
    device_id: DeviceId,
    req_id: Bytes,
    msg: proto::SubscriptionUpdate,
) {
    let group_id = match validate_uuid_bytes("group_id", &msg.group_id) {
        Ok(b) => ConversationId::from_bytes(b),
        Err(err) => {
            send_ws_error(
                state,
                device_id,
                req_id,
                proto::ErrorCode::InvalidFrame,
                err.to_string(),
            );
            return;
        }
    };

    let mut prefs = Vec::with_capacity(msg.subscriptions.len());
    for sub in msg.subscriptions {
        let target_dev = match validate_uuid_bytes("target_device", &sub.target_device) {
            Ok(b) => DeviceId::from_bytes(b),
            Err(err) => {
                send_ws_error(
                    state,
                    device_id,
                    req_id,
                    proto::ErrorCode::InvalidFrame,
                    err.to_string(),
                );
                return;
            }
        };
        prefs.push((
            target_dev,
            sub.mid,
            proto_layer_to_core(sub.max_layer),
            sub.pinned,
        ));
    }

    let last_n = (msg.last_n > 0).then_some(msg.last_n as usize);
    match state
        .sfu
        .update_subscription(group_id, device_id, last_n, prefs, state.clock.now_ms())
    {
        Ok(plis) => {
            let mut guard = state
                .sfu
                .media_engine
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(engine) = guard.as_mut() {
                let now = Instant::now();
                for pli in plis {
                    let _ = engine.request_keyframe(
                        pli.publisher_session,
                        &pli.mid,
                        pli.rid.as_deref(),
                        now,
                    );
                }
            }
        }
        Err(SfuError::RoomNotFound | SfuError::PeerNotFound) => {
            send_ws_error(
                state,
                device_id,
                req_id,
                proto::ErrorCode::Forbidden,
                "must join group call room before updating subscriptions",
            );
        }
        Err(err) => {
            send_ws_error(
                state,
                device_id,
                req_id,
                proto::ErrorCode::InvalidFrame,
                err.to_string(),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stentor_storage::{MailboxStore, SqliteStorage};
    use str0m::media::{Direction, MediaKind};

    fn test_config() -> SfuConfig {
        SfuConfig {
            enabled: true,
            listen_udp: "127.0.0.1:0".into(),
            public_ip: "127.0.0.1".into(),
            max_rooms: 8,
            max_participants_per_room: 50,
            last_n: 2,
            nack_cache_packets: 4,
            sframe_epoch_grace_ms: 5_000,
            pli_cooldown_ms: 250,
        }
    }

    fn make_video_pkt(
        mid: &str,
        rid: Option<&str>,
        seq_no: u64,
        is_keyframe: bool,
        payload: &[u8],
    ) -> ForwardedRtp {
        ForwardedRtp {
            mid: mid.to_string(),
            rid: rid.map(str::to_string),
            payload_type: 96,
            seq_no,
            rtp_time: u32::try_from(seq_no * 3000).unwrap_or(0),
            marker: true,
            metadata: FrameMetadata {
                is_keyframe,
                temporal_id: Some(0),
                spatial_id: match rid {
                    Some("l") => Some(0),
                    Some("m") => Some(1),
                    Some("h") => Some(2),
                    _ => None,
                },
                end_of_frame: true,
                ..Default::default()
            },
            payload: payload.to_vec(),
        }
    }

    fn make_audio_pkt(
        mid: &str,
        seq_no: u64,
        audio_level: u8,
        voice: bool,
        payload: &[u8],
    ) -> ForwardedRtp {
        ForwardedRtp {
            mid: mid.to_string(),
            rid: None,
            payload_type: 111,
            seq_no,
            rtp_time: u32::try_from(seq_no * 960).unwrap_or(0),
            marker: false,
            metadata: FrameMetadata {
                audio_level: Some(audio_level),
                voice_activity: Some(voice),
                ..Default::default()
            },
            payload: payload.to_vec(),
        }
    }

    #[test]
    fn rfc9626_frame_marking_roundtrip_and_malformed_handling() {
        // Non-scalable 1-byte form.
        let non_scalable = Rfc9626FrameMarking {
            start_of_frame: true,
            end_of_frame: true,
            independent: true,
            discardable: false,
            base_layer_sync: false,
            temporal_id: 0,
            layer_id: None,
            tl0_pic_idx: None,
        };
        let mut buf = [0u8; 4];
        assert_eq!(non_scalable.encode(&mut buf), 1);
        assert_eq!(buf[0], 0b1110_0000);
        assert_eq!(Rfc9626FrameMarking::parse(&buf[..1]), Some(non_scalable));

        // Scalable 3-byte form.
        let scalable = Rfc9626FrameMarking {
            start_of_frame: true,
            end_of_frame: false,
            independent: true,
            discardable: true,
            base_layer_sync: true,
            temporal_id: 5,
            layer_id: Some(2),
            tl0_pic_idx: Some(42),
        };
        assert_eq!(scalable.encode(&mut buf), 3);
        assert_eq!(Rfc9626FrameMarking::parse(&buf[..3]), Some(scalable));

        // Malformed lengths rejected cleanly.
        assert_eq!(Rfc9626FrameMarking::parse(&[]), None);
        assert_eq!(Rfc9626FrameMarking::parse(&[0xE0, 0x01]), None);
        assert_eq!(Rfc9626FrameMarking::parse(&[0xE0, 0x01, 0x02, 0x03]), None);
        // Too-small output buffer returns 0.
        let mut tiny = [0u8; 2];
        assert_eq!(scalable.encode(&mut tiny), 0);

        // ExtensionSerializer integration with str0m ExtensionMap.
        let map = build_sfu_extension_map();
        let uris: Vec<&str> = map.iter().map(|(_, ext)| ext.as_uri()).collect();
        assert!(uris.contains(&RFC9626_FRAME_MARKING_URI));
        assert!(uris.contains(&LEGACY_FRAME_MARKING_URI));
        assert!(uris.contains(&AV1_DEPENDENCY_DESCRIPTOR_URI));
        assert!(uris.contains(&"urn:ietf:params:rtp-hdrext:ssrc-audio-level"));

        let serializer = Rfc9626FrameMarkingSerializer;
        let mut ev = ExtensionValues::default();
        ev.user_values.set(scalable);
        let mut wire = [0u8; 8];
        let written = serializer.write_to(&mut wire, &ev);
        assert_eq!(written, 3);
        let mut ev_out = ExtensionValues::default();
        assert!(serializer.parse_value(&wire[..written], &mut ev_out));
        let meta = extract_frame_metadata(&ev_out);
        assert!(meta.is_keyframe);
        assert_eq!(meta.temporal_id, Some(5));
        assert_eq!(meta.spatial_id, Some(2));
        assert!(meta.discardable);
        assert!(meta.base_layer_sync);
    }

    #[tokio::test]
    async fn room_admission_rejects_non_members_and_accepts_members() {
        use stentor_storage::{AccountRecord, AuthStore};

        let storage = SqliteStorage::connect("sqlite::memory:", 2)
            .await
            .expect("sqlite");
        let group = ConversationId::new_v7();
        let member = AccountId::new_v7();
        let outsider = AccountId::new_v7();
        for (id, username) in [(member, "alice"), (outsider, "mallory")] {
            storage
                .create_account(&AccountRecord {
                    id,
                    username: username.into(),
                    password_hash: "test-hash".into(),
                    totp_secret: None,
                    disabled: false,
                    created_at_ms: 1_000,
                })
                .await
                .expect("create account");
        }
        storage
            .add_conversation_member(group, member, 1_000)
            .await
            .expect("add member");

        let mgr = SfuRoomManager::new(test_config());
        let err = mgr
            .join_room_checked(
                &storage,
                group,
                outsider,
                DeviceId::new_v7(),
                1,
                true,
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(err, SfuError::Forbidden);
        assert_eq!(mgr.active_peer_count(), 0);

        let (session, roster) = mgr
            .join_room_checked(&storage, group, member, DeviceId::new_v7(), 1, true, true)
            .await
            .expect("member admitted");
        assert!(session.0 > 0);
        assert_eq!(roster.participants.len(), 1);
        assert_eq!(mgr.active_peer_count(), 1);
    }

    #[test]
    fn opaque_rtp_forwarding_preserves_payload_verbatim() {
        let mgr = SfuRoomManager::new(test_config());
        let group = ConversationId::new_v7();
        let d1 = DeviceId::new_v7();
        let d2 = DeviceId::new_v7();
        let (s1, _) = mgr
            .join_room(group, AccountId::new_v7(), d1, 1, true, true)
            .expect("p1");
        let (s2, _) = mgr
            .join_room(group, AccountId::new_v7(), d2, 1, true, true)
            .expect("p2");

        // Arbitrary opaque SFrame-like ciphertext bytes (not valid Opus/VP8/AV1).
        let opaque = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0xFF, 0x42, 0x7F, 0x13, 0x37];
        let pkt = make_video_pkt("video0", None, 1, true, &opaque);
        let forwarded = mgr.forward_opaque_packet(group, s1, &pkt, 1_000);
        assert_eq!(forwarded.len(), 1);
        assert_eq!(forwarded[0].0, s2);
        assert_eq!(forwarded[0].1.payload, opaque);
    }

    #[test]
    fn simulcast_switches_on_keyframe_and_rate_limits_pli() {
        let mgr = SfuRoomManager::new(test_config());
        let group = ConversationId::new_v7();
        let d_pub = DeviceId::new_v7();
        let d_sub = DeviceId::new_v7();
        let (s_pub, _) = mgr
            .join_room(group, AccountId::new_v7(), d_pub, 1, true, true)
            .expect("pub");
        let (s_sub, _) = mgr
            .join_room(group, AccountId::new_v7(), d_sub, 1, true, true)
            .expect("sub");

        mgr.publish_track(
            group,
            d_pub,
            PublishedTrack {
                mid: "cam".into(),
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
        .expect("publish");

        // Subscriber initially caps at Low.
        let _ = mgr
            .update_subscription(
                group,
                d_sub,
                Some(2),
                vec![(d_pub, "cam".into(), Some(SimulcastLayer::Low), false)],
                1_000,
            )
            .expect("sub low");

        // Keyframe on Low establishes active layer = Low.
        let out = mgr.forward_opaque_packet_with_pli(
            group,
            s_pub,
            &make_video_pkt("cam", Some("l"), 1, true, b"low-kf"),
            1_010,
        );
        assert_eq!(out.targets.len(), 1);
        assert_eq!(out.targets[0].0, s_sub);
        assert_eq!(out.targets[0].1.payload, b"low-kf");

        // Switch request to High triggers PLI (outside cooldown of 250ms from 1000 -> 1300).
        let plis = mgr
            .update_subscription(
                group,
                d_sub,
                Some(2),
                vec![(d_pub, "cam".into(), Some(SimulcastLayer::High), false)],
                1_300,
            )
            .expect("sub high");
        assert_eq!(plis.len(), 1);
        assert_eq!(plis[0].rid.as_deref(), Some("h"));

        // Delta frame on High MUST NOT switch yet; PLI cooldown suppresses duplicate.
        let delta_high = mgr.forward_opaque_packet_with_pli(
            group,
            s_pub,
            &make_video_pkt("cam", Some("h"), 2, false, b"high-delta"),
            1_350,
        );
        assert!(delta_high.targets.is_empty());
        assert!(delta_high.pli_requests.is_empty());

        // Keyframe on High switches cleanly!
        let kf_high = mgr.forward_opaque_packet_with_pli(
            group,
            s_pub,
            &make_video_pkt("cam", Some("h"), 3, true, b"high-kf"),
            1_400,
        );
        assert_eq!(kf_high.targets.len(), 1);
        assert_eq!(kf_high.targets[0].1.payload, b"high-kf");

        // Subsequent Low frames are no longer forwarded.
        let after_low = mgr.forward_opaque_packet(
            group,
            s_pub,
            &make_video_pkt("cam", Some("l"), 4, false, b"low-after"),
            1_450,
        );
        assert!(after_low.is_empty());
    }

    #[test]
    fn last_n_cap_active_speaker_and_screen_share_prioritization() {
        let mut cfg = test_config();
        cfg.last_n = 2;
        let mgr = SfuRoomManager::new(cfg);
        let group = ConversationId::new_v7();

        let d_sub = DeviceId::new_v7();
        let d_a = DeviceId::new_v7();
        let d_b = DeviceId::new_v7();
        let d_c = DeviceId::new_v7();
        let (s_sub, _) = mgr
            .join_room(group, AccountId::new_v7(), d_sub, 1, true, false)
            .expect("sub");
        let a_acc = AccountId::new_v7();
        let c_acc = AccountId::new_v7();
        let (s_a, _) = mgr.join_room(group, a_acc, d_a, 1, true, true).expect("a");
        let (s_b, _) = mgr
            .join_room(group, AccountId::new_v7(), d_b, 1, true, true)
            .expect("b");
        let (s_c, _) = mgr.join_room(group, c_acc, d_c, 1, true, true).expect("c");

        for dev in [d_a, d_b, d_c] {
            mgr.publish_track(
                group,
                dev,
                PublishedTrack {
                    mid: "cam".into(),
                    kind: TrackKind::Video,
                    enabled: true,
                    layers: Vec::new(),
                    content_hint: "motion".into(),
                },
            )
            .expect("cam");
        }
        // C also shares their screen.
        mgr.publish_track(
            group,
            d_c,
            PublishedTrack {
                mid: "screen0".into(),
                kind: TrackKind::Screen,
                enabled: true,
                layers: Vec::new(),
                content_hint: "detail".into(),
            },
        )
        .expect("screen");

        // Initially A and B occupy top-2 camera slots; C's camera is dropped by last-N=2.
        let to_sub =
            |targets: Vec<(SessionId, ForwardedRtp)>| targets.iter().any(|(s, _)| *s == s_sub);
        assert!(to_sub(mgr.forward_opaque_packet(
            group,
            s_a,
            &make_video_pkt("cam", None, 1, true, b"a"),
            1_000,
        )));
        assert!(to_sub(mgr.forward_opaque_packet(
            group,
            s_b,
            &make_video_pkt("cam", None, 1, true, b"b"),
            1_000,
        )));
        assert!(!to_sub(mgr.forward_opaque_packet(
            group,
            s_c,
            &make_video_pkt("cam", None, 1, true, b"c-cam"),
            1_000,
        )));

        // Screen share from C is ALWAYS forwarded even though C is outside camera last-N!
        assert!(to_sub(mgr.forward_opaque_packet(
            group,
            s_c,
            &make_video_pkt("screen0", None, 1, true, b"c-screen"),
            1_000,
        )));

        // C speaks loudly (low dBov = 10) -> promoted to active speaker and enters top-2 cameras.
        let audio_out = mgr.forward_opaque_packet(
            group,
            s_c,
            &make_audio_pkt("audio0", 1, 10, true, b"c-opus"),
            1_100,
        );
        assert!(to_sub(audio_out));
        assert_eq!(mgr.active_speaker(group), Some((c_acc, d_c)));
        assert!(to_sub(mgr.forward_opaque_packet(
            group,
            s_c,
            &make_video_pkt("cam", None, 2, true, b"c-cam-2"),
            1_100,
        )));
        // B is displaced out of top-2 (since C is speaking and A joined before B).
        assert!(!to_sub(mgr.forward_opaque_packet(
            group,
            s_b,
            &make_video_pkt("cam", None, 2, true, b"b-cam-2"),
            1_100,
        )));
        // Keep compiler happy about s_a / a_acc usage.
        assert_ne!(s_a, s_c);
        assert_ne!(a_acc, c_acc);
    }

    #[test]
    fn nack_cache_hit_and_bounded_eviction() {
        let mut cfg = test_config();
        cfg.nack_cache_packets = 3;
        let mgr = SfuRoomManager::new(cfg);
        let group = ConversationId::new_v7();
        let (s1, _) = mgr
            .join_room(
                group,
                AccountId::new_v7(),
                DeviceId::new_v7(),
                1,
                true,
                true,
            )
            .expect("p1");

        for seq in 1..=5u64 {
            let payload = format!("pkt-{seq}");
            mgr.forward_opaque_packet(
                group,
                s1,
                &make_video_pkt("cam", Some("m"), seq, seq == 1, payload.as_bytes()),
                1_000 + seq,
            );
        }

        // Bounded to 3 packets: 1 and 2 evicted; 3, 4, 5 retained.
        assert_eq!(mgr.total_nack_entries(), 3);
        assert!(mgr.lookup_nack(group, s1, "cam", Some("m"), 1).is_none());
        assert!(mgr.lookup_nack(group, s1, "cam", Some("m"), 2).is_none());
        let hit = mgr
            .lookup_nack(group, s1, "cam", Some("m"), 4)
            .expect("seq 4 cached");
        assert_eq!(hit.payload, b"pkt-4");
    }

    #[test]
    fn instant_member_eviction_and_disconnect_leave_zero_lingering_state() {
        let mgr = SfuRoomManager::new(test_config());
        let group = ConversationId::new_v7();
        let acc_victim = AccountId::new_v7();
        let dev_v1 = DeviceId::new_v7();
        let dev_v2 = DeviceId::new_v7();
        let dev_stay = DeviceId::new_v7();

        let (sv1, _) = mgr
            .join_room(group, acc_victim, dev_v1, 1, true, true)
            .expect("v1");
        let (_sv2, _) = mgr
            .join_room(group, acc_victim, dev_v2, 1, true, true)
            .expect("v2");
        let (_ss, _) = mgr
            .join_room(group, AccountId::new_v7(), dev_stay, 1, true, true)
            .expect("stay");

        mgr.publish_track(
            group,
            dev_v1,
            PublishedTrack {
                mid: "cam".into(),
                kind: TrackKind::Video,
                enabled: true,
                layers: Vec::new(),
                content_hint: "motion".into(),
            },
        )
        .expect("pub");
        mgr.forward_opaque_packet(
            group,
            sv1,
            &make_video_pkt("cam", None, 1, true, b"secret-frame"),
            1_000,
        );
        assert_eq!(mgr.total_nack_entries(), 1);

        // Evict account (both devices dropped immediately; both evicted devices and remaining peer notified).
        let (notices, roster) = mgr.evict_member(group, acc_victim, 2, "membership_removed");
        assert_eq!(notices.len(), 4);
        assert!(notices.iter().all(|(_, ev)| ev.new_mls_epoch == 2));
        assert_eq!(notices.iter().filter(|(d, _)| *d == dev_stay).count(), 2);
        assert_eq!(notices.iter().filter(|(d, _)| *d == dev_v1).count(), 1);
        assert_eq!(notices.iter().filter(|(d, _)| *d == dev_v2).count(), 1);
        assert_eq!(roster.expect("roster").participants.len(), 1);
        assert_eq!(mgr.active_peer_count(), 1);
        assert_eq!(mgr.active_track_count(), 0);
        assert_eq!(mgr.total_nack_entries(), 0);
        assert!(mgr.lookup_nack(group, sv1, "cam", None, 1).is_none());

        // Disconnect remaining device -> room completely removed with 0 lingering state.
        let disc = mgr.evict_device(dev_stay, "disconnect");
        assert_eq!(disc.len(), 1);
        assert!(disc[0].2.is_none());
        assert_eq!(mgr.active_room_count(), 0);
        assert_eq!(mgr.active_peer_count(), 0);
        assert_eq!(mgr.active_track_count(), 0);
        assert_eq!(mgr.total_nack_entries(), 0);
    }

    #[test]
    fn str0m_media_engine_negotiates_extensions_and_closes_cleanly() {
        let now = Instant::now();
        let addr: SocketAddr = "127.0.0.1:40000".parse().expect("addr");

        // Build a valid client offer with audio+video and our SFU extensions.
        let mut client = build_sfu_rtc_config(false).build(now);
        let mut sdp_api = client.sdp_api();
        sdp_api.add_media(MediaKind::Audio, Direction::SendRecv, None, None, None);
        sdp_api.add_media(MediaKind::Video, Direction::SendRecv, None, None, None);
        let (offer, _pending) = sdp_api.apply().expect("offer");
        let offer_sdp = offer.to_sdp_string();

        let mut engine = Str0mMediaEngine::new(addr, 16);
        let session = SessionId(42);
        let answer_sdp = engine
            .accept_offer(session, &offer_sdp, now)
            .expect("accept_offer");
        assert!(answer_sdp.contains("m=audio"));
        assert!(answer_sdp.contains("m=video"));
        assert!(
            answer_sdp.contains(RFC9626_FRAME_MARKING_URI),
            "answer SDP missing RFC 9626 URI:\n{answer_sdp}"
        );

        let exts = engine
            .negotiated_extensions(session)
            .expect("negotiated extensions");
        let uris: Vec<&str> = exts.iter().map(|(_, u)| u.as_str()).collect();
        assert!(
            uris.contains(&RFC9626_FRAME_MARKING_URI),
            "missing RFC 9626 URI: {uris:?}"
        );
        assert!(
            uris.contains(&LEGACY_FRAME_MARKING_URI),
            "missing draft-07 URI: {uris:?}"
        );
        assert!(
            uris.contains(&AV1_DEPENDENCY_DESCRIPTOR_URI),
            "missing AV1 DD URI: {uris:?}"
        );
        assert!(uris.contains(&"urn:ietf:params:rtp-hdrext:ssrc-audio-level"));

        assert_eq!(engine.session_count(), 1);
        assert!(engine.is_session_open(session));

        engine.close_session(session);
        assert_eq!(engine.session_count(), 0);
        assert!(!engine.is_session_open(session));
    }
}
