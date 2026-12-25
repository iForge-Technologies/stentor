//! Swappable server-side WebRTC media engine contract (ADR-0005, ADR-0015).
//!
//! All SFU implementations operate strictly on opaque (typically SFrame-encrypted)
//! RTP payload bytes and cleartext RTP header extension metadata. Media payloads
//! MUST never be decoded by a [`MediaEngine`].

use std::net::SocketAddr;
use std::time::Instant;
use thiserror::Error;

/// Opaque identifier for a peer WebRTC session inside an SFU room.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, PartialOrd, Ord)]
pub struct SessionId(pub u128);

/// Logical media track kind carried over an SFU session.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum TrackKind {
    /// Audio track (e.g., Opus).
    Audio,
    /// Camera video track (simulcast-capable).
    Video,
    /// Screen-share video track (prioritized over camera downscaling).
    Screen,
}

/// Discrete simulcast spatial/quality tier.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, PartialOrd, Ord)]
pub enum SimulcastLayer {
    /// Low tier (~180p).
    Low,
    /// Mid tier (~360p).
    Mid,
    /// High tier (~720p).
    High,
}

/// Cleartext forwarding hints extracted from RTP header extensions without decoding media.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FrameMetadata {
    /// RFC 9626 / draft-07 Video Frame Marking or AV1 DD keyframe/independent marker.
    pub is_keyframe: bool,
    /// Temporal layer ID (`0..=7`), if signaled.
    pub temporal_id: Option<u8>,
    /// Spatial / decode-target layer ID, if signaled.
    pub spatial_id: Option<u8>,
    /// RFC 6464 audio level (`0..=127` dBov; lower values are louder) for active-speaker selection.
    pub audio_level: Option<u8>,
    /// Optional RFC 6464 voice activity flag.
    pub voice_activity: Option<bool>,
    /// True if RFC 9626 Frame Marking marked this packet as end-of-frame.
    pub end_of_frame: bool,
    /// True if RFC 9626 Frame Marking marked this packet as discardable.
    pub discardable: bool,
    /// True if RFC 9626 Frame Marking marked this packet as base-layer sync.
    pub base_layer_sync: bool,
    /// True if an AV1 Dependency Descriptor extension was present and preserved.
    pub has_dependency_descriptor: bool,
}

/// Forwarded RTP packet carrying opaque (possibly SFrame-encrypted) payload bytes.
#[derive(Clone, Debug)]
pub struct ForwardedRtp {
    /// Media identification (`mid`) string from SDP.
    pub mid: String,
    /// Optional simulcast restriction ID (`rid`), e.g. `"l"`, `"m"`, `"h"`.
    pub rid: Option<String>,
    /// RTP payload type.
    pub payload_type: u8,
    /// Extended RTP sequence number.
    pub seq_no: u64,
    /// RTP timestamp.
    pub rtp_time: u32,
    /// RTP marker bit.
    pub marker: bool,
    /// Cleartext header extension metadata used for selective forwarding.
    pub metadata: FrameMetadata,
    /// Opaque media payload bytes (never decoded by the SFU).
    pub payload: Vec<u8>,
}

/// High-level events produced by polling a [`MediaEngine`].
#[derive(Debug)]
pub enum MediaEvent {
    /// Outbound UDP datagram (ICE/DTLS/SRTP/SRTCP) to send on the SFU socket.
    Transmit {
        /// Destination peer address.
        to: SocketAddr,
        /// Source local address.
        from: SocketAddr,
        /// Serialized packet bytes.
        bytes: Vec<u8>,
    },
    /// Inbound opaque RTP packet received from a peer session.
    MediaIn {
        /// Originating peer session.
        session: SessionId,
        /// Opaque RTP packet + cleartext metadata.
        packet: ForwardedRtp,
    },
    /// Downstream subscriber requested a keyframe (PLI/FIR).
    KeyframeRequest {
        /// Session that sent the PLI/FIR.
        session: SessionId,
        /// Track media ID.
        mid: String,
        /// Optional simulcast RID.
        rid: Option<String>,
    },
    /// Updated TWCC/BWE estimate for a peer session (bits per second).
    BandwidthEstimate {
        /// Peer session.
        session: SessionId,
        /// Estimated available bitrate in bps.
        bps: u64,
    },
    /// Peer ICE/DTLS transport reached connected state.
    IceConnected {
        /// Peer session.
        session: SessionId,
    },
    /// Peer ICE/DTLS transport disconnected or closed.
    IceDisconnected {
        /// Peer session.
        session: SessionId,
    },
    /// Next instant at which [`MediaEngine::handle_timeout`] must be invoked.
    Timeout(Instant),
}

/// Errors returned by a [`MediaEngine`] implementation.
#[derive(Debug, Error)]
pub enum MediaEngineError {
    /// Peer session identifier is unknown or already closed.
    #[error("unknown media session: {0:?}")]
    UnknownSession(SessionId),
    /// SDP offer/answer negotiation failed.
    #[error("SDP negotiation failed: {0}")]
    Sdp(String),
    /// Datagram rejected as malformed or unroutable.
    #[error("invalid datagram: {0}")]
    InvalidDatagram(String),
    /// Track or simulcast stream is unavailable for writing.
    #[error("track unavailable: {0}")]
    TrackUnavailable(String),
    /// Configured capacity bound reached.
    #[error("media engine capacity reached: {0}")]
    CapacityExceeded(String),
    /// Underlying media stack error.
    #[error("media engine error: {0}")]
    Internal(String),
}

/// Swappable server-side sans-I/O WebRTC media engine (implemented with `str0m` in Phase 7).
pub trait MediaEngine: Send {
    /// Accept a peer's SDP offer and return the generated SDP answer.
    fn accept_offer(
        &mut self,
        session: SessionId,
        sdp_offer: &str,
        now: Instant,
    ) -> Result<String, MediaEngineError>;

    /// Feed an inbound UDP datagram into the engine.
    fn handle_datagram(
        &mut self,
        from: SocketAddr,
        to: SocketAddr,
        bytes: &[u8],
        now: Instant,
    ) -> Result<(), MediaEngineError>;

    /// Advance timers (ICE, DTLS, NACK, TWCC, keepalives).
    fn handle_timeout(&mut self, now: Instant) -> Result<(), MediaEngineError>;

    /// Forward an opaque RTP packet to `target` without decoding its payload.
    fn forward_rtp(
        &mut self,
        target: SessionId,
        packet: &ForwardedRtp,
        now: Instant,
    ) -> Result<(), MediaEngineError>;

    /// Request a keyframe (PLI/FIR) from `source` for the given `mid` / optional `rid`.
    fn request_keyframe(
        &mut self,
        source: SessionId,
        mid: &str,
        rid: Option<&str>,
        now: Instant,
    ) -> Result<(), MediaEngineError>;

    /// Drain the next pending [`MediaEvent`], if any.
    fn poll_event(&mut self) -> Option<MediaEvent>;

    /// Tear down all transport state and tracks for `session`.
    fn close_session(&mut self, session: SessionId);
}
