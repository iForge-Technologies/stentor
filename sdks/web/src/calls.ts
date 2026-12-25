/**
 * WebRTC 1:1 call signaling types, ephemeral TURN credential helper, and
 * `RTCPeerConnection` session wrapper for Stentor Phase 6.
 *
 * Blind-server invariant: SDP offers/answers, ICE candidates, and DTLS
 * fingerprints travel strictly inside E2EE `CallSignal.ciphertext`. This
 * module never sends SDP or media metadata to REST endpoints.
 */

/** Server TURNS listener topology matching `stentor_core::config::TurnsMode`. */
export type TurnsMode =
  | "port_5349"
  | "dedicated_ip_443"
  | "external_sni_mux"
  | "off";

/** ICE transport policy supported by `RTCPeerConnection`. */
export type CallIcePolicy = "all" | "relay";

/** Logical media kind for a 1:1 call. */
export type CallMediaKind = "audio" | "video";

/** High-level UI state of a 1:1 call session. */
export type CallUiState =
  | "idle"
  | "outgoing"
  | "incoming"
  | "connecting"
  | "active"
  | "ended";

/** Requested local media capture flags. */
export interface CallMediaConstraints {
  audio: boolean;
  video: boolean;
}

/**
 * Response body returned by `POST /v1/calls/turn-credentials`.
 * Mirrors `stentor::server::calls::TurnCredentialsResponse`.
 */
export interface TurnCredentialsResponse {
  uris: string[];
  username: string;
  password: string;
  ttl_secs: number;
  expires_at_secs: number;
  turns_mode: TurnsMode | string;
}

/** Optional overrides for {@link fetchTurnCredentials}. */
export interface FetchTurnCredentialsOptions {
  signal?: AbortSignal;
  fetchImpl?: typeof fetch;
}

/** Event callbacks emitted by {@link StentorCallSession}. */
export interface StentorCallCallbacks {
  onIceCandidate?: (candidate: RTCIceCandidateInit) => void;
  onRemoteStream?: (stream: MediaStream) => void;
  onLocalStream?: (stream: MediaStream) => void;
  onConnectionStateChange?: (state: RTCPeerConnectionState) => void;
  onUiStateChange?: (state: CallUiState) => void;
}

/**
 * Convert a server {@link TurnCredentialsResponse} into browser
 * `RTCIceServer[]` entries ready for `RTCPeerConnection`.
 */
export function turnCredentialsToIceServers(
  creds: TurnCredentialsResponse
): RTCIceServer[] {
  if (!creds.uris.length) {
    return [];
  }
  return [
    {
      urls: creds.uris,
      username: creds.username,
      credential: creds.password,
    },
  ];
}

/**
 * Fetch short-lived ephemeral STUN/TURN credentials from
 * `POST /v1/calls/turn-credentials` (RFC 5766 / draft-uberti-behave-turn-rest).
 */
export async function fetchTurnCredentials(
  httpUrl: string,
  token: string,
  opts: FetchTurnCredentialsOptions = {}
): Promise<TurnCredentialsResponse> {
  if (!token) {
    throw new Error("fetchTurnCredentials requires a bearer device token");
  }
  const fetchFn = opts.fetchImpl ?? fetch;
  const base = httpUrl.replace(/\/$/, "");
  const res = await fetchFn(`${base}/v1/calls/turn-credentials`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    },
    signal: opts.signal,
  });
  if (!res.ok) {
    throw new Error(
      `turn-credentials request failed (${res.status}): ${await res.text()}`
    );
  }
  return (await res.json()) as TurnCredentialsResponse;
}

/**
 * Browser `RTCPeerConnection` wrapper managing local/remote media tracks,
 * trickle ICE buffering, ICE restart, mute/camera toggles, and clean teardown.
 */
export class StentorCallSession {
  public onIceCandidate?: (candidate: RTCIceCandidateInit) => void;
  public onRemoteStream?: (stream: MediaStream) => void;
  public onLocalStream?: (stream: MediaStream) => void;
  public onConnectionStateChange?: (state: RTCPeerConnectionState) => void;
  public onUiStateChange?: (state: CallUiState) => void;

  private pc: RTCPeerConnection | null = null;
  private local: MediaStream | null = null;
  private remote: MediaStream | null = null;
  private pendingCandidates: RTCIceCandidateInit[] = [];
  private state: CallUiState = "idle";
  private lastConnectionState: RTCPeerConnectionState = "new";
  private closed = false;

  constructor(callbacks: StentorCallCallbacks = {}) {
    this.onIceCandidate = callbacks.onIceCandidate;
    this.onRemoteStream = callbacks.onRemoteStream;
    this.onLocalStream = callbacks.onLocalStream;
    this.onConnectionStateChange = callbacks.onConnectionStateChange;
    this.onUiStateChange = callbacks.onUiStateChange;
  }

  public get peerConnection(): RTCPeerConnection | null {
    return this.pc;
  }

  public get localStream(): MediaStream | null {
    return this.local;
  }

  public get remoteStream(): MediaStream | null {
    return this.remote;
  }

  public get connectionState(): RTCPeerConnectionState {
    return this.pc ? this.pc.connectionState : this.lastConnectionState;
  }

  public get uiState(): CallUiState {
    return this.state;
  }

  /**
   * Caller path: acquire local media, create `RTCPeerConnection`, and produce
   * an SDP offer ready to encrypt inside `CallSignal.ciphertext`.
   */
  public async start(
    media: CallMediaConstraints,
    iceServers: RTCIceServer[],
    iceTransportPolicy: CallIcePolicy = "all"
  ): Promise<RTCSessionDescriptionInit> {
    this.assertNotActive();
    this.closed = false;
    this.setUiState("outgoing");
    const pc = this.createPeerConnection(iceServers, iceTransportPolicy);
    try {
      await this.attachLocalMedia(pc, media);
      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      return pc.localDescription ?? offer;
    } catch (err) {
      this.hangup();
      throw err;
    }
  }

  /**
   * Callee path: accept an incoming SDP offer, acquire local media, flush any
   * queued trickle ICE candidates, and produce an SDP answer.
   */
  public async acceptOffer(
    offerSdp: string,
    media: CallMediaConstraints,
    iceServers: RTCIceServer[],
    iceTransportPolicy: CallIcePolicy = "all"
  ): Promise<RTCSessionDescriptionInit> {
    this.assertNotActive();
    this.closed = false;
    this.setUiState("connecting");
    const pc = this.createPeerConnection(iceServers, iceTransportPolicy);
    try {
      await this.attachLocalMedia(pc, media);
      await pc.setRemoteDescription({ type: "offer", sdp: offerSdp });
      await this.flushPendingCandidates(pc);
      const answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);
      return pc.localDescription ?? answer;
    } catch (err) {
      this.hangup();
      throw err;
    }
  }

  /**
   * Caller path: apply the callee's SDP answer and flush any queued trickle
   * ICE candidates.
   */
  public async applyAnswer(answerSdp: string): Promise<void> {
    const pc = this.requirePeerConnection();
    this.setUiState("connecting");
    await pc.setRemoteDescription({ type: "answer", sdp: answerSdp });
    await this.flushPendingCandidates(pc);
  }

  /**
   * Add a trickle ICE candidate, queueing it until `remoteDescription` is set.
   */
  public async addIceCandidate(candidate: RTCIceCandidateInit): Promise<void> {
    if (this.closed) {
      return;
    }
    if (!this.pc || !this.pc.remoteDescription) {
      this.pendingCandidates.push(candidate);
      return;
    }
    await this.pc.addIceCandidate(candidate);
  }

  /**
   * Trigger an ICE restart (e.g. after Wi-Fi <-> cellular handoff) by creating
   * a fresh offer with `{ iceRestart: true }`.
   */
  public async restartIce(): Promise<RTCSessionDescriptionInit> {
    const pc = this.requirePeerConnection();
    const offer = await pc.createOffer({ iceRestart: true });
    await pc.setLocalDescription(offer);
    return pc.localDescription ?? offer;
  }

  /** Mute or unmute all local audio tracks. */
  public setAudioEnabled(enabled: boolean): void {
    if (!this.local) return;
    for (const track of this.local.getAudioTracks()) {
      track.enabled = enabled;
    }
  }

  /** Enable or disable all local video tracks. */
  public setVideoEnabled(enabled: boolean): void {
    if (!this.local) return;
    for (const track of this.local.getVideoTracks()) {
      track.enabled = enabled;
    }
  }

  /** Collect WebRTC stats from the active `RTCPeerConnection`. */
  public async getStats(): Promise<RTCStatsReport | null> {
    if (!this.pc || this.pc.connectionState === "closed") {
      return null;
    }
    return this.pc.getStats();
  }

  /** Stop all local tracks, close the `RTCPeerConnection`, and reset state. */
  public hangup(): void {
    if (this.closed && !this.pc && !this.local) {
      return;
    }
    this.closed = true;

    if (this.local) {
      for (const track of this.local.getTracks()) {
        track.stop();
      }
      this.local = null;
    }

    if (this.pc) {
      const pc = this.pc;
      this.pc = null;
      pc.onicecandidate = null;
      pc.ontrack = null;
      pc.onconnectionstatechange = null;
      try {
        pc.close();
      } catch {
        // Ignore already-closed errors during teardown.
      }
    }

    this.remote = null;
    this.pendingCandidates = [];
    this.lastConnectionState = "closed";
    this.onConnectionStateChange?.("closed");
    this.setUiState("ended");
  }

  private createPeerConnection(
    iceServers: RTCIceServer[],
    iceTransportPolicy: CallIcePolicy
  ): RTCPeerConnection {
    const pc = new RTCPeerConnection({
      iceServers,
      iceTransportPolicy,
    });
    this.pc = pc;
    this.remote = new MediaStream();
    this.lastConnectionState = pc.connectionState;

    pc.onicecandidate = (event) => {
      if (this.closed || !event.candidate) return;
      this.onIceCandidate?.(event.candidate.toJSON());
    };

    pc.ontrack = (event) => {
      if (this.closed) return;
      const stream = this.remote ?? new MediaStream();
      this.remote = stream;
      if (event.streams && event.streams[0]) {
        for (const track of event.streams[0].getTracks()) {
          if (!stream.getTrackById(track.id)) {
            stream.addTrack(track);
          }
        }
      } else if (!stream.getTrackById(event.track.id)) {
        stream.addTrack(event.track);
      }
      this.onRemoteStream?.(stream);
    };

    pc.onconnectionstatechange = () => {
      if (this.pc !== pc) return;
      const connState = pc.connectionState;
      this.lastConnectionState = connState;
      this.onConnectionStateChange?.(connState);
      if (connState === "connected") {
        this.setUiState("active");
      } else if (connState === "connecting") {
        this.setUiState("connecting");
      } else if (connState === "closed") {
        this.setUiState("ended");
      }
    };

    return pc;
  }

  private async attachLocalMedia(
    pc: RTCPeerConnection,
    media: CallMediaConstraints
  ): Promise<void> {
    if (!media.audio && !media.video) {
      throw new Error("at least one of audio or video must be enabled");
    }
    if (
      typeof navigator === "undefined" ||
      !navigator.mediaDevices ||
      typeof navigator.mediaDevices.getUserMedia !== "function"
    ) {
      throw new Error("navigator.mediaDevices.getUserMedia is not available");
    }
    const stream = await navigator.mediaDevices.getUserMedia({
      audio: media.audio,
      video: media.video,
    });
    if (this.closed || this.pc !== pc) {
      for (const track of stream.getTracks()) {
        track.stop();
      }
      throw new Error("call session closed while acquiring media");
    }
    this.local = stream;
    for (const track of stream.getTracks()) {
      pc.addTrack(track, stream);
    }
    this.onLocalStream?.(stream);
  }

  private async flushPendingCandidates(pc: RTCPeerConnection): Promise<void> {
    if (!this.pendingCandidates.length) return;
    const queued = this.pendingCandidates;
    this.pendingCandidates = [];
    for (const candidate of queued) {
      if (this.closed || this.pc !== pc) return;
      await pc.addIceCandidate(candidate);
    }
  }

  private requirePeerConnection(): RTCPeerConnection {
    if (!this.pc || this.closed) {
      throw new Error("no active RTCPeerConnection in StentorCallSession");
    }
    return this.pc;
  }

  private assertNotActive(): void {
    if (this.pc && !this.closed && this.pc.connectionState !== "closed") {
      throw new Error("call session is already active; call hangup() first");
    }
  }

  private setUiState(next: CallUiState): void {
    if (this.state === next) return;
    this.state = next;
    this.onUiStateChange?.(next);
  }
}
