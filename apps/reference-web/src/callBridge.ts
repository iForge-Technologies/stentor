/**
 * Phase 6/7 WebRTC window-bridge contracts & helpers preserved for
 * `tests/calls.spec.ts`, `tests/calls.bench.spec.ts`, and `tests/group_calls.spec.ts`.
 */
import type {
  CallIcePolicy,
  CallMediaConstraints,
} from "@stentor/web/calls";
import type {
  GroupCallState,
  GroupCallStatsSummary,
  SframeTransformMode,
  TrackKind,
} from "@stentor/web/group_calls";

export interface CallStatsSummary {
  connectionState: RTCPeerConnectionState;
  outboundBytesSent: number;
  inboundBytesReceived: number;
  outboundPacketsSent: number;
  inboundPacketsReceived: number;
  selectedLocalCandidateType: string | null;
  selectedRemoteCandidateType: string | null;
  audioTracks: { enabled: boolean; readyState: MediaStreamTrackState }[];
  videoTracks: { enabled: boolean; readyState: MediaStreamTrackState }[];
}

export interface StentorCallWindowBridge {
  start: (
    media: CallMediaConstraints,
    iceServers: RTCIceServer[],
    iceTransportPolicy?: CallIcePolicy
  ) => Promise<RTCSessionDescriptionInit>;
  acceptOffer: (
    offerSdp: string,
    media: CallMediaConstraints,
    iceServers: RTCIceServer[],
    iceTransportPolicy?: CallIcePolicy
  ) => Promise<RTCSessionDescriptionInit>;
  applyAnswer: (answerSdp: string) => Promise<void>;
  addIceCandidate: (candidate: RTCIceCandidateInit) => Promise<void>;
  drainIceCandidates: () => RTCIceCandidateInit[];
  restartIce: () => Promise<RTCSessionDescriptionInit>;
  setAudioEnabled: (enabled: boolean) => void;
  setVideoEnabled: (enabled: boolean) => void;
  hangup: () => void;
  getConnectionState: () => RTCPeerConnectionState;
  getStatsSummary: () => Promise<CallStatsSummary>;
}

export interface GroupPeerCreateOptions {
  groupId: string;
  senderId: number;
  epoch?: number;
  exporterSecretHex: string;
  iceServers?: RTCIceServer[];
  iceTransportPolicy?: RTCIceTransportPolicy;
  lastN?: number;
  requireSframe?: boolean;
}

export interface GroupMediaOptions {
  audio?: boolean;
  video?: boolean;
  simulcast?: boolean;
}

export interface GroupAggregatedStats {
  state: GroupCallState;
  peerCount: number;
  allClosed: boolean;
  outboundBytesSent: number;
  inboundBytesReceived: number;
  outboundPacketsSent: number;
  inboundPacketsReceived: number;
  activeLocalTracks: number;
  activeRemoteTracks: number;
  sframeModes: SframeTransformMode[];
  sframeEncryptedFrames: number;
  sframeDecryptedFrames: number;
  sframeDroppedFrames: number;
  sframeEncryptErrors: number;
  sframeWireDiffersFromPlaintext: boolean;
  receivedScreenTracks: {
    peerId: string;
    trackId: string;
    contentHint: string;
    readyState: MediaStreamTrackState;
  }[];
  peers: Record<string, GroupCallStatsSummary>;
}

export interface StentorGroupCallWindowBridge {
  joinRoom: (opts: {
    groupId: string;
    senderId?: number;
    epoch?: number;
    exporterSecretHex?: string;
    audio?: boolean;
    video?: boolean;
    simulcast?: boolean;
  }) => Promise<RTCSessionDescriptionInit>;
  leaveRoom: () => void;
  startScreenShare: (customTrack?: MediaStreamTrack) => Promise<void>;
  stopScreenShare: () => void;
  setAudioEnabled: (enabled: boolean) => void;
  setVideoEnabled: (enabled: boolean) => void;
  setPinnedParticipant: (participantId: string | null) => void;
  setLastN: (lastN: number) => void;
  getState: () => GroupCallState;
  getStatsSummary: () => Promise<GroupCallStatsSummary | null>;
  createPeer: (peerId: string, opts: GroupPeerCreateOptions) => void;
  startPeerOffer: (
    peerId: string,
    opts?: GroupMediaOptions
  ) => Promise<RTCSessionDescriptionInit>;
  acceptPeerOffer: (
    peerId: string,
    offerSdp: string,
    opts?: GroupMediaOptions
  ) => Promise<RTCSessionDescriptionInit>;
  applyPeerAnswer: (peerId: string, answerSdp: string) => Promise<void>;
  addPeerIceCandidate: (
    peerId: string,
    candidate: RTCIceCandidateInit
  ) => Promise<void>;
  drainPeerIceCandidates: (peerId: string) => RTCIceCandidateInit[];
  renegotiatePeer: (peerId: string) => Promise<RTCSessionDescriptionInit>;
  startPeerScreenShare: (
    peerId: string,
    customTrack?: MediaStreamTrack
  ) => Promise<{ contentHint: string; trackId: string }>;
  stopPeerScreenShare: (peerId: string) => void;
  getPeerStats: (peerId: string) => Promise<GroupCallStatsSummary>;
  getAggregatedStats: () => Promise<GroupAggregatedStats>;
  leavePeer: (peerId: string) => void;
  leaveAll: () => void;
}

export interface RemoteTile {
  key: string;
  peerId: string;
  kind: TrackKind;
  contentHint: string;
  stream: MediaStream;
  trackId: string;
}

declare global {
  interface Window {
    __stentorCall?: StentorCallWindowBridge;
    __stentorCallPc?: () => RTCPeerConnection | null;
    __stentorGroupCall?: StentorGroupCallWindowBridge;
  }
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim();
  const out = new Uint8Array(Math.floor(clean.length / 2));
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function createSyntheticScreenTrack(): MediaStreamTrack {
  const canvas = document.createElement("canvas");
  canvas.width = 320;
  canvas.height = 180;
  const ctx = canvas.getContext("2d");
  let frame = 0;
  const paint = () => {
    if (!ctx) return;
    ctx.fillStyle = frame % 2 === 0 ? "#0d6e64" : "#115e59";
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.fillStyle = "#e6e7e8";
    ctx.font = "500 18px sans-serif";
    ctx.fillText(`Stentor Screen #${frame}`, 24, 96);
    frame += 1;
  };
  paint();
  const timer = window.setInterval(paint, 120);
  const stream = canvas.captureStream(15);
  const track = stream.getVideoTracks()[0];
  try {
    track.contentHint = "detail";
  } catch {
    // Ignore read-only contentHint if browser rejects assignment.
  }
  track.addEventListener("ended", () => {
    window.clearInterval(timer);
  });
  return track;
}

export function summarizeRtcStats(
  report: RTCStatsReport | null,
  connectionState: RTCPeerConnectionState,
  local: MediaStream | null
): CallStatsSummary {
  const summary: CallStatsSummary = {
    connectionState,
    outboundBytesSent: 0,
    inboundBytesReceived: 0,
    outboundPacketsSent: 0,
    inboundPacketsReceived: 0,
    selectedLocalCandidateType: null,
    selectedRemoteCandidateType: null,
    audioTracks: (local?.getAudioTracks() ?? []).map((t) => ({
      enabled: t.enabled,
      readyState: t.readyState,
    })),
    videoTracks: (local?.getVideoTracks() ?? []).map((t) => ({
      enabled: t.enabled,
      readyState: t.readyState,
    })),
  };
  if (!report) return summary;

  const localCandidates = new Map<string, string>();
  const remoteCandidates = new Map<string, string>();
  let selectedPairId: string | null = null;
  let fallbackPair: {
    localCandidateId?: string;
    remoteCandidateId?: string;
  } | null = null;

  report.forEach((stat) => {
    if (stat.type === "outbound-rtp") {
      summary.outboundBytesSent += Number(stat.bytesSent ?? 0);
      summary.outboundPacketsSent += Number(stat.packetsSent ?? 0);
    } else if (stat.type === "inbound-rtp") {
      summary.inboundBytesReceived += Number(stat.bytesReceived ?? 0);
      summary.inboundPacketsReceived += Number(stat.packetsReceived ?? 0);
    } else if (stat.type === "local-candidate") {
      localCandidates.set(stat.id, String(stat.candidateType ?? ""));
    } else if (stat.type === "remote-candidate") {
      remoteCandidates.set(stat.id, String(stat.candidateType ?? ""));
    } else if (stat.type === "transport" && stat.selectedCandidatePairId) {
      selectedPairId = String(stat.selectedCandidatePairId);
    } else if (
      stat.type === "candidate-pair" &&
      (stat.selected || (stat.nominated && stat.state === "succeeded"))
    ) {
      fallbackPair = {
        localCandidateId: stat.localCandidateId
          ? String(stat.localCandidateId)
          : undefined,
        remoteCandidateId: stat.remoteCandidateId
          ? String(stat.remoteCandidateId)
          : undefined,
      };
    }
  });

  let selectedPair: {
    localCandidateId?: string;
    remoteCandidateId?: string;
  } | null = fallbackPair;
  if (selectedPairId) {
    const fromId = report.get(selectedPairId) as
      | { localCandidateId?: string; remoteCandidateId?: string }
      | undefined;
    if (fromId) selectedPair = fromId;
  }
  if (selectedPair) {
    if (selectedPair.localCandidateId) {
      summary.selectedLocalCandidateType =
        localCandidates.get(selectedPair.localCandidateId) ?? null;
    }
    if (selectedPair.remoteCandidateId) {
      summary.selectedRemoteCandidateType =
        remoteCandidates.get(selectedPair.remoteCandidateId) ?? null;
    }
  }
  return summary;
}
