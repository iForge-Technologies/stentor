/**
 * WebRTC group call client, simulcast & screen-share helpers, and SFrame
 * encoded-frame transform adapters for Stentor Phase 7.
 *
 * Blind-server invariant: media payloads are encrypted end-to-end above SRTP
 * via WebRTC Encoded Transforms (`RTCRtpScriptTransform` or Chromium's
 * `createEncodedStreams()`). Decrypt failures ALWAYS drop the frame — this
 * module never falls back to plaintext media.
 */

/** Lifecycle state of a {@link GroupCallClient} session. */
export type GroupCallState =
  | "idle"
  | "joining"
  | "connected"
  | "leaving"
  | "evicted";

/** Logical media track kind matching `stentor.v1.TrackKind`. */
export type TrackKind = "audio" | "video" | "screen";

/** Simulcast spatial layer identifier matching `stentor.v1.SimulcastLayer`. */
export type SimulcastLayer = "l" | "m" | "h";

/** Encoded-frame transform mechanism actually attached to a transceiver. */
export type SframeTransformMode =
  | "script-transform"
  | "insertable-streams"
  | "unsupported";

/** Signaling message kind matching `stentor.v1.GroupCallSignalKind`. */
export type GroupCallSignalKind =
  | "offer"
  | "answer"
  | "renegotiate"
  | "ice_candidate";

/** Simulcast layer encoding specification. */
export interface SimulcastLayerSpec {
  rid: SimulcastLayer;
  layer: SimulcastLayer;
  maxBitrateBps: number;
  scaleResolutionDownBy: number;
  maxFramerate?: number;
}

/**
 * Default simulcast ladder:
 * - `"l"`: ~180p, 150 kbps, 1/4 resolution
 * - `"m"`: ~360p, 450 kbps, 1/2 resolution
 * - `"h"`: ~720p, 1.2 Mbps, full resolution
 */
export const DEFAULT_SIMULCAST_ENCODINGS: readonly SimulcastLayerSpec[] = [
  {
    rid: "l",
    layer: "l",
    maxBitrateBps: 150_000,
    scaleResolutionDownBy: 4,
    maxFramerate: 15,
  },
  {
    rid: "m",
    layer: "m",
    maxBitrateBps: 450_000,
    scaleResolutionDownBy: 2,
    maxFramerate: 24,
  },
  {
    rid: "h",
    layer: "h",
    maxBitrateBps: 1_200_000,
    scaleResolutionDownBy: 1,
    maxFramerate: 30,
  },
];

/** Participant state mirroring `stentor.v1.RoomParticipant`. */
export interface GroupParticipant {
  accountId: string;
  deviceId: string;
  audioEnabled: boolean;
  videoEnabled: boolean;
  screenSharing: boolean;
  speaking: boolean;
  mlsEpoch: number;
}

/** Room roster snapshot mirroring `stentor.v1.RoomRoster`. */
export interface GroupRoomRoster {
  groupId: string;
  mlsEpoch: number;
  participants: GroupParticipant[];
  activeSpeakerAccount?: string;
  activeSpeakerDevice?: string;
}

/** Eviction notification mirroring `stentor.v1.MemberEvicted`. */
export interface GroupMemberEvictedEvent {
  groupId: string;
  evictedAccount: string;
  evictedDevice: string;
  newMlsEpoch: number;
  reason: string;
}

/** Signaling envelope passed through WebSocket-agnostic callbacks. */
export interface GroupCallSignalMessage {
  groupId: string;
  kind: GroupCallSignalKind;
  sdpOrCandidate: string;
  mlsEpoch: number;
}

/** Published track metadata mirroring `stentor.v1.TrackPublish`. */
export interface PublishedTrackInfo {
  groupId: string;
  mid: string;
  kind: TrackKind;
  enabled: boolean;
  layers: SimulcastLayerSpec[];
  contentHint: string;
}

/** Received remote track entry surfaced to UI/consumers. */
export interface RemoteTrackInfo {
  id: string;
  mid: string | null;
  kind: TrackKind;
  contentHint: string;
  track: MediaStreamTrack;
  stream: MediaStream;
}

/** Subscription preference mirroring `stentor.v1.SubscriptionUpdate`. */
export interface GroupSubscriptionUpdate {
  groupId: string;
  lastN: number;
  pinnedParticipantId: string | null;
  maxLayer: SimulcastLayer;
}

/**
 * Pluggable SFrame encoded-frame transform backend.
 *
 * Implementations may wrap `stentor-client-wasm`'s `SframeContext` (RFC 9605
 * via `sframe = "=2.1.1"`) or an explicit WebCrypto test/dev adapter.
 */
export interface SframeTransformBackend {
  encryptFrame(plaintext: Uint8Array): Uint8Array | Promise<Uint8Array>;
  decryptFrame(
    ciphertext: Uint8Array,
    nowMs: number
  ): Uint8Array | Promise<Uint8Array>;
  rotateEpoch?(
    newEpoch: number,
    exporterSecret: Uint8Array,
    nowMs: number
  ): void | Promise<void>;
  evictExpired?(nowMs: number): void;
  zeroize?(): void;
}

/**
 * Structural interface matching `stentor-client-wasm`'s `SframeContext`
 * (`#[wasm_bindgen]`) exports.
 */
export interface WasmSframeContextLike {
  encrypt_frame(data: Uint8Array): Uint8Array;
  decrypt_frame(data: Uint8Array, nowMs: number): Uint8Array;
  rotate_epoch?(
    newEpoch: number,
    exporterSecret: Uint8Array,
    nowMs: number
  ): void;
  evict_expired?(nowMs: number): void;
  zeroize?(): void;
}

/**
 * Wrap a `stentor-client-wasm` `SframeContext` instance into a
 * {@link SframeTransformBackend}.
 */
export function createWasmSframeAdapter(
  ctx: WasmSframeContextLike
): SframeTransformBackend {
  return {
    encryptFrame: (plaintext) => ctx.encrypt_frame(plaintext),
    decryptFrame: (ciphertext, nowMs) => ctx.decrypt_frame(ciphertext, nowMs),
    rotateEpoch: ctx.rotate_epoch
      ? (newEpoch, exporterSecret, nowMs) => {
          ctx.rotate_epoch?.(newEpoch, exporterSecret, nowMs);
        }
      : undefined,
    evictExpired: ctx.evict_expired
      ? (nowMs) => {
          ctx.evict_expired?.(nowMs);
        }
      : undefined,
    zeroize: ctx.zeroize
      ? () => {
          ctx.zeroize?.();
        }
      : undefined,
  };
}

/** Configuration for {@link createWebCryptoSframeAdapter}. */
export interface WebCryptoSframeAdapterOptions {
  /** Unique numeric sender identifier for this local participant (0..65535). */
  senderId: number;
  /** Current MLS epoch number (>= 0). */
  epoch: number;
  /** Shared 32-byte epoch exporter secret. */
  exporterSecret: Uint8Array;
  /** Grace window duration (ms) for retaining `epoch - 1` keys (default 5000). */
  graceMs?: number;
}

const WEBCRYPTO_HEADER_BYTES = 12; // [epoch: u16][senderId: u16][counter: u64]
const WEBCRYPTO_TAG_BYTES = 16;
const WEBCRYPTO_MAX_REPLAY_WINDOW = 256;
const WEBCRYPTO_HKDF_LABEL = new TextEncoder().encode("SFrame 1.0 WebCrypto");

interface EpochKeyState {
  epoch: number;
  secretCopy: Uint8Array;
  graceDeadlineMs: number | null;
  keys: Map<number, CryptoKey>;
  replayBySender: Map<number, { maxCounter: number; seen: Set<number> }>;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

async function deriveWebCryptoSenderKey(
  exporterSecret: Uint8Array,
  epoch: number,
  senderId: number
): Promise<CryptoKey> {
  if (
    typeof crypto === "undefined" ||
    !crypto.subtle ||
    typeof crypto.subtle.importKey !== "function"
  ) {
    throw new Error("WebCrypto SubtleCrypto is required for AES-GCM adapter");
  }
  const baseKey = await crypto.subtle.importKey(
    "raw",
    toArrayBuffer(exporterSecret),
    "HKDF",
    false,
    ["deriveKey"]
  );
  const info = new Uint8Array(WEBCRYPTO_HKDF_LABEL.byteLength + 12);
  info.set(WEBCRYPTO_HKDF_LABEL, 0);
  const dv = new DataView(info.buffer);
  dv.setUint32(WEBCRYPTO_HKDF_LABEL.byteLength, epoch >>> 0, false);
  dv.setUint32(WEBCRYPTO_HKDF_LABEL.byteLength + 4, senderId >>> 0, false);
  dv.setUint32(WEBCRYPTO_HKDF_LABEL.byteLength + 8, 1, false);
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: new Uint8Array(32),
      info: toArrayBuffer(info),
    },
    baseKey,
    { name: "AES-GCM", length: 128 },
    false,
    ["encrypt", "decrypt"]
  );
}

function buildWebCryptoIv(
  epoch: number,
  senderId: number,
  counter: number
): ArrayBuffer {
  const iv = new Uint8Array(12);
  const dv = new DataView(iv.buffer);
  dv.setUint16(0, epoch & 0xffff, false);
  dv.setUint16(2, senderId & 0xffff, false);
  const hi = Math.floor(counter / 0x1_0000_0000);
  const lo = counter >>> 0;
  dv.setUint32(4, hi, false);
  dv.setUint32(8, lo, false);
  return iv.buffer;
}

/**
 * WebCrypto AES-128-GCM encoded-frame adapter implementing
 * {@link SframeTransformBackend} for browser E2E / development when the
 * `stentor-client-wasm` `SframeContext` bundle has not been pre-built.
 *
 * NOTE: This uses a compact 12-byte `[epoch: u16][senderId: u16][counter: u64]`
 * header + AES-128-GCM tag for standalone browser verification. Production
 * builds MUST use {@link createWasmSframeAdapter} wrapping `stentor-client-wasm`
 * (`sframe = "=2.1.1"`, RFC 9605). Never a plaintext fallback.
 */
export function createWebCryptoSframeAdapter(
  opts: WebCryptoSframeAdapterOptions
): SframeTransformBackend {
  const graceMs = opts.graceMs ?? 5_000;
  const senderId = opts.senderId & 0xffff;
  let currentEpoch = opts.epoch & 0xffff;
  let sendCounter = 0;
  let zeroized = false;

  const epochs = new Map<number, EpochKeyState>();
  epochs.set(currentEpoch, {
    epoch: currentEpoch,
    secretCopy: new Uint8Array(opts.exporterSecret),
    graceDeadlineMs: null,
    keys: new Map(),
    replayBySender: new Map(),
  });

  function evictExpired(nowMs: number): void {
    for (const [ep, state] of epochs.entries()) {
      if (state.graceDeadlineMs !== null && nowMs > state.graceDeadlineMs) {
        state.secretCopy.fill(0);
        state.keys.clear();
        state.replayBySender.clear();
        epochs.delete(ep);
      }
    }
  }

  async function getSenderKey(
    state: EpochKeyState,
    sid: number
  ): Promise<CryptoKey> {
    const existing = state.keys.get(sid);
    if (existing) return existing;
    const derived = await deriveWebCryptoSenderKey(
      state.secretCopy,
      state.epoch,
      sid
    );
    state.keys.set(sid, derived);
    return derived;
  }

  function checkAndRecordReplay(
    state: EpochKeyState,
    sid: number,
    counter: number
  ): void {
    let win = state.replayBySender.get(sid);
    if (!win) {
      win = { maxCounter: -1, seen: new Set() };
      state.replayBySender.set(sid, win);
    }
    if (win.seen.has(counter)) {
      throw new Error("SFrame replay detected");
    }
    if (win.maxCounter >= 0 && counter + WEBCRYPTO_MAX_REPLAY_WINDOW < win.maxCounter) {
      throw new Error("SFrame counter outside replay window");
    }
    win.seen.add(counter);
    if (counter > win.maxCounter) {
      win.maxCounter = counter;
      const cutoff = win.maxCounter - WEBCRYPTO_MAX_REPLAY_WINDOW;
      for (const c of win.seen) {
        if (c < cutoff) win.seen.delete(c);
      }
    }
  }

  return {
    async encryptFrame(plaintext: Uint8Array): Promise<Uint8Array> {
      if (zeroized) throw new Error("SFrame adapter zeroized");
      const state = epochs.get(currentEpoch);
      if (!state) throw new Error("SFrame epoch key missing");
      const counter = sendCounter++;
      const key = await getSenderKey(state, senderId);
      const header = new Uint8Array(WEBCRYPTO_HEADER_BYTES);
      const dv = new DataView(header.buffer);
      dv.setUint16(0, currentEpoch, false);
      dv.setUint16(2, senderId, false);
      dv.setUint32(4, Math.floor(counter / 0x1_0000_0000), false);
      dv.setUint32(8, counter >>> 0, false);

      const iv = buildWebCryptoIv(currentEpoch, senderId, counter);
      const ct = await crypto.subtle.encrypt(
        {
          name: "AES-GCM",
          iv,
          additionalData: toArrayBuffer(header),
          tagLength: 128,
        },
        key,
        toArrayBuffer(plaintext)
      );
      const out = new Uint8Array(WEBCRYPTO_HEADER_BYTES + ct.byteLength);
      out.set(header, 0);
      out.set(new Uint8Array(ct), WEBCRYPTO_HEADER_BYTES);
      return out;
    },

    async decryptFrame(
      ciphertext: Uint8Array,
      nowMs: number
    ): Promise<Uint8Array> {
      if (zeroized) throw new Error("SFrame adapter zeroized");
      evictExpired(nowMs);
      if (ciphertext.byteLength < WEBCRYPTO_HEADER_BYTES + WEBCRYPTO_TAG_BYTES) {
        throw new Error("SFrame frame too short");
      }
      const header = ciphertext.subarray(0, WEBCRYPTO_HEADER_BYTES);
      const body = ciphertext.subarray(WEBCRYPTO_HEADER_BYTES);
      const dv = new DataView(
        header.buffer,
        header.byteOffset,
        header.byteLength
      );
      const ep = dv.getUint16(0, false);
      const sid = dv.getUint16(2, false);
      const hi = dv.getUint32(4, false);
      const lo = dv.getUint32(8, false);
      const counter = hi * 0x1_0000_0000 + lo;

      const state = epochs.get(ep);
      if (!state) {
        throw new Error(`SFrame key unavailable for epoch ${ep}`);
      }
      if (state.graceDeadlineMs !== null && nowMs > state.graceDeadlineMs) {
        throw new Error(`SFrame epoch ${ep} grace window expired`);
      }

      // Check replay window BEFORE recording (never poison on AEAD failure).
      const existingWin = state.replayBySender.get(sid);
      if (existingWin) {
        if (existingWin.seen.has(counter)) {
          throw new Error("SFrame replay detected");
        }
        if (
          existingWin.maxCounter >= 0 &&
          counter + WEBCRYPTO_MAX_REPLAY_WINDOW < existingWin.maxCounter
        ) {
          throw new Error("SFrame counter outside replay window");
        }
      }

      const key = await getSenderKey(state, sid);
      const iv = buildWebCryptoIv(ep, sid, counter);
      const pt = await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv,
          additionalData: toArrayBuffer(header),
          tagLength: 128,
        },
        key,
        toArrayBuffer(body)
      );

      // Commit counter to replay window ONLY after AEAD verification succeeds.
      checkAndRecordReplay(state, sid, counter);
      return new Uint8Array(pt);
    },

    rotateEpoch(
      newEpoch: number,
      exporterSecret: Uint8Array,
      nowMs: number
    ): void {
      if (zeroized) throw new Error("SFrame adapter zeroized");
      const nextEp = newEpoch & 0xffff;
      for (const [ep, state] of epochs.entries()) {
        if (ep === currentEpoch) {
          state.graceDeadlineMs = nowMs + graceMs;
        } else {
          state.secretCopy.fill(0);
          state.keys.clear();
          state.replayBySender.clear();
          epochs.delete(ep);
        }
      }
      currentEpoch = nextEp;
      sendCounter = 0;
      epochs.set(currentEpoch, {
        epoch: currentEpoch,
        secretCopy: new Uint8Array(exporterSecret),
        graceDeadlineMs: null,
        keys: new Map(),
        replayBySender: new Map(),
      });
    },

    evictExpired,

    zeroize(): void {
      zeroized = true;
      for (const state of epochs.values()) {
        state.secretCopy.fill(0);
        state.keys.clear();
        state.replayBySender.clear();
      }
      epochs.clear();
    },
  };
}

/** Counters and sample verification fields emitted by an SFrame transform. */
export interface SframeTransformMetrics {
  mode: SframeTransformMode;
  encryptedFrames: number;
  decryptedFrames: number;
  droppedFrames: number;
  encryptErrors: number;
  wireDiffersFromPlaintext: boolean;
  lastSamplePlaintextHex: string | null;
  lastSampleCiphertextHex: string | null;
}

/** Options for {@link attachSframeTransform}. */
export interface AttachSframeTransformOptions {
  /** Optional dedicated Worker for `RTCRtpScriptTransform`. */
  scriptTransformWorker?: Worker;
  /** Optional metadata passed to `RTCRtpScriptTransform`. */
  scriptTransformOptions?: Record<string, unknown>;
  /** Optional callback fired whenever counters change (throttled by caller). */
  onMetricsUpdate?: (metrics: SframeTransformMetrics) => void;
  /** Clock override in milliseconds (defaults to `Date.now`). */
  nowMs?: () => number;
}

/** Result returned by {@link attachSframeTransform}. */
export interface SframeTransformAttachment {
  mode: SframeTransformMode;
  direction: "send" | "receive";
  getMetrics: () => SframeTransformMetrics;
}

// Structural types for WebRTC Encoded Transform APIs absent from strict lib.dom.d.ts.
interface EncodedFrameLike {
  data: ArrayBuffer;
}

interface EncodedStreamsLike {
  readable: ReadableStream<EncodedFrameLike>;
  writable: WritableStream<EncodedFrameLike>;
}

interface RtpEndpointWithTransforms {
  transform?: unknown;
  createEncodedStreams?: () => EncodedStreamsLike;
}

interface RtcScriptTransformCtor {
  new (worker: Worker, options?: Record<string, unknown>): unknown;
}

const attachedEndpoints = new WeakSet<object>();

function bytesPrefixHex(bytes: Uint8Array, maxLen = 16): string {
  const len = Math.min(bytes.byteLength, maxLen);
  let out = "";
  for (let i = 0; i < len; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function buffersDiffer(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return true;
  const checkLen = Math.min(a.byteLength, 32);
  for (let i = 0; i < checkLen; i += 1) {
    if (a[i] !== b[i]) return true;
  }
  return false;
}

/**
 * Attach an SFrame encoded-frame transform to an `RTCRtpTransceiver`'s sender
 * or receiver.
 *
 * Prefers `RTCRtpScriptTransform` when a Worker is supplied and the browser
 * supports it; gracefully falls back to Chromium's `createEncodedStreams()`.
 * On decrypt failure, frames are strictly **dropped** (never passed through
 * as plaintext).
 */
export function attachSframeTransform(
  transceiver: RTCRtpTransceiver,
  direction: "send" | "receive",
  backend: SframeTransformBackend,
  options: AttachSframeTransformOptions = {}
): SframeTransformAttachment {
  const endpoint = (
    direction === "send" ? transceiver.sender : transceiver.receiver
  ) as unknown as RtpEndpointWithTransforms;
  const nowFn = options.nowMs ?? Date.now;

  const metrics: SframeTransformMetrics = {
    mode: "unsupported",
    encryptedFrames: 0,
    decryptedFrames: 0,
    droppedFrames: 0,
    encryptErrors: 0,
    wireDiffersFromPlaintext: false,
    lastSamplePlaintextHex: null,
    lastSampleCiphertextHex: null,
  };

  if (attachedEndpoints.has(endpoint as object)) {
    metrics.mode =
      typeof endpoint.transform !== "undefined" && endpoint.transform !== null
        ? "script-transform"
        : typeof endpoint.createEncodedStreams === "function"
          ? "insertable-streams"
          : "unsupported";
    return {
      mode: metrics.mode,
      direction,
      getMetrics: () => ({ ...metrics }),
    };
  }

  const ScriptTransform = (
    globalThis as unknown as { RTCRtpScriptTransform?: RtcScriptTransformCtor }
  ).RTCRtpScriptTransform;

  if (options.scriptTransformWorker && typeof ScriptTransform === "function") {
    endpoint.transform = new ScriptTransform(options.scriptTransformWorker, {
      direction,
      ...(options.scriptTransformOptions ?? {}),
    });
    attachedEndpoints.add(endpoint as object);
    metrics.mode = "script-transform";
    options.onMetricsUpdate?.({ ...metrics });
    return {
      mode: "script-transform",
      direction,
      getMetrics: () => ({ ...metrics }),
    };
  }

  if (typeof endpoint.createEncodedStreams === "function") {
    const streams = endpoint.createEncodedStreams();
    const transformer = new TransformStream<EncodedFrameLike, EncodedFrameLike>(
      {
        async transform(frame, controller) {
          const input = new Uint8Array(frame.data);
          if (direction === "send") {
            try {
              const plainSample = input.slice(0, 32);
              const encrypted = await backend.encryptFrame(input);
              if (buffersDiffer(plainSample, encrypted.subarray(0, 32))) {
                metrics.wireDiffersFromPlaintext = true;
              }
              if (metrics.encryptedFrames === 0 || metrics.encryptedFrames % 25 === 0) {
                metrics.lastSamplePlaintextHex = bytesPrefixHex(plainSample);
                metrics.lastSampleCiphertextHex = bytesPrefixHex(encrypted);
              }
              metrics.encryptedFrames += 1;
              frame.data = toArrayBuffer(encrypted);
              controller.enqueue(frame);
              options.onMetricsUpdate?.({ ...metrics });
            } catch {
              // Fail closed: drop frame instead of sending plaintext.
              metrics.encryptErrors += 1;
              metrics.droppedFrames += 1;
              options.onMetricsUpdate?.({ ...metrics });
            }
          } else {
            try {
              const cipherPrefix = input.slice(0, 32);
              const decrypted = await backend.decryptFrame(input, nowFn());
              if (buffersDiffer(cipherPrefix, decrypted.subarray(0, 32))) {
                metrics.wireDiffersFromPlaintext = true;
              }
              if (metrics.decryptedFrames === 0 || metrics.decryptedFrames % 25 === 0) {
                metrics.lastSampleCiphertextHex = bytesPrefixHex(cipherPrefix);
                metrics.lastSamplePlaintextHex = bytesPrefixHex(decrypted);
              }
              metrics.decryptedFrames += 1;
              frame.data = toArrayBuffer(decrypted);
              controller.enqueue(frame);
              options.onMetricsUpdate?.({ ...metrics });
            } catch {
              // Strict drop on decrypt failure: never emit unauthenticated bytes.
              metrics.droppedFrames += 1;
              options.onMetricsUpdate?.({ ...metrics });
            }
          }
        },
      }
    );

    attachedEndpoints.add(endpoint as object);
    metrics.mode = "insertable-streams";
    void streams.readable
      .pipeThrough(transformer)
      .pipeTo(streams.writable)
      .catch(() => {
        // Stream closes cleanly when the RTCPeerConnection/transceiver tears down.
      });
    options.onMetricsUpdate?.({ ...metrics });
    return {
      mode: "insertable-streams",
      direction,
      getMetrics: () => ({ ...metrics }),
    };
  }

  return {
    mode: "unsupported",
    direction,
    getMetrics: () => ({ ...metrics }),
  };
}

/** Aggregated WebRTC + SFrame stats returned by {@link GroupCallClient.getStatsSummary}. */
export interface GroupCallStatsSummary {
  state: GroupCallState;
  connectionState: RTCPeerConnectionState;
  outboundBytesSent: number;
  inboundBytesReceived: number;
  outboundPacketsSent: number;
  inboundPacketsReceived: number;
  packetsLost: number;
  activeLocalTracks: number;
  activeRemoteTracks: number;
  screenShareActive: boolean;
  sframeMode: SframeTransformMode;
  sframeEncryptedFrames: number;
  sframeDecryptedFrames: number;
  sframeDroppedFrames: number;
  sframeEncryptErrors: number;
  sframeWireDiffersFromPlaintext: boolean;
  lastSamplePlaintextHex: string | null;
  lastSampleCiphertextHex: string | null;
  audioTracks: { enabled: boolean; readyState: MediaStreamTrackState }[];
  videoTracks: {
    enabled: boolean;
    readyState: MediaStreamTrackState;
    contentHint: string;
  }[];
  remoteVideoTracks: {
    id: string;
    enabled: boolean;
    readyState: MediaStreamTrackState;
    contentHint: string;
  }[];
}

/** Event callbacks emitted by {@link GroupCallClient}. */
export interface GroupCallCallbacks {
  onStateChange?: (state: GroupCallState) => void;
  onConnectionStateChange?: (state: RTCPeerConnectionState) => void;
  onRosterChange?: (roster: GroupRoomRoster) => void;
  onLocalStream?: (stream: MediaStream) => void;
  onScreenShareStream?: (stream: MediaStream | null) => void;
  onRemoteTrack?: (info: RemoteTrackInfo) => void;
  onRemoteTrackEnded?: (trackId: string) => void;
  onIceCandidate?: (candidate: RTCIceCandidateInit) => void;
  onSignal?: (signal: GroupCallSignalMessage) => void;
  onTrackPublish?: (info: PublishedTrackInfo) => void;
  onSubscriptionUpdate?: (update: GroupSubscriptionUpdate) => void;
  onMemberEvicted?: (event: GroupMemberEvictedEvent) => void;
}

/** Constructor options for {@link GroupCallClient}. */
export interface GroupCallClientOptions {
  groupId: string;
  mlsEpoch?: number;
  iceServers?: RTCIceServer[];
  iceTransportPolicy?: RTCIceTransportPolicy;
  lastN?: number;
  maxLayer?: SimulcastLayer;
  simulcastEncodings?: readonly SimulcastLayerSpec[];
  sframeBackend?: SframeTransformBackend;
  scriptTransformWorker?: Worker;
  /** Require an attached SFrame transform; throws if unsupported. */
  requireSframe?: boolean;
  callbacks?: GroupCallCallbacks;
}

interface ExtendedRtcConfiguration extends RTCConfiguration {
  encodedInsertableStreams?: boolean;
}

/**
 * WebRTC group call client supporting simulcast video publishing, screen
 * sharing (`contentHint = "detail"`), SFrame encoded-frame transforms,
 * pinning / `last-N` subscription intent, and clean teardown.
 */
export class GroupCallClient {
  public readonly groupId: string;

  private mlsEpoch: number;
  private iceServers: RTCIceServer[];
  private iceTransportPolicy: RTCIceTransportPolicy;
  private lastN: number;
  private pinnedParticipantId: string | null = null;
  private maxLayer: SimulcastLayer;
  private readonly simulcastEncodings: readonly SimulcastLayerSpec[];
  private sframeBackend: SframeTransformBackend | null;
  private readonly scriptTransformWorker?: Worker;
  private readonly requireSframe: boolean;
  private readonly callbacks: GroupCallCallbacks;

  private state: GroupCallState = "idle";
  private lastConnectionState: RTCPeerConnectionState = "new";
  private pc: RTCPeerConnection | null = null;
  private localStreamRef: MediaStream | null = null;
  private screenStreamRef: MediaStream | null = null;
  private screenTransceiver: RTCRtpTransceiver | null = null;
  private audioTransceiver: RTCRtpTransceiver | null = null;
  private videoTransceiver: RTCRtpTransceiver | null = null;
  private pendingCandidates: RTCIceCandidateInit[] = [];
  private remoteTracks = new Map<string, RemoteTrackInfo>();
  private transformAttachments: SframeTransformAttachment[] = [];
  private roster: GroupRoomRoster;
  private closed = false;

  constructor(options: GroupCallClientOptions) {
    this.groupId = options.groupId;
    this.mlsEpoch = options.mlsEpoch ?? 0;
    this.iceServers = options.iceServers ?? [];
    this.iceTransportPolicy = options.iceTransportPolicy ?? "all";
    this.lastN = options.lastN ?? 4;
    this.maxLayer = options.maxLayer ?? "h";
    this.simulcastEncodings =
      options.simulcastEncodings ?? DEFAULT_SIMULCAST_ENCODINGS;
    this.sframeBackend = options.sframeBackend ?? null;
    this.scriptTransformWorker = options.scriptTransformWorker;
    this.requireSframe = options.requireSframe ?? false;
    this.callbacks = options.callbacks ?? {};
    this.roster = {
      groupId: this.groupId,
      mlsEpoch: this.mlsEpoch,
      participants: [],
    };
  }

  public get peerConnection(): RTCPeerConnection | null {
    return this.pc;
  }

  public get callState(): GroupCallState {
    return this.state;
  }

  public get connectionState(): RTCPeerConnectionState {
    return this.pc ? this.pc.connectionState : this.lastConnectionState;
  }

  public get localStream(): MediaStream | null {
    return this.localStreamRef;
  }

  public get screenStream(): MediaStream | null {
    return this.screenStreamRef;
  }

  public get currentRoster(): GroupRoomRoster {
    return this.roster;
  }

  public get sframeMode(): SframeTransformMode {
    const attached = this.transformAttachments.find(
      (a) => a.mode !== "unsupported"
    );
    return attached?.mode ?? "unsupported";
  }

  /** Replace or inject the SFrame transform backend (e.g. once WASM loads). */
  public setSframeBackend(backend: SframeTransformBackend): void {
    this.sframeBackend = backend;
  }

  /** Join the room, create the `RTCPeerConnection`, and attach local media. */
  public async join(media?: {
    audio?: boolean;
    video?: boolean;
    customStream?: MediaStream;
    simulcast?: boolean;
  }): Promise<RTCSessionDescriptionInit> {
    if (this.pc && !this.closed && this.pc.connectionState !== "closed") {
      throw new Error("group call already active; call leave() first");
    }
    this.closed = false;
    this.setState("joining");

    const pc = this.ensurePeerConnection();
    const audioEnabled = media?.audio ?? true;
    const videoEnabled = media?.video ?? true;
    const useSimulcast = media?.simulcast ?? true;

    if (audioEnabled || videoEnabled || media?.customStream) {
      let stream: MediaStream;
      if (media?.customStream) {
        stream = media.customStream;
      } else {
        if (
          typeof navigator === "undefined" ||
          !navigator.mediaDevices ||
          typeof navigator.mediaDevices.getUserMedia !== "function"
        ) {
          this.leave("media_unavailable");
          throw new Error("navigator.mediaDevices.getUserMedia is not available");
        }
        stream = await navigator.mediaDevices.getUserMedia({
          audio: audioEnabled,
          video: videoEnabled,
        });
      }

      if (this.closed || this.pc !== pc) {
        for (const t of stream.getTracks()) t.stop();
        throw new Error("group call closed while acquiring media");
      }

      this.localStreamRef = stream;
      this.callbacks.onLocalStream?.(stream);

      const audioTrack = stream.getAudioTracks()[0] ?? null;
      if (audioTrack) {
        const tx = pc.addTransceiver(audioTrack, {
          direction: "sendrecv",
          streams: [stream],
        });
        this.audioTransceiver = tx;
        this.maybeAttachSframe(tx, "send");
        this.emitTrackPublish(tx, "audio", true, [], "");
      }

      const videoTrack = stream.getVideoTracks()[0] ?? null;
      if (videoTrack) {
        if (!videoTrack.contentHint) {
          videoTrack.contentHint = "motion";
        }
        const sendEncodings: RTCRtpEncodingParameters[] | undefined =
          useSimulcast
            ? this.simulcastEncodings.map((spec) => ({
                rid: spec.rid,
                maxBitrate: spec.maxBitrateBps,
                scaleResolutionDownBy: spec.scaleResolutionDownBy,
                maxFramerate: spec.maxFramerate,
                active: true,
              }))
            : undefined;
        const tx = pc.addTransceiver(videoTrack, {
          direction: "sendrecv",
          streams: [stream],
          sendEncodings,
        });
        this.videoTransceiver = tx;
        this.maybeAttachSframe(tx, "send");
        this.emitTrackPublish(
          tx,
          "video",
          true,
          useSimulcast ? [...this.simulcastEncodings] : [],
          videoTrack.contentHint
        );
      }
    }

    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    const localOffer = pc.localDescription ?? offer;
    if (localOffer.sdp) {
      this.callbacks.onSignal?.({
        groupId: this.groupId,
        kind: "offer",
        sdpOrCandidate: localOffer.sdp,
        mlsEpoch: this.mlsEpoch,
      });
    }
    return localOffer;
  }

  /**
   * Callee/responder path for establishing a group peer connection from an
   * incoming SDP offer while attaching local media and SFrame transforms.
   */
  public async acceptOffer(
    offerSdp: string,
    media?: {
      audio?: boolean;
      video?: boolean;
      customStream?: MediaStream;
      simulcast?: boolean;
    }
  ): Promise<RTCSessionDescriptionInit> {
    this.closed = false;
    const isInitial = !this.pc;
    if (isInitial) {
      this.setState("joining");
    }
    const pc = this.ensurePeerConnection();

    await pc.setRemoteDescription({ type: "offer", sdp: offerSdp });
    this.attachReceiveTransformsOnAllTransceivers(pc);
    await this.flushPendingCandidates(pc);

    if (isInitial && (media?.audio || media?.video || media?.customStream)) {
      const stream =
        media.customStream ??
        (await navigator.mediaDevices.getUserMedia({
          audio: media.audio ?? true,
          video: media.video ?? true,
        }));
      if (this.closed || this.pc !== pc) {
        for (const t of stream.getTracks()) t.stop();
        throw new Error("group call closed while acquiring media");
      }
      this.localStreamRef = stream;
      this.callbacks.onLocalStream?.(stream);

      const audioTrack = stream.getAudioTracks()[0] ?? null;
      if (audioTrack) {
        const existingAudio = pc
          .getTransceivers()
          .find(
            (tx) =>
              (tx.receiver.track?.kind === "audio" ||
                tx.sender.track?.kind === "audio") &&
              !tx.sender.track
          );
        const tx = existingAudio
          ? existingAudio
          : pc.addTransceiver(audioTrack, {
              direction: "sendrecv",
              streams: [stream],
            });
        if (existingAudio) {
          existingAudio.direction = "sendrecv";
          await existingAudio.sender.replaceTrack(audioTrack);
          await existingAudio.sender.setStreams?.(stream);
        }
        this.audioTransceiver = tx;
        this.maybeAttachSframe(tx, "send");
      }
      const videoTrack = stream.getVideoTracks()[0] ?? null;
      if (videoTrack) {
        const existingVideo = pc
          .getTransceivers()
          .find(
            (tx) =>
              (tx.receiver.track?.kind === "video" ||
                tx.sender.track?.kind === "video") &&
              !tx.sender.track
          );
        const tx = existingVideo
          ? existingVideo
          : pc.addTransceiver(videoTrack, {
              direction: "sendrecv",
              streams: [stream],
              sendEncodings: (media.simulcast ?? true)
                ? this.simulcastEncodings.map((spec) => ({
                    rid: spec.rid,
                    maxBitrate: spec.maxBitrateBps,
                    scaleResolutionDownBy: spec.scaleResolutionDownBy,
                    maxFramerate: spec.maxFramerate,
                    active: true,
                  }))
                : undefined,
            });
        if (existingVideo) {
          existingVideo.direction = "sendrecv";
          await existingVideo.sender.replaceTrack(videoTrack);
          await existingVideo.sender.setStreams?.(stream);
        }
        this.videoTransceiver = tx;
        this.maybeAttachSframe(tx, "send");
      }
    }

    const answer = await pc.createAnswer();
    await pc.setLocalDescription(answer);
    const localAnswer = pc.localDescription ?? answer;
    if (localAnswer.sdp) {
      this.callbacks.onSignal?.({
        groupId: this.groupId,
        kind: "answer",
        sdpOrCandidate: localAnswer.sdp,
        mlsEpoch: this.mlsEpoch,
      });
    }
    return localAnswer;
  }

  /** Apply an incoming SDP answer from the SFU or peer. */
  public async applyAnswer(answerSdp: string): Promise<void> {
    const pc = this.requirePeerConnection();
    await pc.setRemoteDescription({ type: "answer", sdp: answerSdp });
    this.attachReceiveTransformsOnAllTransceivers(pc);
    await this.flushPendingCandidates(pc);
  }

  /** Buffer or apply a trickle ICE candidate. */
  public async addIceCandidate(candidate: RTCIceCandidateInit): Promise<void> {
    if (this.closed) return;
    if (!this.pc || !this.pc.remoteDescription) {
      this.pendingCandidates.push(candidate);
      return;
    }
    await this.pc.addIceCandidate(candidate);
  }

  /** Create a renegotiation offer (e.g. after publishing/stopping screen share). */
  public async createRenegotiationOffer(): Promise<RTCSessionDescriptionInit> {
    const pc = this.requirePeerConnection();
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    const localOffer = pc.localDescription ?? offer;
    if (localOffer.sdp) {
      this.callbacks.onSignal?.({
        groupId: this.groupId,
        kind: "renegotiate",
        sdpOrCandidate: localOffer.sdp,
        mlsEpoch: this.mlsEpoch,
      });
    }
    return localOffer;
  }

  /**
   * Publish a screen-share video track with `contentHint = "detail"`.
   *
   * Uses `navigator.mediaDevices.getDisplayMedia` by default, or accepts an
   * injected synthetic `MediaStreamTrack` (for headless/automated E2E tests).
   */
  public async startScreenShare(
    customTrack?: MediaStreamTrack
  ): Promise<RTCRtpTransceiver> {
    const pc = this.requirePeerConnection();
    if (this.screenStreamRef) {
      this.stopScreenShare();
    }

    let track: MediaStreamTrack;
    let stream: MediaStream;
    if (customTrack) {
      track = customTrack;
      stream = new MediaStream([track]);
    } else {
      if (
        typeof navigator === "undefined" ||
        !navigator.mediaDevices ||
        typeof navigator.mediaDevices.getDisplayMedia !== "function"
      ) {
        throw new Error(
          "navigator.mediaDevices.getDisplayMedia is not available"
        );
      }
      stream = await navigator.mediaDevices.getDisplayMedia({
        video: true,
        audio: false,
      });
      const captured = stream.getVideoTracks()[0];
      if (!captured) {
        for (const t of stream.getTracks()) t.stop();
        throw new Error("getDisplayMedia returned no video track");
      }
      track = captured;
    }

    try {
      track.contentHint = "detail";
    } catch {
      // Some environments expose read-only contentHint on synthetic tracks.
    }

    const tx = pc.addTransceiver(track, {
      direction: "sendonly",
      streams: [stream],
    });
    this.screenStreamRef = stream;
    this.screenTransceiver = tx;
    this.maybeAttachSframe(tx, "send");
    this.callbacks.onScreenShareStream?.(stream);
    this.emitTrackPublish(tx, "screen", true, [], "detail");

    track.addEventListener("ended", () => {
      if (this.screenStreamRef === stream) {
        this.stopScreenShare();
      }
    });

    return tx;
  }

  /** Stop and remove the active screen-share track. */
  public stopScreenShare(): void {
    const stream = this.screenStreamRef;
    const tx = this.screenTransceiver;
    this.screenStreamRef = null;
    this.screenTransceiver = null;

    if (tx) {
      this.emitTrackPublish(tx, "screen", false, [], "detail");
      try {
        tx.stop();
      } catch {
        // Ignore errors if already stopped during teardown.
      }
    }
    if (stream) {
      for (const track of stream.getTracks()) {
        track.stop();
      }
    }
    this.callbacks.onScreenShareStream?.(null);
  }

  /** Enable or disable local audio tracks. */
  public setAudioEnabled(enabled: boolean): void {
    if (!this.localStreamRef) return;
    for (const track of this.localStreamRef.getAudioTracks()) {
      track.enabled = enabled;
    }
    if (this.audioTransceiver) {
      this.emitTrackPublish(this.audioTransceiver, "audio", enabled, [], "");
    }
  }

  /** Enable or disable local camera video tracks (leaves screen share intact). */
  public setVideoEnabled(enabled: boolean): void {
    if (!this.localStreamRef) return;
    for (const track of this.localStreamRef.getVideoTracks()) {
      track.enabled = enabled;
    }
    if (this.videoTransceiver) {
      this.emitTrackPublish(
        this.videoTransceiver,
        "video",
        enabled,
        [...this.simulcastEncodings],
        "motion"
      );
    }
  }

  /** Pin or unpin a participant's video tile in the subscription preference. */
  public setPinnedParticipant(participantId: string | null): void {
    this.pinnedParticipantId = participantId;
    this.emitSubscriptionUpdate();
  }

  /** Update the requested `last-N` active camera stream cap. */
  public setLastN(lastN: number): void {
    this.lastN = Math.max(0, Math.floor(lastN));
    this.emitSubscriptionUpdate();
  }

  /** Update the desired maximum simulcast layer for subscribed videos. */
  public setMaxLayer(layer: SimulcastLayer): void {
    this.maxLayer = layer;
    this.emitSubscriptionUpdate();
  }

  /** Rotate the SFrame backend to a new MLS epoch secret. */
  public async rotateEpoch(
    newEpoch: number,
    exporterSecret: Uint8Array,
    nowMs = Date.now()
  ): Promise<void> {
    this.mlsEpoch = newEpoch;
    await this.sframeBackend?.rotateEpoch?.(newEpoch, exporterSecret, nowMs);
  }

  /** Apply an incoming `RoomRoster` update from the SFU. */
  public applyRoster(roster: GroupRoomRoster): void {
    this.roster = roster;
    this.mlsEpoch = roster.mlsEpoch;
    this.callbacks.onRosterChange?.(roster);
  }

  /** Apply a `MemberEvicted` event; tears down if `isSelf` is true. */
  public handleMemberEvicted(
    event: GroupMemberEvictedEvent,
    isSelf: boolean
  ): void {
    this.callbacks.onMemberEvicted?.(event);
    if (isSelf) {
      this.teardown();
      this.setState("evicted");
    } else {
      this.roster = {
        ...this.roster,
        mlsEpoch: event.newMlsEpoch,
        participants: this.roster.participants.filter(
          (p) =>
            !(
              p.accountId === event.evictedAccount &&
              p.deviceId === event.evictedDevice
            )
        ),
      };
      this.callbacks.onRosterChange?.(this.roster);
    }
  }

  /** Collect combined RTP and SFrame transform statistics. */
  public async getStatsSummary(): Promise<GroupCallStatsSummary> {
    let encryptedFrames = 0;
    let decryptedFrames = 0;
    let droppedFrames = 0;
    let encryptErrors = 0;
    let wireDiffersFromPlaintext = false;
    let lastSamplePlaintextHex: string | null = null;
    let lastSampleCiphertextHex: string | null = null;
    let sframeMode: SframeTransformMode = "unsupported";

    for (const attachment of this.transformAttachments) {
      const m = attachment.getMetrics();
      if (m.mode !== "unsupported") {
        sframeMode = m.mode;
      }
      encryptedFrames += m.encryptedFrames;
      decryptedFrames += m.decryptedFrames;
      droppedFrames += m.droppedFrames;
      encryptErrors += m.encryptErrors;
      if (m.wireDiffersFromPlaintext) {
        wireDiffersFromPlaintext = true;
      }
      if (m.lastSamplePlaintextHex) {
        lastSamplePlaintextHex = m.lastSamplePlaintextHex;
      }
      if (m.lastSampleCiphertextHex) {
        lastSampleCiphertextHex = m.lastSampleCiphertextHex;
      }
    }

    const audioTracks = (this.localStreamRef?.getAudioTracks() ?? []).map(
      (t) => ({
        enabled: t.enabled,
        readyState: t.readyState,
      })
    );
    const localVideoTracks = [
      ...(this.localStreamRef?.getVideoTracks() ?? []),
      ...(this.screenStreamRef?.getVideoTracks() ?? []),
    ];
    const videoTracks = localVideoTracks.map((t) => ({
      enabled: t.enabled,
      readyState: t.readyState,
      contentHint: t.contentHint,
    }));
    const remoteVideoTracks = Array.from(this.remoteTracks.values())
      .filter((r) => r.track.kind === "video")
      .map((r) => ({
        id: r.id,
        enabled: r.track.enabled,
        readyState: r.track.readyState,
        contentHint: r.contentHint,
      }));

    const summary: GroupCallStatsSummary = {
      state: this.state,
      connectionState: this.connectionState,
      outboundBytesSent: 0,
      inboundBytesReceived: 0,
      outboundPacketsSent: 0,
      inboundPacketsReceived: 0,
      packetsLost: 0,
      activeLocalTracks: [
        ...(this.localStreamRef?.getTracks() ?? []),
        ...(this.screenStreamRef?.getTracks() ?? []),
      ].filter((t) => t.readyState === "live").length,
      activeRemoteTracks: Array.from(this.remoteTracks.values()).filter(
        (r) => r.track.readyState === "live"
      ).length,
      screenShareActive: this.screenStreamRef !== null,
      sframeMode,
      sframeEncryptedFrames: encryptedFrames,
      sframeDecryptedFrames: decryptedFrames,
      sframeDroppedFrames: droppedFrames,
      sframeEncryptErrors: encryptErrors,
      sframeWireDiffersFromPlaintext: wireDiffersFromPlaintext,
      lastSamplePlaintextHex,
      lastSampleCiphertextHex,
      audioTracks,
      videoTracks,
      remoteVideoTracks,
    };

    if (this.pc && this.pc.connectionState !== "closed") {
      const report = await this.pc.getStats();
      report.forEach((stat) => {
        if (stat.type === "outbound-rtp") {
          summary.outboundBytesSent += Number(stat.bytesSent ?? 0);
          summary.outboundPacketsSent += Number(stat.packetsSent ?? 0);
        } else if (stat.type === "inbound-rtp") {
          summary.inboundBytesReceived += Number(stat.bytesReceived ?? 0);
          summary.inboundPacketsReceived += Number(stat.packetsReceived ?? 0);
          summary.packetsLost += Number(stat.packetsLost ?? 0);
        }
      });
    }

    return summary;
  }

  /**
   * Leave the group call: stop all transceivers, stop local & screen-share
   * tracks, close the `RTCPeerConnection`, and zeroize SFrame key material.
   */
  public leave(_reason = "client_leave"): void {
    if (this.closed && !this.pc && !this.localStreamRef && !this.screenStreamRef) {
      return;
    }
    this.setState("leaving");
    this.teardown();
    this.setState("idle");
  }

  private teardown(): void {
    this.closed = true;

    this.stopScreenShare();

    if (this.localStreamRef) {
      for (const track of this.localStreamRef.getTracks()) {
        track.stop();
      }
      this.localStreamRef = null;
    }

    if (this.pc) {
      const pc = this.pc;
      this.pc = null;
      pc.onicecandidate = null;
      pc.ontrack = null;
      pc.onconnectionstatechange = null;
      try {
        for (const tx of pc.getTransceivers()) {
          try {
            tx.stop();
          } catch {
            // Ignore transceiver already stopped.
          }
        }
      } catch {
        // Ignore getTransceivers on closing PC.
      }
      try {
        pc.close();
      } catch {
        // Ignore already closed errors.
      }
    }

    this.audioTransceiver = null;
    this.videoTransceiver = null;
    this.screenTransceiver = null;
    this.pendingCandidates = [];
    this.remoteTracks.clear();
    this.transformAttachments = [];
    this.sframeBackend?.zeroize?.();
    this.lastConnectionState = "closed";
    this.callbacks.onConnectionStateChange?.("closed");
  }

  private ensurePeerConnection(): RTCPeerConnection {
    if (this.pc && this.pc.connectionState !== "closed") {
      return this.pc;
    }
    const config: ExtendedRtcConfiguration = {
      iceServers: this.iceServers,
      iceTransportPolicy: this.iceTransportPolicy,
    };
    if (this.sframeBackend && !this.scriptTransformWorker) {
      config.encodedInsertableStreams = true;
    }
    const pc = new RTCPeerConnection(config);
    this.pc = pc;
    this.lastConnectionState = pc.connectionState;

    pc.onicecandidate = (event) => {
      if (this.closed || !event.candidate) return;
      const cand = event.candidate.toJSON();
      this.callbacks.onIceCandidate?.(cand);
      this.callbacks.onSignal?.({
        groupId: this.groupId,
        kind: "ice_candidate",
        sdpOrCandidate: JSON.stringify(cand),
        mlsEpoch: this.mlsEpoch,
      });
    };

    pc.ontrack = (event) => {
      if (this.closed) return;
      if (event.transceiver) {
        this.maybeAttachSframe(event.transceiver, "receive");
      }
      const stream =
        event.streams && event.streams[0]
          ? event.streams[0]
          : new MediaStream([event.track]);
      const kind: TrackKind =
        event.track.kind === "audio"
          ? "audio"
          : event.track.contentHint === "detail"
            ? "screen"
            : "video";
      const info: RemoteTrackInfo = {
        id: event.track.id,
        mid: event.transceiver?.mid ?? null,
        kind,
        contentHint: event.track.contentHint,
        track: event.track,
        stream,
      };
      this.remoteTracks.set(event.track.id, info);
      event.track.addEventListener("ended", () => {
        this.remoteTracks.delete(event.track.id);
        this.callbacks.onRemoteTrackEnded?.(event.track.id);
      });
      this.callbacks.onRemoteTrack?.(info);
    };

    pc.onconnectionstatechange = () => {
      if (this.pc !== pc) return;
      const conn = pc.connectionState;
      this.lastConnectionState = conn;
      this.callbacks.onConnectionStateChange?.(conn);
      if (conn === "connected") {
        this.setState("connected");
      } else if (conn === "closed" && this.state !== "evicted") {
        this.setState("idle");
      }
    };

    return pc;
  }

  private maybeAttachSframe(
    transceiver: RTCRtpTransceiver,
    direction: "send" | "receive"
  ): void {
    if (!this.sframeBackend) return;
    const attachment = attachSframeTransform(
      transceiver,
      direction,
      this.sframeBackend,
      { scriptTransformWorker: this.scriptTransformWorker }
    );
    if (this.requireSframe && attachment.mode === "unsupported") {
      throw new Error(
        `SFrame transform required but unsupported for ${direction} direction`
      );
    }
    this.transformAttachments.push(attachment);
  }

  private attachReceiveTransformsOnAllTransceivers(
    pc: RTCPeerConnection
  ): void {
    if (!this.sframeBackend) return;
    for (const tx of pc.getTransceivers()) {
      if (tx.direction === "recvonly" || tx.direction === "sendrecv") {
        this.maybeAttachSframe(tx, "receive");
      }
    }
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

  private emitTrackPublish(
    tx: RTCRtpTransceiver,
    kind: TrackKind,
    enabled: boolean,
    layers: SimulcastLayerSpec[],
    contentHint: string
  ): void {
    this.callbacks.onTrackPublish?.({
      groupId: this.groupId,
      mid: tx.mid ?? "",
      kind,
      enabled,
      layers,
      contentHint,
    });
  }

  private emitSubscriptionUpdate(): void {
    this.callbacks.onSubscriptionUpdate?.({
      groupId: this.groupId,
      lastN: this.lastN,
      pinnedParticipantId: this.pinnedParticipantId,
      maxLayer: this.maxLayer,
    });
  }

  private requirePeerConnection(): RTCPeerConnection {
    if (!this.pc || this.closed) {
      throw new Error("no active RTCPeerConnection in GroupCallClient");
    }
    return this.pc;
  }

  private setState(next: GroupCallState): void {
    if (this.state === next) return;
    this.state = next;
    this.callbacks.onStateChange?.(next);
  }
}

/** Wire envelope carried over a live signaling WebSocket for SFU group calls. */
export type GroupCallWsEnvelope =
  | { type: "group_call_signal"; payload: GroupCallSignalMessage }
  | { type: "track_publish"; payload: PublishedTrackInfo }
  | { type: "subscription_update"; payload: GroupSubscriptionUpdate }
  | { type: "room_roster"; payload: GroupRoomRoster }
  | { type: "member_evicted"; payload: GroupMemberEvictedEvent }
  | {
      type: "group_call_leave";
      payload: { groupId: string; reason: string };
    };

/** Minimal WebSocket-like interface for testability and reconnect wrappers. */
export interface SignalingSocketLike {
  readonly readyState: number;
  send(data: string | ArrayBuffer | Uint8Array): void;
  addEventListener(
    type: "message" | "close" | "open",
    listener: (ev: MessageEvent | Event) => void
  ): void;
  removeEventListener(
    type: "message" | "close" | "open",
    listener: (ev: MessageEvent | Event) => void
  ): void;
}

/** Handle returned by {@link attachGroupCallSignaling}. */
export interface GroupCallSignalingHandle {
  /** Send an outbound SFU signaling envelope if the socket is open. */
  sendEnvelope(env: GroupCallWsEnvelope): boolean;
  /** Feed an inbound envelope directly (useful when multiplexing frames). */
  handleInbound(env: GroupCallWsEnvelope): Promise<void>;
  /** Detach all WebSocket listeners cleanly without closing the socket. */
  detach(): void;
}

/** Options for {@link attachGroupCallSignaling}. */
export interface AttachGroupCallSignalingOptions {
  /** Local account ID used to detect self-eviction events. */
  selfAccountId?: string;
  /** Local device ID used to detect self-eviction events. */
  selfDeviceId?: string;
  /** Optional custom encoder/decoder when tunneling over binary protobuf. */
  encode?: (env: GroupCallWsEnvelope) => string | ArrayBuffer | Uint8Array;
  decode?: (raw: unknown) => GroupCallWsEnvelope | null;
  /** Optional hook invoked when the underlying signaling socket closes. */
  onSocketClose?: () => void;
}

const WS_OPEN_STATE = 1;

/**
 * Attach live WebSocket group-call signaling hooks to a {@link GroupCallClient}.
 *
 * Keeps media frames strictly out of the signaling channel — only SDP, ICE
 * candidates, track metadata, subscription preferences, roster updates, and
 * eviction notices transit this bridge.
 */
export function attachGroupCallSignaling(
  client: GroupCallClient,
  socket: SignalingSocketLike,
  options: AttachGroupCallSignalingOptions = {}
): GroupCallSignalingHandle {
  const encode = options.encode ?? ((env) => JSON.stringify(env));
  const decode =
    options.decode ??
    ((raw: unknown): GroupCallWsEnvelope | null => {
      if (typeof raw !== "string") return null;
      try {
        const parsed = JSON.parse(raw) as Partial<GroupCallWsEnvelope>;
        if (!parsed || typeof parsed.type !== "string" || !("payload" in parsed)) {
          return null;
        }
        return parsed as GroupCallWsEnvelope;
      } catch {
        return null;
      }
    });

  const sendEnvelope = (env: GroupCallWsEnvelope): boolean => {
    if (socket.readyState !== WS_OPEN_STATE) return false;
    socket.send(encode(env));
    return true;
  };

  const handleInbound = async (env: GroupCallWsEnvelope): Promise<void> => {
    if (!env.payload || env.payload.groupId !== client.groupId) {
      return;
    }
    switch (env.type) {
      case "group_call_signal": {
        const sig = env.payload;
        if (sig.kind === "offer" || sig.kind === "renegotiate") {
          await client.acceptOffer(sig.sdpOrCandidate);
        } else if (sig.kind === "answer") {
          await client.applyAnswer(sig.sdpOrCandidate);
        } else if (sig.kind === "ice_candidate") {
          try {
            const candidate = JSON.parse(
              sig.sdpOrCandidate
            ) as RTCIceCandidateInit;
            await client.addIceCandidate(candidate);
          } catch {
            // Ignore malformed trickle ICE candidate payloads.
          }
        }
        break;
      }
      case "room_roster":
        client.applyRoster(env.payload);
        break;
      case "member_evicted": {
        const ev = env.payload;
        const isSelf = Boolean(
          options.selfAccountId &&
            ev.evictedAccount === options.selfAccountId &&
            (!options.selfDeviceId || ev.evictedDevice === options.selfDeviceId)
        );
        client.handleMemberEvicted(ev, isSelf);
        break;
      }
      case "group_call_leave":
        client.leave(env.payload.reason);
        break;
      default:
        break;
    }
  };

  const onMessage = (ev: MessageEvent | Event) => {
    const data = (ev as MessageEvent).data;
    const parsed = decode(data);
    if (parsed) {
      void handleInbound(parsed);
    }
  };

  const onClose = () => {
    options.onSocketClose?.();
  };

  socket.addEventListener("message", onMessage);
  socket.addEventListener("close", onClose);

  return {
    sendEnvelope,
    handleInbound,
    detach(): void {
      socket.removeEventListener("message", onMessage);
      socket.removeEventListener("close", onClose);
    },
  };
}
