/**
 * Page-side bridge for `/media-sw.js`.
 *
 * Holds active media decryption keys strictly in page memory (never persisted
 * in the Service Worker or Cache Storage), answers `MessageChannel` range
 * requests by fetching aligned ciphertext ranges from the server, and invokes
 * a pluggable `decryptFrame` callback (e.g. backed by WASM XChaCha20-Poly1305).
 */

import {
  DEFAULT_CHUNK_SIZE,
  STREAM_KEY_SIZE,
  STREAM_NONCE_PREFIX_LEN,
  STREAM_TAG_SIZE,
  buildStreamAad,
  buildStreamNonce,
  fetchCiphertextRange,
  isFinalStreamChunk,
  mapPlaintextRangeToCiphertext,
  parseHttpByteRange,
} from "../../../sdks/web/src/media";

/** Default URL where the Service Worker script is served. */
export const MEDIA_SW_URL = "/media-sw.js";
/** Virtual path prefix intercepted by `media-sw.js`. */
export const MEDIA_SW_PREFIX = "/__stentor_media__/";
/** Message type shared with `public/media-sw.js`. */
export const MEDIA_DECRYPT_REQUEST_TYPE = "stentor-media-decrypt-range";

/** Arguments passed to the pluggable AEAD frame decryptor callback. */
export interface DecryptFrameParams {
  key: Uint8Array;
  nonce: Uint8Array;
  aad: Uint8Array;
  ciphertextFrame: Uint8Array;
  chunkIndex: number;
  isFinal: boolean;
}

/**
 * Pluggable per-frame XChaCha20-Poly1305 decryptor (typically wired to the
 * Stentor WASM worker). Must return the exact decrypted plaintext frame bytes
 * or throw on authentication failure.
 */
export type DecryptFrameFn = (
  params: DecryptFrameParams
) => Promise<Uint8Array> | Uint8Array;

/** Registration entry for an active seekable encrypted media stream. */
export interface ActiveMediaStream {
  blobId: string;
  /** Server base HTTP URL used with `fetchCiphertextRange` when `capabilityUrl` is omitted. */
  httpUrl?: string;
  /** Full capability download URL (`GET` with `Range` header), overrides `httpUrl` + `blobId`. */
  capabilityUrl?: string;
  /** Optional short-lived capability token passed via `?cap=`. */
  capToken?: string;
  /** Optional Bearer device token. */
  token?: string;
  /** 32-byte STREAM key (copied into memory and zeroed on unregister/dispose). */
  key: Uint8Array;
  /** 15-byte STREAM nonce prefix (copied into memory and zeroed on unregister/dispose). */
  noncePrefix: Uint8Array;
  /** Plaintext chunk size in bytes (defaults to `65536`). */
  chunkSize?: number;
  /** Total decrypted plaintext length in bytes. */
  plaintextLen: number;
  /** MIME type returned on the synthetic HTTP response. */
  contentType: string;
  /** Frame decryption function (e.g. WASM XChaCha20-Poly1305). */
  decryptFrame: DecryptFrameFn;
  /** Optional custom `fetch` implementation for tests. */
  fetchImpl?: typeof fetch;
}

/** Structured request sent by `public/media-sw.js` over `MessageChannel`. */
export interface MediaDecryptRangeRequest {
  type: typeof MEDIA_DECRYPT_REQUEST_TYPE;
  blobId: string;
  rangeHeader: string | null;
  method: string;
}

/** Structured success response returned to `public/media-sw.js`. */
export interface MediaDecryptRangeSuccess {
  ok: true;
  status: 200 | 206;
  start: number;
  end: number;
  totalLength: number;
  contentType: string;
  data: ArrayBuffer;
}

/** Structured error response returned to `public/media-sw.js`. */
export interface MediaDecryptRangeError {
  ok: false;
  status: number;
  totalLength?: number;
  error: string;
}

export type MediaDecryptRangeResponse =
  | MediaDecryptRangeSuccess
  | MediaDecryptRangeError;

interface StoredStream extends Omit<ActiveMediaStream, "chunkSize"> {
  chunkSize: number;
}

function zeroizeStream(stream: StoredStream): void {
  stream.key.fill(0);
  stream.noncePrefix.fill(0);
}

function isDecryptRequest(data: unknown): data is MediaDecryptRangeRequest {
  if (typeof data !== "object" || data === null) return false;
  const candidate = data as Record<string, unknown>;
  return (
    candidate.type === MEDIA_DECRYPT_REQUEST_TYPE &&
    typeof candidate.blobId === "string" &&
    (candidate.rangeHeader === null || typeof candidate.rangeHeader === "string") &&
    typeof candidate.method === "string"
  );
}

async function fetchRangeFromCapabilityUrl(
  capabilityUrl: string,
  ctStart: number,
  ctEndInclusive: number,
  fetchImpl: typeof fetch
): Promise<Uint8Array> {
  const res = await fetchImpl(capabilityUrl, {
    method: "GET",
    headers: { Range: `bytes=${ctStart}-${ctEndInclusive}` },
  });
  if (res.status !== 206 && res.status !== 200) {
    throw new Error(
      `capability URL range fetch failed (${res.status}): ${await res.text()}`
    );
  }
  const expectedLen = ctEndInclusive - ctStart + 1;
  const raw = new Uint8Array(await res.arrayBuffer());
  if (res.status === 200) {
    if (raw.byteLength <= ctEndInclusive) {
      throw new Error(
        `capability URL 200 response too short (${raw.byteLength} B)`
      );
    }
    return raw.slice(ctStart, ctEndInclusive + 1);
  }
  if (raw.byteLength !== expectedLen) {
    throw new Error(
      `capability URL 206 length mismatch: expected ${expectedLen} B, got ${raw.byteLength} B`
    );
  }
  return raw;
}

/**
 * Manages `/media-sw.js` registration and in-memory encrypted media streams
 * for `<video>` / `<audio>` seeking.
 */
export class MediaBridge {
  private readonly streams = new Map<string, StoredStream>();
  private listenerAttached = false;
  private readonly onMessage = (event: MessageEvent): void => {
    const port = event.ports[0];
    if (!port || !isDecryptRequest(event.data)) {
      return;
    }
    void this.handleRangeRequest(event.data)
      .then((reply) => {
        if (reply.ok) {
          port.postMessage(reply, [reply.data]);
        } else {
          port.postMessage(reply);
        }
      })
      .catch((err) => {
        const failure: MediaDecryptRangeError = {
          ok: false,
          status: 500,
          error: err instanceof Error ? err.message : String(err),
        };
        port.postMessage(failure);
      });
  };

  /** Register `/media-sw.js` and attach the `MessageChannel` listener. */
  public async registerServiceWorker(
    swUrl = MEDIA_SW_URL
  ): Promise<ServiceWorkerRegistration | null> {
    if (typeof navigator === "undefined" || !("serviceWorker" in navigator)) {
      return null;
    }
    this.attachListener();
    return navigator.serviceWorker.register(swUrl, { scope: "/" });
  }

  /** Attach the Service Worker `message` listener (idempotent). */
  public attachListener(): void {
    if (
      this.listenerAttached ||
      typeof navigator === "undefined" ||
      !("serviceWorker" in navigator)
    ) {
      return;
    }
    navigator.serviceWorker.addEventListener("message", this.onMessage);
    this.listenerAttached = true;
  }

  /** Detach the listener and zeroize all in-memory keys. */
  public dispose(): void {
    if (
      this.listenerAttached &&
      typeof navigator !== "undefined" &&
      "serviceWorker" in navigator
    ) {
      navigator.serviceWorker.removeEventListener("message", this.onMessage);
      this.listenerAttached = false;
    }
    for (const stream of this.streams.values()) {
      zeroizeStream(stream);
    }
    this.streams.clear();
  }

  /**
   * Register an active encrypted media stream in page memory and return its
   * playable virtual URL (`/__stentor_media__/<blobId>`).
   */
  public registerStream(stream: ActiveMediaStream): string {
    if (stream.key.byteLength !== STREAM_KEY_SIZE) {
      throw new RangeError(
        `stream key must be ${STREAM_KEY_SIZE} bytes, got ${stream.key.byteLength}`
      );
    }
    if (stream.noncePrefix.byteLength !== STREAM_NONCE_PREFIX_LEN) {
      throw new RangeError(
        `stream noncePrefix must be ${STREAM_NONCE_PREFIX_LEN} bytes, got ${stream.noncePrefix.byteLength}`
      );
    }
    if (!Number.isSafeInteger(stream.plaintextLen) || stream.plaintextLen < 0) {
      throw new RangeError(`invalid plaintextLen: ${stream.plaintextLen}`);
    }
    if (!stream.capabilityUrl && !stream.httpUrl) {
      throw new Error("registerStream requires either capabilityUrl or httpUrl");
    }

    const existing = this.streams.get(stream.blobId);
    if (existing) {
      zeroizeStream(existing);
    }

    const stored: StoredStream = {
      ...stream,
      key: stream.key.slice(),
      noncePrefix: stream.noncePrefix.slice(),
      chunkSize: stream.chunkSize ?? DEFAULT_CHUNK_SIZE,
    };
    this.streams.set(stream.blobId, stored);
    return this.getStreamUrl(stream.blobId);
  }

  /** Unregister a media stream and zeroize its in-memory key material. */
  public unregisterStream(blobId: string): boolean {
    const existing = this.streams.get(blobId);
    if (!existing) {
      return false;
    }
    zeroizeStream(existing);
    this.streams.delete(blobId);
    return true;
  }

  /** Return the synthetic Service Worker URL for a given `blobId`. */
  public getStreamUrl(blobId: string): string {
    return `${MEDIA_SW_PREFIX}${encodeURIComponent(blobId)}`;
  }

  /**
   * Handle a decrypt-range request from `/media-sw.js`:
   * maps the plaintext range to aligned ciphertext frames, fetches them from
   * the server, decrypts each frame via `decryptFrame`, and returns the exact
   * requested plaintext slice.
   */
  public async handleRangeRequest(
    req: MediaDecryptRangeRequest
  ): Promise<MediaDecryptRangeResponse> {
    const stream = this.streams.get(req.blobId);
    if (!stream) {
      return {
        ok: false,
        status: 404,
        error: `media stream not registered: ${req.blobId}`,
      };
    }

    if (stream.plaintextLen === 0) {
      if (req.rangeHeader !== null) {
        return {
          ok: false,
          status: 416,
          totalLength: 0,
          error: "range not satisfiable for empty stream",
        };
      }
      if (req.method !== "HEAD") {
        // Verify the final empty frame (16-byte AEAD tag) so truncation is detected.
        const fetchFn = stream.fetchImpl ?? fetch;
        const ct = stream.capabilityUrl
          ? await fetchRangeFromCapabilityUrl(
              stream.capabilityUrl,
              0,
              STREAM_TAG_SIZE - 1,
              fetchFn
            )
          : (
              await fetchCiphertextRange({
                httpUrl: stream.httpUrl!,
                blobId: stream.blobId,
                ctStart: 0,
                ctEndInclusive: STREAM_TAG_SIZE - 1,
                capToken: stream.capToken,
                token: stream.token,
                fetchImpl: fetchFn,
              })
            ).bytes;
        const nonce = buildStreamNonce(stream.noncePrefix, 0, true);
        const aad = buildStreamAad(0, true, stream.chunkSize);
        const pt = await stream.decryptFrame({
          key: stream.key,
          nonce,
          aad,
          ciphertextFrame: ct,
          chunkIndex: 0,
          isFinal: true,
        });
        if (pt.byteLength !== 0) {
          return {
            ok: false,
            status: 500,
            error: "empty stream decrypted to non-empty plaintext",
          };
        }
      }
      return {
        ok: true,
        status: 200,
        start: 0,
        end: 0,
        totalLength: 0,
        contentType: stream.contentType,
        data: new ArrayBuffer(0),
      };
    }

    const parsed = parseHttpByteRange(req.rangeHeader, stream.plaintextLen);
    if (req.rangeHeader !== null && parsed === null) {
      return {
        ok: false,
        status: 416,
        totalLength: stream.plaintextLen,
        error: "requested range not satisfiable",
      };
    }

    const isPartial = parsed !== null;
    const start = parsed ? parsed.start : 0;
    const end = parsed ? parsed.end : stream.plaintextLen - 1;

    if (req.method === "HEAD") {
      return {
        ok: true,
        status: isPartial ? 206 : 200,
        start,
        end,
        totalLength: stream.plaintextLen,
        contentType: stream.contentType,
        data: new ArrayBuffer(0),
      };
    }

    const aligned = mapPlaintextRangeToCiphertext(
      start,
      end,
      stream.plaintextLen,
      stream.chunkSize
    );

    const fetchFn = stream.fetchImpl ?? fetch;
    const ciphertext = stream.capabilityUrl
      ? await fetchRangeFromCapabilityUrl(
          stream.capabilityUrl,
          aligned.ctStart,
          aligned.ctEndInclusive,
          fetchFn
        )
      : (
          await fetchCiphertextRange({
            httpUrl: stream.httpUrl!,
            blobId: stream.blobId,
            ctStart: aligned.ctStart,
            ctEndInclusive: aligned.ctEndInclusive,
            capToken: stream.capToken,
            token: stream.token,
            fetchImpl: fetchFn,
          })
        ).bytes;

    const output = new Uint8Array(aligned.plaintextLen);
    let ctCursor = 0;
    let outCursor = 0;

    for (
      let chunkIndex = aligned.firstChunk;
      chunkIndex <= aligned.lastChunk;
      chunkIndex += 1
    ) {
      const chunkPtStart = chunkIndex * stream.chunkSize;
      const chunkPtLen = Math.min(
        stream.chunkSize,
        stream.plaintextLen - chunkPtStart
      );
      const chunkCtLen = chunkPtLen + STREAM_TAG_SIZE;
      const ciphertextFrame = ciphertext.subarray(ctCursor, ctCursor + chunkCtLen);
      ctCursor += chunkCtLen;

      if (ciphertextFrame.byteLength !== chunkCtLen) {
        return {
          ok: false,
          status: 500,
          error: `truncated ciphertext frame at chunk ${chunkIndex}`,
        };
      }

      const isFinal = isFinalStreamChunk(
        chunkIndex,
        stream.plaintextLen,
        stream.chunkSize
      );
      const nonce = buildStreamNonce(stream.noncePrefix, chunkIndex, isFinal);
      const aad = buildStreamAad(chunkIndex, isFinal, stream.chunkSize);
      const decrypted = await stream.decryptFrame({
        key: stream.key,
        nonce,
        aad,
        ciphertextFrame,
        chunkIndex,
        isFinal,
      });

      const sliceStart =
        chunkIndex === aligned.firstChunk ? aligned.sliceOffsetInFirst : 0;
      const remaining = aligned.plaintextLen - outCursor;
      const copyLen = Math.min(decrypted.byteLength - sliceStart, remaining);
      if (copyLen < 0 || decrypted.byteLength !== chunkPtLen) {
        return {
          ok: false,
          status: 500,
          error: `decrypted frame length mismatch at chunk ${chunkIndex}`,
        };
      }
      output.set(decrypted.subarray(sliceStart, sliceStart + copyLen), outCursor);
      outCursor += copyLen;
    }

    if (outCursor !== aligned.plaintextLen) {
      return {
        ok: false,
        status: 500,
        error: "decrypted range length mismatch",
      };
    }

    return {
      ok: true,
      status: isPartial ? 206 : 200,
      start,
      end,
      totalLength: stream.plaintextLen,
      contentType: stream.contentType,
      data: output.buffer,
    };
  }
}

/** Shared page-level `MediaBridge` instance for the reference PWA. */
export const mediaBridge = new MediaBridge();
