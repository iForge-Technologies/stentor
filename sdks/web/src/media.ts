/**
 * STREAM chunked AEAD math, HTTP byte-range helpers, and resumable encrypted
 * blob upload/download client utilities for Stentor Phase 5 (Media & files).
 *
 * Wire contract matches `stentor-crypto::stream` (XChaCha20-Poly1305):
 * - Nonce (24 B): `[nonce_prefix (15 B) || chunk_index BE (8 B) || is_final (1 B)]`
 * - AAD   (30 B): `[b"stentor:stream:v1" (17 B) || chunk_index BE (8 B) || is_final (1 B) || chunk_size BE u32 (4 B)]`
 * - Empty file (0 B plaintext) produces 1 final empty frame of 16 B (tag only).
 */

/** Default STREAM plaintext chunk size (64 KiB). */
export const DEFAULT_CHUNK_SIZE = 64 * 1024;
/** XChaCha20-Poly1305 key size in bytes. */
export const STREAM_KEY_SIZE = 32;
/** Per-stream random nonce prefix size in bytes. */
export const STREAM_NONCE_PREFIX_LEN = 15;
/** Full XChaCha20-Poly1305 nonce size in bytes. */
export const STREAM_NONCE_LEN = 24;
/** Poly1305 authentication tag overhead per frame in bytes. */
export const STREAM_TAG_SIZE = 16;
/** Domain separation prefix for STREAM frame AAD (17 ASCII bytes). */
export const STREAM_AAD_DOMAIN = "stentor:stream:v1";
/** Full STREAM frame AAD length in bytes. */
export const STREAM_AAD_LEN = 30;

/** Default HTTP PATCH upload part size (1 MiB, below server's 4 MiB cap). */
export const DEFAULT_UPLOAD_CHUNK_BYTES = 1024 * 1024;
/** Default maximum retries when resyncing a `409 Conflict` upload offset. */
export const DEFAULT_MAX_CONFLICT_RETRIES = 3;

const AAD_DOMAIN_BYTES = new TextEncoder().encode(STREAM_AAD_DOMAIN);
const MAX_U32 = 0xffffffff;
const DIGITS_ONLY = /^\d+$/;

/** Logical media kind matching `stentor-client-core::media::MediaKind`. */
export type MediaKind =
  | "image"
  | "video"
  | "audio"
  | "voice_note"
  | "document";

/**
 * E2EE media attachment metadata carried inside an MLS application message.
 * Mirrors `stentor-client-core::media::MediaAttachment`.
 */
export interface MediaAttachment {
  blob_id: string;
  kind: MediaKind;
  mime_type: string;
  file_name: string;
  plaintext_len: number;
  ciphertext_len: number;
  chunk_size: number;
  key_b64: string;
  nonce_prefix_b64: string;
  root_hash_hex: string;
  width?: number | null;
  height?: number | null;
  duration_ms?: number | null;
  waveform?: number[] | null;
  blurhash?: string | null;
  thumbnail_b64?: string | null;
  forwarded: boolean;
}

/** Aligned ciphertext byte range covering a requested plaintext byte range. */
export interface AlignedCiphertextRange {
  firstChunk: number;
  lastChunk: number;
  ctStart: number;
  ctEndInclusive: number;
  sliceOffsetInFirst: number;
  plaintextLen: number;
}

/** Inclusive byte range `[start, end]`. */
export interface ByteRange {
  start: number;
  end: number;
}

/** Progress snapshot emitted during resumable uploads. */
export interface TransferProgress {
  transferredBytes: number;
  totalBytes: number;
  nextOffset: number;
}

/** Response body returned by `POST /v1/blobs`. */
export interface BlobCreateResponse {
  blob_id: string;
  upload_offset: number;
  max_chunk_bytes: number;
  upload_token: string;
  upload_token_expires_at_ms?: number;
  expires_at_ms: number;
}

/** Response body returned by `POST /v1/blobs/{id}/finalize`. */
export interface BlobFinalizeResponse {
  blob_id: string;
  size_bytes: number;
  ref_id?: string;
  download_token: string;
  download_token_expires_at_ms?: number;
  expires_at_ms: number;
}

/** Options for {@link uploadEncryptedBlob}. */
export interface UploadEncryptedBlobOptions {
  /** Base HTTP URL of the Stentor server (e.g. `http://127.0.0.1:8443`). */
  httpUrl: string;
  /** Encrypted ciphertext blob to upload. */
  data: Uint8Array | Blob;
  /** Bearer device token for authentication. */
  token?: string;
  /** Optional short-lived capability token (e.g. when resuming). */
  capToken?: string;
  /** Existing blob ID to resume from `HEAD /v1/blobs/{id}`. */
  blobId?: string;
  /** Optional initial reference ID sent during finalize. */
  refId?: string;
  /** Optional conversation ID sent during finalize. */
  conversationId?: string;
  /** Optional SHA-256 root hash (64 hex chars) sent during create/finalize. */
  sha256RootHex?: string;
  /** Preferred HTTP PATCH part size in bytes. Capped to server `max_chunk_bytes`. */
  chunkSizeBytes?: number;
  /** Maximum retries on `409 Conflict` offset resync responses. */
  maxConflictRetries?: number;
  /** Optional cancellation signal. */
  signal?: AbortSignal;
  /** Invoked after each acknowledged chunk upload. */
  onProgress?: (progress: TransferProgress) => void;
  /** Invoked immediately after `POST /v1/blobs` succeeds so callers can persist resume state. */
  onCreated?: (created: BlobCreateResponse) => void;
  /** Optional custom `fetch` implementation for testing or non-browser runtimes. */
  fetchImpl?: typeof fetch;
}

/** Options for {@link fetchCiphertextRange}. */
export interface FetchCiphertextRangeOptions {
  /** Base HTTP URL of the Stentor server (e.g. `http://127.0.0.1:8443`). */
  httpUrl: string;
  /** Hex blob identifier. */
  blobId: string;
  /** Inclusive ciphertext start byte offset. */
  ctStart: number;
  /** Inclusive ciphertext end byte offset. */
  ctEndInclusive: number;
  /** Optional short-lived capability token passed via `?cap=`. */
  capToken?: string;
  /** Optional Bearer device token. */
  token?: string;
  /** Optional cancellation signal. */
  signal?: AbortSignal;
  /** Optional custom `fetch` implementation. */
  fetchImpl?: typeof fetch;
}

/** Result returned by {@link fetchCiphertextRange}. */
export interface FetchCiphertextRangeResult {
  bytes: Uint8Array;
  status: 200 | 206;
  contentRange: string | null;
}

function assertValidChunkSize(chunkSize: number): void {
  if (!Number.isSafeInteger(chunkSize) || chunkSize < 1 || chunkSize > MAX_U32) {
    throw new RangeError(`invalid STREAM chunk size: ${chunkSize}`);
  }
}

function assertNonNegativeSafeInt(value: number, label: string): void {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new RangeError(`invalid ${label}: ${value}`);
  }
}

function assertNotAborted(signal?: AbortSignal): void {
  if (signal?.aborted) {
    const err = new DOMException("Transfer aborted", "AbortError");
    throw err;
  }
}

/**
 * Total number of STREAM frames for a plaintext of length `plaintextLen`.
 * An empty file (`0` bytes) produces `1` final empty frame.
 */
export function totalChunksForPlaintext(
  plaintextLen: number,
  chunkSize = DEFAULT_CHUNK_SIZE
): number {
  assertNonNegativeSafeInt(plaintextLen, "plaintextLen");
  assertValidChunkSize(chunkSize);
  if (plaintextLen === 0) {
    return 1;
  }
  return Math.ceil(plaintextLen / chunkSize);
}

/**
 * Returns `true` if `chunkIndex` is the final frame for `totalPlaintextLen`.
 */
export function isFinalStreamChunk(
  chunkIndex: number,
  totalPlaintextLen: number,
  chunkSize = DEFAULT_CHUNK_SIZE
): boolean {
  assertNonNegativeSafeInt(chunkIndex, "chunkIndex");
  const count = totalChunksForPlaintext(totalPlaintextLen, chunkSize);
  return chunkIndex === count - 1;
}

/**
 * Compute exact ciphertext length for a given plaintext length.
 * Empty plaintext (`0`) produces a single final empty frame of `16` bytes.
 */
export function ciphertextLenForPlaintext(
  plaintextLen: number,
  chunkSize = DEFAULT_CHUNK_SIZE
): number {
  assertNonNegativeSafeInt(plaintextLen, "plaintextLen");
  assertValidChunkSize(chunkSize);
  if (plaintextLen === 0) {
    return STREAM_TAG_SIZE;
  }
  const chunks = Math.ceil(plaintextLen / chunkSize);
  const ctLen = plaintextLen + chunks * STREAM_TAG_SIZE;
  assertNonNegativeSafeInt(ctLen, "ciphertextLen");
  return ctLen;
}

/**
 * Compute exact plaintext length for a given ciphertext length.
 * Throws `RangeError` if the ciphertext length cannot represent valid STREAM frames.
 */
export function plaintextLenForCiphertext(
  ciphertextLen: number,
  chunkSize = DEFAULT_CHUNK_SIZE
): number {
  assertNonNegativeSafeInt(ciphertextLen, "ciphertextLen");
  assertValidChunkSize(chunkSize);
  if (ciphertextLen < STREAM_TAG_SIZE) {
    throw new RangeError(
      `invalid ciphertext length ${ciphertextLen}: smaller than tag size ${STREAM_TAG_SIZE}`
    );
  }
  if (ciphertextLen === STREAM_TAG_SIZE) {
    return 0;
  }
  const ctChunkSize = chunkSize + STREAM_TAG_SIZE;
  const fullChunks = Math.floor(ciphertextLen / ctChunkSize);
  const rem = ciphertextLen % ctChunkSize;
  if (rem === 0) {
    return fullChunks * chunkSize;
  }
  if (rem <= STREAM_TAG_SIZE) {
    throw new RangeError(
      `invalid ciphertext length ${ciphertextLen}: truncated final frame (rem=${rem})`
    );
  }
  return fullChunks * chunkSize + (rem - STREAM_TAG_SIZE);
}

/**
 * Map an inclusive plaintext byte range `[start, endInclusive]` onto the
 * minimal chunk-aligned ciphertext byte range required to decrypt it.
 */
export function mapPlaintextRangeToCiphertext(
  start: number,
  endInclusive: number,
  totalPlaintextLen: number,
  chunkSize = DEFAULT_CHUNK_SIZE
): AlignedCiphertextRange {
  assertNonNegativeSafeInt(start, "start");
  assertNonNegativeSafeInt(endInclusive, "endInclusive");
  assertNonNegativeSafeInt(totalPlaintextLen, "totalPlaintextLen");
  assertValidChunkSize(chunkSize);

  if (totalPlaintextLen === 0) {
    throw new RangeError("cannot map a byte range on an empty stream");
  }
  if (start > endInclusive || endInclusive >= totalPlaintextLen) {
    throw new RangeError(
      `plaintext range [${start}, ${endInclusive}] out of bounds for length ${totalPlaintextLen}`
    );
  }

  const ctChunkSize = chunkSize + STREAM_TAG_SIZE;
  const firstChunk = Math.floor(start / chunkSize);
  const lastChunk = Math.floor(endInclusive / chunkSize);
  const ctStart = firstChunk * ctChunkSize;
  const lastChunkPtStart = lastChunk * chunkSize;
  const lastChunkPtLen = Math.min(chunkSize, totalPlaintextLen - lastChunkPtStart);
  const ctEndInclusive =
    lastChunk * ctChunkSize + lastChunkPtLen + STREAM_TAG_SIZE - 1;
  const sliceOffsetInFirst = start - firstChunk * chunkSize;
  const plaintextLen = endInclusive - start + 1;

  return {
    firstChunk,
    lastChunk,
    ctStart,
    ctEndInclusive,
    sliceOffsetInFirst,
    plaintextLen,
  };
}

/**
 * Build the exact 24-byte XChaCha20-Poly1305 STREAM nonce:
 * `[noncePrefix (15 B) || chunkIndex BE u64 (8 B) || isFinal (1 B)]`.
 */
export function buildStreamNonce(
  noncePrefix: Uint8Array,
  chunkIndex: number,
  isFinal: boolean
): Uint8Array {
  if (noncePrefix.length !== STREAM_NONCE_PREFIX_LEN) {
    throw new RangeError(
      `noncePrefix must be ${STREAM_NONCE_PREFIX_LEN} bytes, got ${noncePrefix.length}`
    );
  }
  assertNonNegativeSafeInt(chunkIndex, "chunkIndex");

  const nonce = new Uint8Array(STREAM_NONCE_LEN);
  nonce.set(noncePrefix, 0);
  const view = new DataView(nonce.buffer, nonce.byteOffset, nonce.byteLength);
  view.setBigUint64(STREAM_NONCE_PREFIX_LEN, BigInt(chunkIndex), false);
  nonce[STREAM_NONCE_LEN - 1] = isFinal ? 0x01 : 0x00;
  return nonce;
}

/**
 * Build the exact 30-byte STREAM AAD:
 * `[b"stentor:stream:v1" (17 B) || chunkIndex BE u64 (8 B) || isFinal (1 B) || chunkSize BE u32 (4 B)]`.
 */
export function buildStreamAad(
  chunkIndex: number,
  isFinal: boolean,
  chunkSize = DEFAULT_CHUNK_SIZE
): Uint8Array {
  assertNonNegativeSafeInt(chunkIndex, "chunkIndex");
  assertValidChunkSize(chunkSize);

  const aad = new Uint8Array(STREAM_AAD_LEN);
  aad.set(AAD_DOMAIN_BYTES, 0);
  const view = new DataView(aad.buffer, aad.byteOffset, aad.byteLength);
  view.setBigUint64(AAD_DOMAIN_BYTES.length, BigInt(chunkIndex), false);
  aad[AAD_DOMAIN_BYTES.length + 8] = isFinal ? 0x01 : 0x00;
  view.setUint32(AAD_DOMAIN_BYTES.length + 9, chunkSize, false);
  return aad;
}

/**
 * Parse a single HTTP `Range: bytes=...` header against `totalLength`.
 * Supports closed (`bytes=start-end`), open-ended (`bytes=start-`), and suffix
 * (`bytes=-length`) ranges. Returns `null` when absent, malformed, multi-range,
 * or unsatisfiable.
 */
export function parseHttpByteRange(
  header: string | null,
  totalLength: number
): ByteRange | null {
  if (!header || !Number.isSafeInteger(totalLength) || totalLength <= 0) {
    return null;
  }
  const trimmed = header.trim();
  if (!trimmed.toLowerCase().startsWith("bytes=")) {
    return null;
  }
  const spec = trimmed.slice(6).trim();
  if (!spec || spec.includes(",")) {
    return null;
  }
  const parts = spec.split("-");
  if (parts.length !== 2) {
    return null;
  }
  const [startStr, endStr] = parts.map((p) => p.trim());

  if (startStr === "" && endStr === "") {
    return null;
  }

  // Suffix range: bytes=-N
  if (startStr === "") {
    if (!DIGITS_ONLY.test(endStr)) return null;
    const suffixLen = Number(endStr);
    if (!Number.isSafeInteger(suffixLen) || suffixLen <= 0) return null;
    const start = Math.max(0, totalLength - suffixLen);
    return { start, end: totalLength - 1 };
  }

  if (!DIGITS_ONLY.test(startStr)) return null;
  const start = Number(startStr);
  if (!Number.isSafeInteger(start) || start >= totalLength) {
    return null;
  }

  // Open-ended range: bytes=S-
  if (endStr === "") {
    return { start, end: totalLength - 1 };
  }

  // Closed range: bytes=S-E
  if (!DIGITS_ONLY.test(endStr)) return null;
  const end = Number(endStr);
  if (!Number.isSafeInteger(end) || end < start) {
    return null;
  }

  return { start, end: Math.min(end, totalLength - 1) };
}

/** Decode standard base64 string into a `Uint8Array`. */
export function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

/** Encode a `Uint8Array` into a standard base64 string. */
export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function buildBlobUrl(baseHttpUrl: string, path: string, capToken?: string): string {
  const base = baseHttpUrl.replace(/\/$/, "");
  const url = `${base}${path}`;
  if (capToken) {
    const sep = url.includes("?") ? "&" : "?";
    return `${url}${sep}cap=${encodeURIComponent(capToken)}`;
  }
  return url;
}

function buildAuthHeaders(token?: string, capToken?: string): Record<string, string> {
  const headers: Record<string, string> = {};
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  if (capToken) {
    headers["X-Stentor-Cap"] = capToken;
  }
  return headers;
}

function parseUploadOffsetHeader(res: Response): number | null {
  const raw = res.headers.get("Upload-Offset");
  if (!raw || !DIGITS_ONLY.test(raw.trim())) {
    return null;
  }
  const value = Number(raw.trim());
  return Number.isSafeInteger(value) ? value : null;
}

function sliceData(data: Uint8Array | Blob, start: number, end: number): BodyInit {
  if (data instanceof Uint8Array) {
    return data.slice(start, end);
  }
  return data.slice(start, end);
}

function dataByteLength(data: Uint8Array | Blob): number {
  return data instanceof Uint8Array ? data.byteLength : data.size;
}

/**
 * Upload an encrypted ciphertext blob using Stentor's resumable upload API:
 * `POST /v1/blobs` -> optional `HEAD` resume check -> `PATCH` chunks with
 * `Upload-Offset` (resyncing on `409 Conflict`) -> `POST /v1/blobs/{id}/finalize`.
 */
export async function uploadEncryptedBlob(
  opts: UploadEncryptedBlobOptions
): Promise<BlobFinalizeResponse> {
  const fetchFn = opts.fetchImpl ?? fetch;
  const totalBytes = dataByteLength(opts.data);
  const maxConflictRetries = opts.maxConflictRetries ?? DEFAULT_MAX_CONFLICT_RETRIES;

  let blobId = opts.blobId;
  let offset = 0;
  let effectiveCap = opts.capToken;
  let maxChunkBytes = opts.chunkSizeBytes ?? DEFAULT_UPLOAD_CHUNK_BYTES;

  assertNotAborted(opts.signal);

  if (!blobId) {
    const createRes = await fetchFn(buildBlobUrl(opts.httpUrl, "/v1/blobs"), {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...buildAuthHeaders(opts.token, opts.capToken),
      },
      body: JSON.stringify({
        expected_size: totalBytes,
        ...(opts.sha256RootHex ? { sha256_root_hex: opts.sha256RootHex } : {}),
      }),
      signal: opts.signal,
    });
    if (!createRes.ok) {
      throw new Error(
        `blob create failed (${createRes.status}): ${await createRes.text()}`
      );
    }
    const created = (await createRes.json()) as BlobCreateResponse;
    blobId = created.blob_id;
    offset = created.upload_offset ?? 0;
    effectiveCap = opts.capToken ?? created.upload_token;
    if (
      Number.isSafeInteger(created.max_chunk_bytes) &&
      created.max_chunk_bytes > 0
    ) {
      maxChunkBytes = Math.min(maxChunkBytes, created.max_chunk_bytes);
    }
    opts.onCreated?.(created);
  } else {
    const headRes = await fetchFn(
      buildBlobUrl(opts.httpUrl, `/v1/blobs/${encodeURIComponent(blobId)}`, effectiveCap),
      {
        method: "HEAD",
        headers: buildAuthHeaders(opts.token, effectiveCap),
        signal: opts.signal,
      }
    );
    if (!headRes.ok) {
      throw new Error(`blob HEAD resume check failed (${headRes.status})`);
    }
    const serverOffset = parseUploadOffsetHeader(headRes);
    if (serverOffset === null) {
      throw new Error("blob HEAD response missing valid Upload-Offset header");
    }
    offset = serverOffset;
  }

  let conflictRetries = 0;
  while (offset < totalBytes) {
    assertNotAborted(opts.signal);
    const end = Math.min(offset + maxChunkBytes, totalBytes);
    const chunkLen = end - offset;

    const patchRes = await fetchFn(
      buildBlobUrl(opts.httpUrl, `/v1/blobs/${encodeURIComponent(blobId)}`, effectiveCap),
      {
        method: "PATCH",
        headers: {
          "Content-Type": "application/octet-stream",
          "Upload-Offset": String(offset),
          ...buildAuthHeaders(opts.token, effectiveCap),
        },
        body: sliceData(opts.data, offset, end),
        signal: opts.signal,
      }
    );

    if (patchRes.status === 409) {
      conflictRetries += 1;
      if (conflictRetries > maxConflictRetries) {
        throw new Error(
          `blob upload exceeded max 409 offset resync retries (${maxConflictRetries})`
        );
      }
      let resyncOffset = parseUploadOffsetHeader(patchRes);
      if (resyncOffset === null) {
        try {
          const body = (await patchRes.json()) as { upload_offset?: number };
          if (
            typeof body.upload_offset === "number" &&
            Number.isSafeInteger(body.upload_offset) &&
            body.upload_offset >= 0
          ) {
            resyncOffset = body.upload_offset;
          }
        } catch {
          // Fall through to HEAD probe below.
        }
      }
      if (resyncOffset === null) {
        const probeRes = await fetchFn(
          buildBlobUrl(opts.httpUrl, `/v1/blobs/${encodeURIComponent(blobId)}`, effectiveCap),
          {
            method: "HEAD",
            headers: buildAuthHeaders(opts.token, effectiveCap),
            signal: opts.signal,
          }
        );
        resyncOffset = parseUploadOffsetHeader(probeRes);
      }
      if (resyncOffset === null || resyncOffset > totalBytes) {
        throw new Error("blob upload 409 resync failed: invalid server Upload-Offset");
      }
      offset = resyncOffset;
      continue;
    }

    if (!patchRes.ok) {
      throw new Error(
        `blob PATCH failed (${patchRes.status}): ${await patchRes.text()}`
      );
    }

    conflictRetries = 0;
    const serverOffset = parseUploadOffsetHeader(patchRes);
    offset = serverOffset !== null ? serverOffset : offset + chunkLen;
    opts.onProgress?.({
      transferredBytes: offset,
      totalBytes,
      nextOffset: offset,
    });
  }

  assertNotAborted(opts.signal);

  const finalizePayload: Record<string, string> = {};
  if (opts.refId) finalizePayload.ref_id = opts.refId;
  if (opts.conversationId) finalizePayload.conversation_id = opts.conversationId;
  if (opts.sha256RootHex) finalizePayload.sha256_root_hex = opts.sha256RootHex;

  const finalizeRes = await fetchFn(
    buildBlobUrl(
      opts.httpUrl,
      `/v1/blobs/${encodeURIComponent(blobId)}/finalize`,
      effectiveCap
    ),
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...buildAuthHeaders(opts.token, effectiveCap),
      },
      body: JSON.stringify(finalizePayload),
      signal: opts.signal,
    }
  );
  if (!finalizeRes.ok) {
    throw new Error(
      `blob finalize failed (${finalizeRes.status}): ${await finalizeRes.text()}`
    );
  }
  return (await finalizeRes.json()) as BlobFinalizeResponse;
}

/**
 * Fetch an inclusive ciphertext byte range via `GET /v1/blobs/{id}` with
 * `Range: bytes=ctStart-ctEndInclusive` (verifying HTTP `206` or `200`).
 */
export async function fetchCiphertextRange(
  opts: FetchCiphertextRangeOptions
): Promise<FetchCiphertextRangeResult> {
  assertNonNegativeSafeInt(opts.ctStart, "ctStart");
  assertNonNegativeSafeInt(opts.ctEndInclusive, "ctEndInclusive");
  if (opts.ctEndInclusive < opts.ctStart) {
    throw new RangeError(
      `invalid ciphertext range: [${opts.ctStart}, ${opts.ctEndInclusive}]`
    );
  }
  assertNotAborted(opts.signal);

  const fetchFn = opts.fetchImpl ?? fetch;
  const url = buildBlobUrl(
    opts.httpUrl,
    `/v1/blobs/${encodeURIComponent(opts.blobId)}`,
    opts.capToken
  );
  const res = await fetchFn(url, {
    method: "GET",
    headers: {
      Range: `bytes=${opts.ctStart}-${opts.ctEndInclusive}`,
      ...buildAuthHeaders(opts.token),
    },
    signal: opts.signal,
  });

  if (res.status !== 206 && res.status !== 200) {
    throw new Error(
      `blob range fetch failed (${res.status}): ${await res.text()}`
    );
  }

  const expectedLen = opts.ctEndInclusive - opts.ctStart + 1;
  const raw = new Uint8Array(await res.arrayBuffer());
  const contentRange = res.headers.get("Content-Range");

  if (res.status === 200) {
    if (raw.byteLength <= opts.ctEndInclusive) {
      throw new Error(
        `blob 200 response too short (${raw.byteLength} B) for range [${opts.ctStart}, ${opts.ctEndInclusive}]`
      );
    }
    return {
      bytes: raw.slice(opts.ctStart, opts.ctEndInclusive + 1),
      status: 200,
      contentRange,
    };
  }

  if (raw.byteLength !== expectedLen) {
    throw new Error(
      `blob 206 response length mismatch: expected ${expectedLen} B, got ${raw.byteLength} B`
    );
  }

  return {
    bytes: raw,
    status: 206,
    contentRange,
  };
}
