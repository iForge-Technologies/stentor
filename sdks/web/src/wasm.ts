/**
 * Lazy loader for the `wasm-pack`-built `stentor-client-wasm` bundle
 * (`sdks/web/pkg/stentor_client_wasm.js`).
 *
 * Exposes typed factories for `SframeContext` (wired directly into
 * {@link createWasmSframeAdapter}), `WasmRichTimelineEngine`,
 * `WasmLocalSearchIndex`, safe markdown parsing, SSRF URL validation, and
 * privacy-controlled presence helpers.
 */

import {
  createWasmSframeAdapter,
  type SframeTransformBackend,
  type WasmSframeContextLike,
} from "./group_calls";
import type {
  ApplyOutcome,
  MarkdownNode,
  MessageInfo,
  PrivacySettings,
  ReceiptEntry,
  ResolvedMessage,
  RichEnvelope,
  SearchDocument,
  SearchHit,
  ValidatedUrl,
} from "./rich_messaging";

export interface WasmRichTimelineEngineLike {
  add_group_admin(accountId: string): void;
  apply_envelope_json(envelopeJson: string): string;
  apply_forward_json(sourceMsgId: string, envelopeJson: string): string;
  delete_for_me(msgId: string): void;
  is_tombstoned(msgId: string): boolean;
  prune_expired(nowMs: number): string;
  timeline_json(conversationId: string, nowMs: number): string;
  account_data_json(): string;
  active_stories_json(nowMs: number): string;
  free?(): void;
}

export interface WasmLocalSearchIndexLike {
  upsert_json(docJson: string): void;
  remove(msgId: string): boolean;
  clear_conversation(conversationId: string): number;
  query_json(
    queryText: string,
    conversationFilter: string | undefined,
    limit: number
  ): string;
  doc_count(): number;
  export_snapshot_json(): string;
  import_snapshot_json(snapshotJson: string): void;
  free?(): void;
}

export interface StentorWasmModule {
  default: (moduleOrPath?: unknown) => Promise<unknown>;
  protocol_version(): number;
  new_uuid_v7(): string;
  direct_conversation_id(accountA: string, accountB: string): string;
  encode_hello(clientVersion: string): Uint8Array;
  encode_send_opaque(
    clientMsgId: string,
    conversationId: string,
    opaquePayload: Uint8Array
  ): Uint8Array;
  decode_envelope_kind(raw: Uint8Array): string;
  group_receipt_cap(): number;
  default_edit_window_ms(): number;
  parse_safe_markdown_json(input: string): string;
  validate_preview_url(rawUrl: string): string;
  should_share_last_seen(settingsJson: string, isContact: boolean): boolean;
  effective_last_seen_ms(
    settingsJson: string,
    isContact: boolean,
    actualLastSeenMs: number
  ): number;
  build_message_info_json(
    msgId: string,
    memberCount: number,
    receiptsJson: string
  ): string;
  SframeContext: new (
    senderId: bigint | number,
    epoch: bigint | number,
    exporterSecret: Uint8Array,
    graceMs: bigint | number
  ) => WasmSframeContextLike & { free?(): void };
  WasmRichTimelineEngine: new (editWindowMs: number) => WasmRichTimelineEngineLike;
  WasmLocalSearchIndex: new () => WasmLocalSearchIndexLike;
}

let cachedModule: StentorWasmModule | null = null;
let initPromise: Promise<StentorWasmModule> | null = null;

/** Options for {@link initStentorWasm}. */
export interface InitStentorWasmOptions {
  /** Override JS glue module specifier (defaults to `../pkg/stentor_client_wasm.js`). */
  jsModuleUrl?: string;
  /** Optional explicit `.wasm` URL or `ArrayBuffer` passed to `init()`. */
  wasmBinaryOrUrl?: string | URL | ArrayBuffer | Response | WebAssembly.Module;
}

/**
 * Load and initialize the `stentor-client-wasm` module once per worker/window.
 */
export async function initStentorWasm(
  options: InitStentorWasmOptions = {}
): Promise<StentorWasmModule> {
  if (cachedModule) return cachedModule;
  if (initPromise) return initPromise;

  const specifier = options.jsModuleUrl ?? "../pkg/stentor_client_wasm.js";
  initPromise = (async () => {
    const mod = (await import(
      /* @vite-ignore */ specifier
    )) as StentorWasmModule;
    if (options.wasmBinaryOrUrl !== undefined) {
      await mod.default(options.wasmBinaryOrUrl);
    } else {
      await mod.default();
    }
    cachedModule = mod;
    return mod;
  })().catch((err) => {
    initPromise = null;
    throw err;
  });

  return initPromise;
}

/** Return the previously initialized WASM module, or `null` if not yet loaded. */
export function getStentorWasm(): StentorWasmModule | null {
  return cachedModule;
}

/**
 * Construct an RFC 9605 SFrame transform backend backed by the real
 * `stentor-client-wasm` `SframeContext` (`sframe = "=2.1.1"`).
 */
export async function createLoadedWasmSframeAdapter(params: {
  senderId: number | bigint;
  epoch: number | bigint;
  exporterSecret: Uint8Array;
  graceMs?: number | bigint;
  remoteSenderIds?: (number | bigint)[];
  wasmOptions?: InitStentorWasmOptions;
}): Promise<SframeTransformBackend> {
  const mod = await initStentorWasm(params.wasmOptions);
  const ctx = new mod.SframeContext(
    BigInt(params.senderId),
    BigInt(params.epoch),
    params.exporterSecret,
    BigInt(params.graceMs ?? 5_000)
  ) as WasmSframeContextLike & {
    register_remote_sender?(senderId: bigint): void;
  };
  if (params.remoteSenderIds && ctx.register_remote_sender) {
    for (const rid of params.remoteSenderIds) {
      ctx.register_remote_sender(BigInt(rid));
    }
  }
  return createWasmSframeAdapter(ctx);
}

/** Typed wrapper around `WasmRichTimelineEngine`. */
export class RichTimelineClient {
  private readonly inner: WasmRichTimelineEngineLike;

  constructor(mod: StentorWasmModule, editWindowMs = 0) {
    this.inner = new mod.WasmRichTimelineEngine(editWindowMs);
  }

  public addGroupAdmin(accountId: string): void {
    this.inner.add_group_admin(accountId);
  }

  public applyEnvelope(envelope: RichEnvelope): ApplyOutcome {
    return JSON.parse(
      this.inner.apply_envelope_json(JSON.stringify(envelope))
    ) as ApplyOutcome;
  }

  public applyForward(
    sourceMsgId: string,
    envelope: RichEnvelope
  ): ApplyOutcome {
    return JSON.parse(
      this.inner.apply_forward_json(sourceMsgId, JSON.stringify(envelope))
    ) as ApplyOutcome;
  }

  public deleteForMe(msgId: string): void {
    this.inner.delete_for_me(msgId);
  }

  public isTombstoned(msgId: string): boolean {
    return this.inner.is_tombstoned(msgId);
  }

  public pruneExpired(nowMs: number): string[] {
    return JSON.parse(this.inner.prune_expired(nowMs)) as string[];
  }

  public getTimeline(conversationId: string, nowMs: number): ResolvedMessage[] {
    return JSON.parse(
      this.inner.timeline_json(conversationId, nowMs)
    ) as ResolvedMessage[];
  }

  public dispose(): void {
    this.inner.free?.();
  }
}

/** Typed wrapper around `WasmLocalSearchIndex` (strictly client-side). */
export class LocalSearchClient {
  private readonly inner: WasmLocalSearchIndexLike;

  constructor(mod: StentorWasmModule) {
    this.inner = new mod.WasmLocalSearchIndex();
  }

  public upsert(doc: SearchDocument): void {
    this.inner.upsert_json(JSON.stringify(doc));
  }

  public remove(msgId: string): boolean {
    return this.inner.remove(msgId);
  }

  public clearConversation(conversationId: string): number {
    return this.inner.clear_conversation(conversationId);
  }

  public query(
    queryText: string,
    conversationFilter?: string,
    limit = 50
  ): SearchHit[] {
    return JSON.parse(
      this.inner.query_json(queryText, conversationFilter, limit)
    ) as SearchHit[];
  }

  public docCount(): number {
    return this.inner.doc_count();
  }

  public exportSnapshot(): string {
    return this.inner.export_snapshot_json();
  }

  public importSnapshot(snapshotJson: string): void {
    this.inner.import_snapshot_json(snapshotJson);
  }

  public dispose(): void {
    this.inner.free?.();
  }
}

/** Parse safe markdown using the initialized WASM module. */
export function parseSafeMarkdownWasm(
  mod: StentorWasmModule,
  input: string
): MarkdownNode[] {
  return JSON.parse(mod.parse_safe_markdown_json(input)) as MarkdownNode[];
}

/** Validate a link-preview URL against SSRF rules using the initialized WASM module. */
export function validatePreviewUrlWasm(
  mod: StentorWasmModule,
  rawUrl: string
): ValidatedUrl {
  return JSON.parse(mod.validate_preview_url(rawUrl)) as ValidatedUrl;
}

/** Compute privacy-controlled `last_seen_ms` using the initialized WASM module. */
export function effectiveLastSeenMsWasm(
  mod: StentorWasmModule,
  settings: PrivacySettings,
  isContact: boolean,
  actualLastSeenMs: number
): number {
  return mod.effective_last_seen_ms(
    JSON.stringify(settings),
    isContact,
    actualLastSeenMs
  );
}

/** Build a `MessageInfo` summary respecting `GROUP_RECEIPT_CAP` via WASM. */
export function buildMessageInfoWasm(
  mod: StentorWasmModule,
  msgId: string,
  memberCount: number,
  receipts: ReceiptEntry[]
): MessageInfo {
  return JSON.parse(
    mod.build_message_info_json(msgId, memberCount, JSON.stringify(receipts))
  ) as MessageInfo;
}
