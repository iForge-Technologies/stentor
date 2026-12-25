/**
 * Main-thread bridge for the off-main-thread OPFS storage Dedicated Web Worker.
 *
 * Gracefully degrades to an in-memory Map when Web Workers, OPFS
 * `FileSystemSyncAccessHandle`, or IndexedDB are unavailable (e.g., restricted
 * browsers or SSR). Debounces rapid writes via `scheduleSet` so keystrokes and
 * timeline updates never block or spam the UI thread.
 */

import type {
  StorageBackendKind,
  StorageBatchOp,
  StorageWorkerRequest,
  StorageWorkerResponse,
} from "./storageWorker";

export type { StorageBackendKind, StorageBatchOp };

type DistributiveOmit<T, K extends PropertyKey> = T extends unknown
  ? Omit<T, K>
  : never;

type StorageWorkerPayload = DistributiveOmit<StorageWorkerRequest, "id">;

interface PendingRequest {
  resolve: (res: StorageWorkerResponse) => void;
  reject: (err: Error) => void;
}

const DEFAULT_DEBOUNCE_MS = 250;

export class StorageBridge {
  private worker: Worker | null = null;
  private initPromise: Promise<StorageBackendKind> | null = null;
  private backend: StorageBackendKind = "memory";
  private nextId = 1;
  private readonly pending = new Map<number, PendingRequest>();
  private readonly fallback = new Map<string, unknown>();
  private readonly queuedOps = new Map<string, StorageBatchOp>();
  private flushTimer: number | null = null;
  private lockAbort: AbortController | null = null;
  private useFallbackOnly = false;

  public getBackend(): StorageBackendKind {
    return this.backend;
  }

  public init(): Promise<StorageBackendKind> {
    if (this.initPromise) return this.initPromise;
    this.useFallbackOnly = false;
    this.initPromise = this.startWorker().catch(() => {
      this.useFallbackOnly = true;
      this.backend = "memory";
      return "memory" as const;
    });
    return this.initPromise;
  }

  private async startWorker(): Promise<StorageBackendKind> {
    if (typeof window === "undefined" || typeof Worker === "undefined") {
      this.useFallbackOnly = true;
      this.backend = "memory";
      return "memory";
    }

    // Acquire a non-blocking Web Lock when supported so two tabs don't race on OPFS sync handle.
    let lockHeld = true;
    if (typeof navigator !== "undefined" && "locks" in navigator) {
      lockHeld = await new Promise<boolean>((resolve) => {
        const controller = new AbortController();
        this.lockAbort = controller;
        void navigator.locks
          .request(
            "stentor-opfs-writer",
            { ifAvailable: true, signal: controller.signal },
            async (lock) => {
              if (!lock) {
                resolve(false);
                return;
              }
              resolve(true);
              await new Promise<void>((release) => {
                controller.signal.addEventListener("abort", () => release(), {
                  once: true,
                });
              });
            }
          )
          .catch(() => {
            resolve(false);
          });
      });
    }

    if (!lockHeld) {
      // Another tab owns the OPFS writer lock; stay responsive with local memory.
      this.useFallbackOnly = true;
      this.backend = "memory";
      return "memory";
    }

    const worker = new Worker(new URL("./storageWorker.ts", import.meta.url), {
      type: "module",
      name: "stentor-storage-worker",
    });

    worker.addEventListener("message", (event: MessageEvent<StorageWorkerResponse>) => {
      const msg = event.data;
      if (!msg || typeof msg.id !== "number") return;
      const entry = this.pending.get(msg.id);
      if (!entry) return;
      this.pending.delete(msg.id);
      entry.resolve(msg);
    });

    worker.addEventListener("error", () => {
      this.failAllPending("storage worker failed");
      this.worker = null;
      this.useFallbackOnly = true;
      this.backend = "memory";
    });

    this.worker = worker;
    const reply = await this.send({ type: "init" });
    if (reply.ok) {
      this.backend = reply.backend;
      return reply.backend;
    }
    this.useFallbackOnly = true;
    this.backend = "memory";
    return "memory";
  }

  private failAllPending(reason: string): void {
    for (const entry of this.pending.values()) {
      entry.reject(new Error(reason));
    }
    this.pending.clear();
  }

  private send(payload: StorageWorkerPayload): Promise<StorageWorkerResponse> {
    if (!this.worker || this.useFallbackOnly) {
      return Promise.resolve({
        id: 0,
        ok: false,
        error: "worker unavailable",
      });
    }
    const id = this.nextId;
    this.nextId += 1;
    return new Promise<StorageWorkerResponse>((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      try {
        this.worker!.postMessage({ ...payload, id } as StorageWorkerRequest);
      } catch (err) {
        this.pending.delete(id);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  public async get<T>(key: string): Promise<T | undefined> {
    await this.init();
    if (this.useFallbackOnly) {
      return this.fallback.get(key) as T | undefined;
    }
    const res = await this.send({ type: "get", key });
    return res.ok ? (res.value as T | undefined) : (this.fallback.get(key) as T | undefined);
  }

  public async set<T>(key: string, value: T): Promise<void> {
    this.fallback.set(key, value);
    await this.init();
    if (this.useFallbackOnly) return;
    await this.send({ type: "put", key, value });
  }

  public async remove(key: string): Promise<void> {
    this.fallback.delete(key);
    await this.init();
    if (this.useFallbackOnly) return;
    await this.send({ type: "delete", key });
  }

  public async batch(ops: StorageBatchOp[]): Promise<void> {
    if (ops.length === 0) return;
    for (const item of ops) {
      if (item.op === "put") {
        this.fallback.set(item.key, item.value);
      } else {
        this.fallback.delete(item.key);
      }
    }
    await this.init();
    if (this.useFallbackOnly) return;
    await this.send({ type: "batch", ops });
  }

  /**
   * Queue a debounced off-main-thread write so high-frequency edits (like
   * message drafts) coalesce into a single worker batch.
   */
  public scheduleSet<T>(key: string, value: T, delayMs = DEFAULT_DEBOUNCE_MS): void {
    this.fallback.set(key, value);
    this.queuedOps.set(key, { op: "put", key, value });
    if (this.flushTimer !== null || typeof window === "undefined") return;
    this.flushTimer = window.setTimeout(() => {
      this.flushTimer = null;
      void this.flushPending();
    }, delayMs);
  }

  public async flushPending(): Promise<void> {
    if (this.flushTimer !== null && typeof window !== "undefined") {
      window.clearTimeout(this.flushTimer);
      this.flushTimer = null;
    }
    if (this.queuedOps.size === 0) return;
    const ops = Array.from(this.queuedOps.values());
    this.queuedOps.clear();
    await this.batch(ops);
  }

  public dispose(): void {
    if (this.flushTimer !== null && typeof window !== "undefined") {
      window.clearTimeout(this.flushTimer);
      this.flushTimer = null;
    }
    this.queuedOps.clear();
    const w = this.worker;
    this.worker = null;
    this.initPromise = null;
    if (w) {
      try {
        w.postMessage({ id: this.nextId++, type: "close" });
      } catch {
        // Ignore teardown post failures.
      }
      w.terminate();
    }
    this.failAllPending("storage bridge disposed");
    if (this.lockAbort) {
      this.lockAbort.abort();
      this.lockAbort = null;
    }
  }
}

export const storageBridge = new StorageBridge();
