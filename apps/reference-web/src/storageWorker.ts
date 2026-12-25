/**
 * Dedicated Web Worker for off-main-thread client state persistence.
 *
 * Storage backend priority:
 *   1. OPFS (`FileSystemSyncAccessHandle`) — atomic binary snapshot (`STFS` v1)
 *   2. IndexedDB — asynchronous object-store fallback for browsers without sync handles
 *   3. In-memory Map — graceful fallback for restricted / headless contexts
 *
 * Strictly stores non-secret UI preferences and opaque/encrypted client snapshots.
 * Auth bearer tokens and raw cryptographic keys MUST NEVER be written here.
 */

export type StorageBackendKind = "opfs" | "indexeddb" | "memory";

export type StorageBatchOp =
  | { op: "put"; key: string; value: unknown }
  | { op: "delete"; key: string };

export type StorageWorkerRequest =
  | { id: number; type: "init" }
  | { id: number; type: "get"; key: string }
  | { id: number; type: "put"; key: string; value: unknown }
  | { id: number; type: "delete"; key: string }
  | { id: number; type: "getAll" }
  | { id: number; type: "batch"; ops: StorageBatchOp[] }
  | { id: number; type: "clear" }
  | { id: number; type: "close" };

export type StorageWorkerResponse =
  | { id: number; ok: true; backend: StorageBackendKind; value?: unknown }
  | { id: number; ok: false; error: string };

interface SyncAccessHandleLike {
  getSize(): number;
  read(buffer: ArrayBufferView, options?: { at?: number }): number;
  write(buffer: ArrayBufferView, options?: { at?: number }): number;
  truncate(newSize: number): void;
  flush(): void;
  close(): void;
}

interface SyncFileHandleLike {
  createSyncAccessHandle?: () => Promise<SyncAccessHandleLike>;
}

const OPFS_FILE_NAME = "stentor-state-v1.bin";
const MAGIC = new Uint8Array([0x53, 0x54, 0x46, 0x53]); // "STFS"
const HEADER_SIZE = 9; // 4-byte magic + 1-byte version + 4-byte payload len (LE)
const FORMAT_VERSION = 1;
const IDB_NAME = "stentor-kv-fallback-v1";
const IDB_STORE = "kv";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

let backend: StorageBackendKind = "memory";
let initialized = false;
let cache = new Map<string, unknown>();
let opfsHandle: SyncAccessHandleLike | null = null;
let idb: IDBDatabase | null = null;

function encodeSnapshot(map: Map<string, unknown>): Uint8Array {
  const obj: Record<string, unknown> = Object.create(null);
  for (const [k, v] of map.entries()) {
    obj[k] = v;
  }
  const payload = encoder.encode(JSON.stringify(obj));
  const out = new Uint8Array(HEADER_SIZE + payload.byteLength);
  out.set(MAGIC, 0);
  out[4] = FORMAT_VERSION;
  const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
  view.setUint32(5, payload.byteLength, true);
  out.set(payload, HEADER_SIZE);
  return out;
}

function decodeSnapshot(raw: Uint8Array): Map<string, unknown> {
  const out = new Map<string, unknown>();
  if (raw.byteLength < HEADER_SIZE) return out;
  for (let i = 0; i < MAGIC.length; i += 1) {
    if (raw[i] !== MAGIC[i]) return out;
  }
  if (raw[4] !== FORMAT_VERSION) return out;
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const len = view.getUint32(5, true);
  if (HEADER_SIZE + len > raw.byteLength) return out;
  const parsed: unknown = JSON.parse(
    decoder.decode(raw.subarray(HEADER_SIZE, HEADER_SIZE + len))
  );
  if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
    for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
      out.set(k, v);
    }
  }
  return out;
}

async function tryInitOpfs(): Promise<boolean> {
  try {
    const nav = self.navigator as Navigator & {
      storage?: { getDirectory?: () => Promise<FileSystemDirectoryHandle> };
    };
    if (!nav?.storage?.getDirectory) return false;
    const root = await nav.storage.getDirectory();
    const fileHandle = (await root.getFileHandle(OPFS_FILE_NAME, {
      create: true,
    })) as SyncFileHandleLike;
    if (typeof fileHandle.createSyncAccessHandle !== "function") {
      return false;
    }
    const handle = await fileHandle.createSyncAccessHandle();
    const size = handle.getSize();
    const loaded = new Map<string, unknown>();
    if (size >= HEADER_SIZE) {
      const buf = new Uint8Array(size);
      handle.read(buf, { at: 0 });
      try {
        const decoded = decodeSnapshot(buf);
        for (const [k, v] of decoded.entries()) loaded.set(k, v);
      } catch {
        // Corrupt snapshot: reset cleanly rather than crashing the worker.
      }
    }
    opfsHandle = handle;
    cache = loaded;
    backend = "opfs";
    return true;
  } catch {
    return false;
  }
}

function flushOpfs(): void {
  if (!opfsHandle) return;
  const bytes = encodeSnapshot(cache);
  opfsHandle.truncate(0);
  opfsHandle.write(bytes, { at: 0 });
  opfsHandle.flush();
}

function tryInitIndexedDb(): Promise<boolean> {
  return new Promise((resolve) => {
    try {
      if (typeof indexedDB === "undefined") {
        resolve(false);
        return;
      }
      const req = indexedDB.open(IDB_NAME, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(IDB_STORE)) {
          db.createObjectStore(IDB_STORE);
        }
      };
      req.onsuccess = () => {
        const db = req.result;
        idb = db;
        backend = "indexeddb";
        try {
          const tx = db.transaction(IDB_STORE, "readonly");
          const store = tx.objectStore(IDB_STORE);
          const cursorReq = store.openCursor();
          const loaded = new Map<string, unknown>();
          cursorReq.onsuccess = () => {
            const cursor = cursorReq.result;
            if (cursor) {
              loaded.set(String(cursor.key), cursor.value);
              cursor.continue();
            } else {
              cache = loaded;
              resolve(true);
            }
          };
          cursorReq.onerror = () => resolve(true);
        } catch {
          resolve(true);
        }
      };
      req.onerror = () => resolve(false);
      req.onblocked = () => resolve(false);
    } catch {
      resolve(false);
    }
  });
}

function writeIdbOps(ops: StorageBatchOp[]): Promise<void> {
  const db = idb;
  if (!db || ops.length === 0) return Promise.resolve();
  return new Promise((resolve, reject) => {
    try {
      const tx = db.transaction(IDB_STORE, "readwrite");
      const store = tx.objectStore(IDB_STORE);
      for (const item of ops) {
        if (item.op === "put") {
          store.put(item.value, item.key);
        } else {
          store.delete(item.key);
        }
      }
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error("IndexedDB transaction failed"));
      tx.onabort = () => reject(tx.error ?? new Error("IndexedDB transaction aborted"));
    } catch (err) {
      reject(err);
    }
  });
}

function clearIdb(): Promise<void> {
  const db = idb;
  if (!db) return Promise.resolve();
  return new Promise((resolve, reject) => {
    try {
      const tx = db.transaction(IDB_STORE, "readwrite");
      tx.objectStore(IDB_STORE).clear();
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error("IndexedDB clear failed"));
    } catch (err) {
      reject(err);
    }
  });
}

async function ensureInit(): Promise<void> {
  if (initialized) return;
  if (await tryInitOpfs()) {
    initialized = true;
    return;
  }
  if (await tryInitIndexedDb()) {
    initialized = true;
    return;
  }
  backend = "memory";
  initialized = true;
}

function closeResources(): void {
  if (opfsHandle) {
    try {
      opfsHandle.flush();
      opfsHandle.close();
    } catch {
      // Ignore close errors during worker teardown.
    }
    opfsHandle = null;
  }
  if (idb) {
    try {
      idb.close();
    } catch {
      // Ignore close errors during worker teardown.
    }
    idb = null;
  }
  initialized = false;
}

async function handleRequest(req: StorageWorkerRequest): Promise<StorageWorkerResponse> {
  if (req.type === "close") {
    closeResources();
    return { id: req.id, ok: true, backend };
  }

  await ensureInit();

  switch (req.type) {
    case "init":
      return { id: req.id, ok: true, backend };

    case "get":
      return { id: req.id, ok: true, backend, value: cache.get(req.key) };

    case "put": {
      cache.set(req.key, req.value);
      if (backend === "opfs") {
        flushOpfs();
      } else if (backend === "indexeddb") {
        await writeIdbOps([{ op: "put", key: req.key, value: req.value }]);
      }
      return { id: req.id, ok: true, backend };
    }

    case "delete": {
      cache.delete(req.key);
      if (backend === "opfs") {
        flushOpfs();
      } else if (backend === "indexeddb") {
        await writeIdbOps([{ op: "delete", key: req.key }]);
      }
      return { id: req.id, ok: true, backend };
    }

    case "batch": {
      for (const item of req.ops) {
        if (item.op === "put") {
          cache.set(item.key, item.value);
        } else {
          cache.delete(item.key);
        }
      }
      if (backend === "opfs") {
        flushOpfs();
      } else if (backend === "indexeddb") {
        await writeIdbOps(req.ops);
      }
      return { id: req.id, ok: true, backend };
    }

    case "getAll": {
      const snapshot: Record<string, unknown> = {};
      for (const [k, v] of cache.entries()) {
        snapshot[k] = v;
      }
      return { id: req.id, ok: true, backend, value: snapshot };
    }

    case "clear": {
      cache.clear();
      if (backend === "opfs") {
        flushOpfs();
      } else if (backend === "indexeddb") {
        await clearIdb();
      }
      return { id: req.id, ok: true, backend };
    }
  }
}

// Serialize all worker commands in arrival order so OPFS/IDB writes never interleave.
let queue: Promise<void> = Promise.resolve();

self.addEventListener("message", (event: MessageEvent<StorageWorkerRequest>) => {
  const req = event.data;
  if (!req || typeof req.id !== "number") return;

  queue = queue.then(async () => {
    try {
      const reply = await handleRequest(req);
      self.postMessage(reply);
    } catch (err) {
      const reply: StorageWorkerResponse = {
        id: req.id,
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      };
      self.postMessage(reply);
    }
  });
});
