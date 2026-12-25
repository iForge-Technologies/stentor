/**
 * Stentor Service Worker:
 * 1. Ranged encrypted media playback bridge (`GET/HEAD /__stentor_media__/<blob_id>`).
 *    Keys and decrypted plaintext bytes are NEVER stored or cached here.
 * 2. Offline-first app-shell caching:
 *    - Network-first for HTML navigations (fallback to cached shell or `/offline.html`).
 *    - Stale-while-revalidate for static hashed assets (`.js`, `.css`, `.wasm`, `.svg`, `.png`, `.woff2`).
 *    - NEVER caches `/v1/`, `/healthz`, `/readyz`, `/metrics`, or `/__stentor_media__/`.
 * 3. Content-free Web Push wake listener & notification click focus handler.
 */

const MEDIA_PATH_PREFIX = "/__stentor_media__/";
const DECRYPT_REQUEST_TYPE = "stentor-media-decrypt-range";
const REQUEST_TIMEOUT_MS = 30000;
const DIGITS_ONLY = /^\d+$/;

const CACHE_VERSION = "stentor-shell-v1";
const STATIC_CACHE = `${CACHE_VERSION}-static`;
const PAGES_CACHE = `${CACHE_VERSION}-pages`;

const APP_SHELL = [
  "/",
  "/index.html",
  "/offline.html",
  "/manifest.webmanifest",
  "/icon.svg",
  "/icon-maskable.svg",
];

const NEVER_CACHE_PREFIXES = [
  "/v1/",
  "/healthz",
  "/readyz",
  "/metrics",
  MEDIA_PATH_PREFIX,
];

const STATIC_ASSET_RE = /\.(?:js|mjs|css|wasm|svg|png|jpg|jpeg|webp|woff2|ico)$/i;

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(STATIC_CACHE)
      .then((cache) =>
        Promise.allSettled(
          APP_SHELL.map((url) =>
            cache.add(new Request(url, { cache: "reload" }))
          )
        )
      )
      .then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((names) =>
        Promise.all(
          names
            .filter((name) => name !== STATIC_CACHE && name !== PAGES_CACHE)
            .map((name) => caches.delete(name))
        )
      )
      .then(() => self.clients.claim())
  );
});

/**
 * Syntactically validate an HTTP `Range: bytes=...` header without needing
 * the resource's total length.
 */
function inspectRangeHeader(header) {
  if (!header) {
    return { kind: "none" };
  }
  const trimmed = header.trim();
  if (!trimmed.toLowerCase().startsWith("bytes=")) {
    return { kind: "invalid" };
  }
  const spec = trimmed.slice(6).trim();
  if (!spec || spec.includes(",")) {
    return { kind: "invalid" };
  }
  const parts = spec.split("-");
  if (parts.length !== 2) {
    return { kind: "invalid" };
  }
  const startStr = parts[0].trim();
  const endStr = parts[1].trim();
  if (startStr === "" && endStr === "") {
    return { kind: "invalid" };
  }
  if (startStr === "") {
    if (!DIGITS_ONLY.test(endStr)) return { kind: "invalid" };
    const suffix = Number(endStr);
    if (!Number.isSafeInteger(suffix) || suffix <= 0) return { kind: "invalid" };
    return { kind: "valid", raw: trimmed, start: null, end: null, suffix };
  }
  if (!DIGITS_ONLY.test(startStr)) return { kind: "invalid" };
  const start = Number(startStr);
  if (!Number.isSafeInteger(start) || start < 0) return { kind: "invalid" };

  if (endStr === "") {
    return { kind: "valid", raw: trimmed, start, end: null, suffix: null };
  }
  if (!DIGITS_ONLY.test(endStr)) return { kind: "invalid" };
  const end = Number(endStr);
  if (!Number.isSafeInteger(end) || end < start) return { kind: "invalid" };
  return { kind: "valid", raw: trimmed, start, end, suffix: null };
}

async function resolveActiveClient(clientId) {
  if (clientId) {
    const direct = await self.clients.get(clientId);
    if (direct && direct.type === "window") {
      return direct;
    }
  }
  let windows = await self.clients.matchAll({
    type: "window",
    includeUncontrolled: false,
  });
  if (windows.length === 0) {
    windows = await self.clients.matchAll({
      type: "window",
      includeUncontrolled: true,
    });
  }
  if (windows.length === 0) {
    return null;
  }
  const focused = windows.find((c) => c.focused);
  if (focused) return focused;
  const visible = windows.find((c) => c.visibilityState === "visible");
  return visible || windows[0];
}

function requestRangeFromClient(client, payload) {
  return new Promise((resolve, reject) => {
    const channel = new MessageChannel();
    const timer = setTimeout(() => {
      channel.port1.onmessage = null;
      channel.port1.close();
      reject(new Error("media decryption bridge timed out"));
    }, REQUEST_TIMEOUT_MS);

    channel.port1.onmessage = (msgEvent) => {
      clearTimeout(timer);
      channel.port1.onmessage = null;
      channel.port1.close();
      resolve(msgEvent.data);
    };

    try {
      client.postMessage(payload, [channel.port2]);
    } catch (err) {
      clearTimeout(timer);
      channel.port1.close();
      reject(err);
    }
  });
}

async function handleMediaFetch(event, blobId) {
  const rangeHeader = event.request.headers.get("Range");
  const parsedRange = inspectRangeHeader(rangeHeader);
  if (parsedRange.kind === "invalid") {
    return new Response("Invalid Range header", {
      status: 416,
      headers: {
        "Accept-Ranges": "bytes",
        "Content-Range": "bytes */*",
        "Cache-Control": "no-store, private",
      },
    });
  }

  const client = await resolveActiveClient(event.clientId);
  if (!client) {
    return new Response("No active Stentor client tab available", {
      status: 503,
      headers: { "Cache-Control": "no-store, private" },
    });
  }

  let reply;
  try {
    reply = await requestRangeFromClient(client, {
      type: DECRYPT_REQUEST_TYPE,
      blobId,
      rangeHeader: parsedRange.kind === "valid" ? parsedRange.raw : null,
      range: parsedRange.kind === "valid" ? parsedRange : null,
      method: event.request.method,
    });
  } catch (err) {
    return new Response(err instanceof Error ? err.message : String(err), {
      status: 502,
      headers: { "Cache-Control": "no-store, private" },
    });
  }

  if (!reply || !reply.ok) {
    const status = reply && typeof reply.status === "number" ? reply.status : 500;
    const headers = {
      "Cache-Control": "no-store, private",
      "X-Content-Type-Options": "nosniff",
    };
    if (status === 416) {
      headers["Accept-Ranges"] = "bytes";
      headers["Content-Range"] =
        typeof reply.totalLength === "number"
          ? `bytes */${reply.totalLength}`
          : "bytes */*";
    }
    return new Response((reply && reply.error) || "", { status, headers });
  }

  const status = reply.status === 206 ? 206 : 200;
  const totalLength = Number(reply.totalLength);
  const start = Number(reply.start);
  const end = Number(reply.end);
  const headers = {
    "Content-Type": reply.contentType || "application/octet-stream",
    "Accept-Ranges": "bytes",
    "Cache-Control": "no-store, private",
    "X-Content-Type-Options": "nosniff",
  };

  if (status === 206) {
    headers["Content-Range"] = `bytes ${start}-${end}/${totalLength}`;
    headers["Content-Length"] = String(end - start + 1);
  } else {
    headers["Content-Length"] = String(totalLength);
  }

  const body =
    event.request.method === "HEAD" ? null : reply.data ?? new ArrayBuffer(0);
  return new Response(body, { status, headers });
}

function shouldNeverCache(pathname) {
  return NEVER_CACHE_PREFIXES.some((prefix) => pathname.startsWith(prefix));
}

async function networkFirstHtml(request) {
  try {
    const response = await fetch(request);
    if (response.ok && response.type === "basic") {
      const cache = await caches.open(PAGES_CACHE);
      cache.put(request, response.clone());
    }
    return response;
  } catch {
    const cached =
      (await caches.match(request)) ||
      (await caches.match("/index.html")) ||
      (await caches.match("/offline.html"));
    if (cached) return cached;
    return new Response("Offline", {
      status: 503,
      headers: { "Content-Type": "text/plain; charset=utf-8" },
    });
  }
}

async function staleWhileRevalidate(request) {
  const cache = await caches.open(STATIC_CACHE);
  const cached = await cache.match(request);
  const networkPromise = fetch(request)
    .then((response) => {
      if (response.ok && response.type === "basic") {
        cache.put(request, response.clone());
      }
      return response;
    })
    .catch(() => cached || new Response("Asset unavailable offline", { status: 503 }));

  return cached || networkPromise;
}

self.addEventListener("fetch", (event) => {
  const method = event.request.method;
  if (method !== "GET" && method !== "HEAD") {
    return;
  }
  const url = new URL(event.request.url);
  if (url.origin !== self.location.origin) {
    return;
  }

  // 1. Encrypted media Range decryption bridge (strictly uncached).
  if (url.pathname.startsWith(MEDIA_PATH_PREFIX)) {
    const rawId = url.pathname.slice(MEDIA_PATH_PREFIX.length);
    if (!rawId || rawId.includes("/")) {
      event.respondWith(
        new Response("Invalid media path", {
          status: 404,
          headers: { "Cache-Control": "no-store, private" },
        })
      );
      return;
    }
    let blobId;
    try {
      blobId = decodeURIComponent(rawId);
    } catch {
      event.respondWith(new Response("Malformed blob id", { status: 400 }));
      return;
    }
    if (!blobId || blobId.includes("/")) {
      event.respondWith(new Response("Invalid blob id", { status: 404 }));
      return;
    }
    event.respondWith(handleMediaFetch(event, blobId));
    return;
  }

  // 2. Never cache API, health, metrics, or non-GET requests.
  if (method !== "GET" || shouldNeverCache(url.pathname)) {
    return;
  }

  // 3. Network-first for HTML navigations.
  if (
    event.request.mode === "navigate" ||
    event.request.headers.get("Accept")?.includes("text/html")
  ) {
    event.respondWith(networkFirstHtml(event.request));
    return;
  }

  // 4. Stale-while-revalidate for static/hashed assets & manifest.
  if (
    url.pathname.startsWith("/assets/") ||
    url.pathname === "/manifest.webmanifest" ||
    STATIC_ASSET_RE.test(url.pathname)
  ) {
    event.respondWith(staleWhileRevalidate(event.request));
  }
});

// Content-free push wake listener (ADR-0001 / blind-server invariant).
// Server push wakes carry zero plaintext; any unexpected plaintext fields are
// stripped before forwarding to open tabs. The client tab fetches and decrypts.
const ALLOWED_WAKE_KINDS = new Set(["message_wake", "call_ring", "call_cancel"]);

function parseContentFreeWake(data) {
  let raw = null;
  if (data) {
    try {
      raw = data.json();
    } catch {
      try {
        raw = JSON.parse(data.text());
      } catch {
        raw = null;
      }
    }
  }
  if (!raw || typeof raw !== "object" || raw.type !== "wake") {
    return { type: "wake", kind: "message_wake" };
  }
  const kind = ALLOWED_WAKE_KINDS.has(raw.kind) ? raw.kind : "message_wake";
  const sanitized = { type: "wake", kind };
  if (
    (kind === "call_ring" || kind === "call_cancel") &&
    typeof raw.call_id === "string" &&
    raw.call_id.length > 0 &&
    raw.call_id.length <= 64
  ) {
    sanitized.call_id = raw.call_id;
  }
  return sanitized;
}

self.addEventListener("push", (event) => {
  const wake = parseContentFreeWake(event.data);
  event.waitUntil(
    (async () => {
      if (wake.kind === "call_cancel" && self.registration?.getNotifications) {
        const existing = await self.registration.getNotifications({
          tag: "stentor-call",
        });
        for (const n of existing) {
          n.close();
        }
      }

      const windows = await self.clients.matchAll({
        type: "window",
        includeUncontrolled: true,
      });
      const msg = {
        type: "stentor-push-wake",
        kind: wake.kind,
        ...(wake.call_id ? { call_id: wake.call_id } : {}),
      };
      for (const client of windows) {
        client.postMessage(msg);
      }

      const hasVisible = windows.some((c) => c.visibilityState === "visible");
      if (
        !hasVisible &&
        wake.kind !== "call_cancel" &&
        self.registration?.showNotification
      ) {
        const isCall = wake.kind === "call_ring";
        await self.registration.showNotification("Stentor", {
          body: isCall
            ? "Incoming encrypted call — open Stentor to answer."
            : "New encrypted message — open Stentor to decrypt.",
          icon: "/icon.svg",
          badge: "/icon.svg",
          tag: isCall ? "stentor-call" : "stentor-wake",
          renotify: isCall,
          data: { url: "/" },
        });
      }
    })()
  );
});

self.addEventListener("pushsubscriptionchange", (event) => {
  event.waitUntil(
    (async () => {
      const windows = await self.clients.matchAll({
        type: "window",
        includeUncontrolled: true,
      });
      for (const client of windows) {
        client.postMessage({ type: "stentor-push-subscription-change" });
      }
    })()
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const targetUrl =
    (event.notification?.data && event.notification.data.url) || "/";
  event.waitUntil(
    (async () => {
      const windows = await self.clients.matchAll({
        type: "window",
        includeUncontrolled: true,
      });
      for (const client of windows) {
        if ("focus" in client) {
          await client.focus();
          return;
        }
      }
      if (self.clients.openWindow) {
        await self.clients.openWindow(targetUrl);
      }
    })()
  );
});
