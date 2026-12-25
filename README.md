<div align="center">

<img src="docs/features/assets/stentor-hero.svg" alt="Stentor — Self-Hosted Rust E2EE Messaging, SFrame SFU Calls & Liquid Glass UI Framework" width="100%" />

<p>
  <img src="https://img.shields.io/badge/Rust-1.100.1-34D399?style=flat-square&labelColor=0B110F&logo=rust&logoColor=34D399" alt="Rust 1.100.1" />
  <img src="https://img.shields.io/badge/OpenMLS-RFC_9420-10B981?style=flat-square&labelColor=0B110F" alt="OpenMLS RFC 9420" />
  <img src="https://img.shields.io/badge/SFrame-RFC_9605-10B981?style=flat-square&labelColor=0B110F" alt="SFrame RFC 9605" />
  <img src="https://img.shields.io/badge/WASM-721_KB_raw_(228_KB_gz)-34D399?style=flat-square&labelColor=0B110F" alt="WASM 721 KB raw (228 KB gz)" />
  <img src="https://img.shields.io/badge/Single_Binary-19.36_MiB-5FA88B?style=flat-square&labelColor=0B110F" alt="Single Binary 19.36 MiB" />
  <img src="https://img.shields.io/badge/WCAG_2.2-AA_63%2F63-10B981?style=flat-square&labelColor=0B110F" alt="WCAG 2.2 AA 63/63" />
  <img src="https://img.shields.io/badge/Status-1.0--rc-F59E0B?style=flat-square&labelColor=0B110F" alt="Status 1.0-rc" />
  <img src="https://img.shields.io/badge/Built_by-iForge_Technologies_LLP-059669?style=flat-square&labelColor=0B110F" alt="Built by iForge Technologies LLP" />
</p>

<p>
  <strong>
    <a href="#what-is-stentor">Overview</a> ·
    <a href="#core-features">Features</a> ·
    <a href="#prebuilt-ui-stentorui-or-bring-your-own-ui-stentorweb">UI Kit</a> ·
    <a href="#benchmarks--tested-server-capacity">Benchmarks</a> ·
    <a href="#competitive-comparison">Comparisons</a> ·
    <a href="#database-selection--coming-in-v2">Database & v2</a> ·
    <a href="#how-to-use-code-snippets--developer-docs">How to Use</a> ·
    <a href="#frequently-asked-questions">FAQ</a> ·
    <a href="#license-credits--contributing">Credits</a>
  </strong>
</p>

</div>

---

## What Is Stentor?

**Stentor** is a self-hosted, single-binary Rust framework for building end-to-end encrypted messaging, voice/video calling, and group SFU experiences — with **\$0/MAU fees** and **zero required cloud dependencies** (no Firebase, AWS, Twilio, Agora, or Pusher required).

Ship a white-label encrypted messenger, embed private chat and calls inside a SaaS product, or run a sovereign team/community server on a modest **\$10–\$20/mo VPS** with full control over your cryptography, data, and UI.

> **Release Status — `1.0-rc` (Pre-External-Audit):** Stentor passes all **`204`** automated workspace tests (`0` failed, `5` skipped), **`4/4`** live-binary Playwright E2E tests, and **`0`** blind-server leak checks locally. An independent third-party cryptographic audit, penetration test, and Linux 50k-connection soak run remain pending before `1.0.0` production certification. See [SECURITY.md](SECURITY.md) and [docs/security/audit-scope.md](docs/security/audit-scope.md).

---

## Core Features

### Blind-Server OpenMLS E2EE (RFC 9420)
- ✅ 1:1 and 1,000+ member end-to-end encrypted MLS groups
- ✅ Compact Welcomes (**`378 B`**) with out-of-band `RatchetTree` snapshots (`551.7×` smaller than inline trees)
- ✅ CAS-ordered commits (`409 epoch_conflict`), single-use & `last_resort` KeyPackages, and External Commit recovery
- ✅ Per-device Ed25519 signing keys separated from auth tokens (password resets cannot forge trusted E2EE devices)
- ✅ QR device linking, encrypted history sync (`XChaCha20-Poly1305`), and client-side inverted-index full-text search

### Rich Messaging
- ✅ Replies, edits, delete-for-everyone tombstones, emoji reactions, and polls
- ✅ Typing indicators, delivery/read receipts (group receipt cap `64`), and privacy-controlled presence / last-seen
- ✅ Voice notes, disappearing messages, view-once media, and 24-hour encrypted stories

### Built-In Voice/Video Calls, STUN/TURN & SFrame SFU
- ✅ Embedded Rust STUN/TURN server (`UDP`/`TCP`, RFC 8489 `FINGERPRINT` check, SSRF/CGNAT peer blocking, per-allocation rate limits)
- ✅ Built-in `str0m` SFU forwarding opaque **RFC 9605 SFrame** media frames (server never decrypts audio/video)
- ✅ Simulcast, active-speaker detection, `last-N` video selection, screen sharing (`contentHint = "detail"`), glare resolution, and Shareable Call Links (SHA-256 token hashes, expiry, approval, guest capacity)

### Seekable Encrypted Media (`STREAM`) & Content-Free Push
- ✅ 64 KiB `XChaCha20-Poly1305` chunked streaming AEAD with rolling SHA-256 root hash
- ✅ Resumable `PATCH` uploads, HTTP `206`/`416` byte-range seek via Service Worker bridge, soft-delete ref-counting, GC, and optional S3-compatible object storage
- ✅ Native **Web Push (RFC 8030/8292 ES256 VAPID)** and **UnifiedPush** with per-device burst coalescing (`CallRing`/`CallCancel` bypass) and automatic `404`/`410` pruning (optional off-by-default FCM/APNs adapters)

### Channels, Communities & Metadata-Only Extensibility
- ✅ Broadcast channels and RBAC communities with encrypted rooms
- ✅ Metadata-only `PluginHook` registry rejecting forbidden plaintext/secret keys before dispatch
- ✅ SSRF-hardened HMAC-SHA256 webhook dispatcher (pinned DNS, redirect blocking, exponential backoff retries, dead-letter ring buffer)
- ✅ RBAC Admin API + React Admin Web Console (`apps/admin-web/`) and unified SHA-256 hash-chained `audit_log`

### Multi-Platform SDKs & Auto-Managed Storage
- ✅ Shared Rust engine (`stentor-client-core`) powering `@stentor/web` (WASM), `@stentor/ui` (React 18/19), Kotlin (Android/UniFFI), Swift (iOS/UniFFI), and Tauri v2 Desktop
- ✅ Auto-managed **SQLite WAL** (default) or **PostgreSQL 19** (`LISTEN/NOTIFY`) with Argon2id + `STREAM` encrypted backups and GDPR-style account export/delete

### Use Cases

| Use Case | Why Stentor Fits |
|---|---|
| **SaaS / B2B Embedded Chat & Calls** | Drop encrypted chat, media, and calls into your own infra with **\$0/MAU fees** and zero vendor lock-in |
| **Privacy-Critical Internal Teams** | Keep plaintext out of third-party clouds for legal, finance, healthcare, engineering, or security orgs |
| **Sovereign Communities & Creators** | Run broadcast channels, RBAC communities, and call links under your own brand, domain, and auth flow |
| **White-Label Encrypted Messengers** | Target Web PWA, Desktop (Tauri v2), Android, and iOS from one shared Rust core and token-driven UI kit |

---

## Prebuilt UI (`@stentor/ui`) or Bring Your Own UI (`@stentor/web`)

Stentor cleanly separates protocol logic from presentation — pick whichever path matches your product:

1. **Use the Prebuilt Liquid Glass UI Kit (`@stentor/ui`):** Drop-in Desktop + Mobile React 18/19 kit with **7 WCAG 2.2 AA themes (`63/63 PASS`)**, **English (`en`) + Arabic RTL (`ar`)** mirroring, windowed message timelines (`120` initial / step `60`), `React.memo` leaf isolation, and an off-main-thread OPFS storage worker (IndexedDB/memory fallback).
2. **Build Your Own UI (`@stentor/web` / Kotlin / Swift):** 100% headless WASM and UniFFI SDKs with zero UI lock-in — works with React, Vue, Svelte, Next.js, native Android/iOS, or vanilla TypeScript.

<div align="center">
  <img src="docs/features/assets/ui-kit/01-midnight-emerald-desktop.png" alt="Stentor @stentor/ui — Midnight Emerald Desktop Preview" width="680" />
  <br />
  <sub><em><code>@stentor/ui</code> — Midnight Emerald (Default Dark Theme, Desktop 1440×900)</em></sub>
</div>

**7 Built-In Themes:** `Midnight Emerald` *(default)* · `Blood Moon` · `Cyber Abyss` · `Toxic Fallout` · `Abyssal Teal` · `Velvet Plum` · `Daylight Mint` *(light)*

**👉 [View Full UI Kit Showcase, All 7 Themes, Mobile & RTL Previews → `docs/features/ui-kit.md`](docs/features/ui-kit.md)**

---

## Benchmarks & Tested Server Capacity

### 1. Test Environment Specs

| Environment | OS | CPU | RAM | Storage / Network | Runtime |
|---|---|---|---|---|---|
| **Local Benchmark Host (Windows PC)** | Windows 11 Pro (`x86_64`) | AMD Ryzen 5 5500H (`4` cores / `8` threads, `3.3 GHz`) | `15.36 GB` | Gen 4 NVMe SSD · loopback | Rust `1.100.1-x86_64-pc-windows-gnu` (`--release`), SQLite WAL |
| **Small-VPS Target Envelope (Linux Server)** | **Ubuntu 24.04 LTS** | **2 vCPU (Intel Xeon Platinum 8269CY)** | **2 GB DDR4 RAM** | **50 GB Gen 4 NVMe SSD + S3-Compatible Object Storage Bucket** | Single `stentor` binary (blobs offloaded to S3 so disk stays dedicated to OS + DB WAL + logs) |

### 2. Verified Measured Benchmarks (`--release` Loopback & Artifact Optimizations)

| Metric | Measured Result |
|---|---|
| **Cold Server Boot** | **`234.10 ms`** |
| **1:1 E2EE MLS Messaging** *(10,000 sequential msgs)* | **`861.9 msg/s`** (`p50 0.867 ms`, `p95 1.481 ms`, `p99 12.175 ms`, `0` loss) |
| **Multi-Device Catch-Up** *(6 devices, 500 offline msgs)* | **`45.55 ms`**, `0` loss / `0` dup |
| **MLS State Snapshot** *(Save / Reload + Decrypt, `18,166 B`)* | **`0.090 ms`** / **`0.232 ms`** |
| **Encrypted Media (`STREAM`, 50 MiB)** | **`103.01 MiB/s`** (`256 KiB` Range seek **`3.24 ms`**, `0.62%` fetched) |
| **1,024-Member MLS Group** | **`378 B`** compact Welcome (`551.7×` smaller than `208,540 B` tree), encrypt **`0.165 ms`**, **`36.18 MB`** peak RSS |
| **1:1 Call Signaling** *(500 full cycles)* | **`1,189.4 calls/s`** (`p99 1.382 ms`), `100/100` glare & race wins |
| **Embedded STUN/TURN** *(25 concurrent pairs, `1,200 B` RTP)* | **`47.54 Mbps` UDP / `47.52 Mbps` TCP**, **`0.00%` loss**, **`34.25–35.12 MB`** RSS |
| **Group SFU** *(25 peers, `last-N = 9`, opaque SFrame)* | **`33,241.4 pps` / `61.53 Mbps`**, `p50 0.0041 ms`, `p99 0.0551 ms`, **`0.0000%` loss**, **`39.86 MB`** RSS (`2.0%` CPU) |
| **Single Server Binary** *(`target/release/stentor.exe`)* | **`19.36 MiB`** (`20,301,824 B`, thin LTO, stripped) |
| **WASM Client** *(`stentor_client_wasm_bg.wasm`)* | **`721 KB` raw / `228 KB` gzip-6** (`-26.6%` raw vs. `982,748 B`) |
| **Reference PWA App Entry** *(`index-*.js`)* | **`144 KB` raw** (`-68.1%` via 14 lazy chunks; initial JS `-13.3%` raw / `-9.8%` gzip-9) |
| **Admin Console App Entry** *(`index-*.js`)* | **`16.5 KB` raw** (`-93.3%` via 4 lazy chunks) |
| **Workspace Verification** *(`cargo nextest run --workspace`)* | **`49.1s`** (`204/204` passed, `5` skipped, **`-35.5%`** wall time vs. `76.1s`, **`0` blind-server leaks**) |

### 3. Safe Operating Capacity — Linux VPS (Ubuntu 24.04 LTS · 2 vCPU Xeon Platinum 8269CY · 2 GB DDR4 RAM · 50 GB Gen 4 NVMe · S3 Bucket)

Grounded in Stentor's measured **`34–40 MB`** baseline RSS, **`861.9 msg/s`** SQLite WAL E2EE throughput, and **`47–61 Mbps`** TURN/SFU relay profiles (accounting for Linux OS, TLS termination, socket buffers, and DB cache headroom):

| Workload Dimension | Comfortable (Guaranteed Smooth) | Max Safe Ceiling (Before CPU/RAM Pressure or OOM) |
|---|---|---|
| **Total Registered Users** *(idle accounts + devices in DB)* | `50,000+` | **`150,000 – 250,000+`** *(disk-bound only; media offloaded to S3)* |
| **Daily Active Users (DAU)** *(typical 5%–15% peak concurrency)* | `10,000 – 20,000` | **`30,000 – 50,000`** *(burst-dependent)* |
| **Concurrent Connected Users (WebSockets, Chat-Only)** | `1,500` | **`4,000 – 5,000`** *(above ~5k sockets on 2 GB RAM, risk OOM/FD saturation without tuning)* |
| **Concurrent Mixed Users (Chat + Occasional Voice/Video)** | `800 – 1,200` | **`2,000 – 3,000`** *(if ≤10% are on active TURN/SFU calls)* |
| **Sustained Encrypted Messages / sec** *(SQLite WAL / PG)* | `250 – 400 msg/s` | **`750 – 1,000+ msg/s`** burst ceiling on 2 vCPU |
| **Simultaneous 1:1 Voice Calls** *(Opus ~48 kbps, TURN-relayed)* | `80 – 120` calls | **`200 – 250`** calls |
| **Simultaneous 1:1 Video Calls** *(720p ~1.5 Mbps, TURN-relayed)* | `15 – 25` calls | **`40 – 50`** calls *(NIC/vCPU bound; Direct P2P signaling supports **`500+`** concurrent calls)* |
| **Simultaneous SFU Group Participants** *(`last-N = 9`, SFrame 720p)* | `25 – 40` active video | **`60 – 80`** video (`150 – 250` audio-only across rooms) |
| **Media Storage & Disk Safety** *(50 GB Gen 4 NVMe + S3 Bucket)* | OS (~6 GB) + binary (`19.4 MB`) + DB/WAL | **`20M – 50M+`** encrypted message envelopes before disk alerts *(all media blobs offloaded to S3)* |

> **Safety & Sizing Note:** These VPS estimates are capacity envelopes derived from the verified single-node loopback measurements above, not live 50k-connection Linux soak runs. Crossing the maximum column without adding RAM/vCPU or moving to v2 horizontal clustering risks CPU throttling or Linux OOM kills. Configure connection limits and rate limits in `stentor.toml` to fail gracefully under bursts.

---

## Competitive Comparison

Comparison against **Top 2 Open-Source** and **Top 2 Closed-Source** messaging platforms:

| Capability | **Stentor** *(Self-Hosted Rust)* | **Matrix (`Synapse`)** *(OSS #1)* | **Rocket.Chat** *(OSS #2)* | **Stream (`GetStream`)** *(SaaS #1)* | **Sendbird** *(SaaS #2)* | **Stentor Advantage (%)** |
|---|---|---|---|---|---|---|
| **True Blind-Server E2EE (OpenMLS Default)** | ✅ RFC 9420 Default | ⚠️ Olm/Megolm (opt-in / complex) | ⚠️ Partial / Opt-in | ❌ TLS + At-Rest | ❌ TLS + At-Rest | **100% blind-server (`0` leaks)** |
| **Built-In Voice/Video SFU + STUN/TURN** | ✅ Built-in (`str0m` + TURN) | ❌ External (LiveKit + coturn) | ❌ External (Jitsi / App) | ❌ Paid Video SDK add-on | ❌ Separate Calls SDK | **100% fewer external media servers/bills** |
| **Server Memory Footprint (Active / Min Rec.)** | ✅ **`34–40 MB` RSS** *(runs smoothly on 2 GB VPS)* | ⚠️ `500 MB–2+ GB` RAM *(4 GB+ rec. busy)* | ❌ `~800 MB` idle / `8 GiB` starter *(4 GiB app + 4 GiB MongoDB)* | ❌ Closed Cloud | ❌ Closed Cloud | **`~90%–95%` less RAM** vs. Synapse / Rocket.Chat |
| **Minimum Server Footprint & Runtime** | ✅ **`19.36 MiB`** single Rust binary | ⚠️ Python + PostgreSQL required | ❌ Node.js + MongoDB 8.0+ | ❌ Proprietary SaaS | ❌ Proprietary SaaS | **Single binary, 0 external runtime deps** |
| **1:1 Message / API Latency** | ✅ **`0.87 ms` p50** *(loopback E2EE)* | ⚠️ `~50–200+ ms` *(federated/sync)* | ⚠️ `~20–80 ms` *(Node + Mongo)* | ✅ `~9 ms` API / `<40 ms` global avg | ✅ Low-latency global cloud | **Sub-millisecond core server processing** |
| **Monthly Cost at 5K–10K MAU (Chat + Calls)** | ✅ **\$0/MAU** *(`~\$10–\$20/mo` VPS + S3)* | ✅ \$0/MAU *(`~\$20–\$40/mo` 4 GB VPS + LiveKit)* | ⚠️ \$0/MAU *(`~\$40–\$80/mo` 8 GB VPS; Ent. paid)* | ❌ **\$399/mo** annual *(\$499/mo monthly, 10K MAU)* + Video | ❌ **\$349–\$499/mo** annual *(\$399–\$599/mo monthly, 5K MAU)* + Calls | **`~95%–97%` lower monthly cost** vs. Stream & Sendbird |
| **Zero Third-Party Cloud Lock-In** | ✅ 100% *(VAPID + UnifiedPush)* | ⚠️ Often needs Sygnal/FCM | ⚠️ Push gateway / FCM | ❌ Vendor Cloud | ❌ Vendor Cloud | **100% data & infra sovereignty** |
| **Drop-In White-Label UI Kit + SDKs** | ✅ `@stentor/ui` (7 themes, RTL) + Web/Kotlin/Swift/Tauri | ⚠️ Element-coupled | ⚠️ Monolithic app | ✅ Mature UI Kits | ✅ Mature UI Kits | **Full white-label + 0 MAU lock-in** |
| **Server-Side AI Moderation** | ⚠️ Opt-in Message Franking *(v2 Server-Managed Mode)* | ⚠️ Bots / non-E2EE rooms | ⚠️ Paid add-on | ✅ Built-in *(billed per 1k msgs)* | ✅ Built-in | **Privacy-first default; optional in v2** |

*Footnote: Competitor pricing, memory sizing, and latency figures reflect late-2026 published vendor documentation and community hardware guides (Stream, Sendbird, Rocket.Chat Starter docs, Matrix Synapse hardware guides). Stentor metrics reflect verified single-node `--release` loopback measurements.*

---

## Database Selection & Coming in v2

### Auto-Managed SQLite (WAL) vs. PostgreSQL 19

Both backends share one strict repository trait contract with auto-applied, idempotent schema migrations (`0001`–`0007`), including **12** composite and partial performance indexes:

| Factor | **SQLite (WAL Mode — Default)** | **PostgreSQL 19 (`--features postgres`)** |
|---|---|---|
| **Best For** | Single-node servers, 2 GB VPS / edge boxes, small-to-mid teams, zero-ops prototyping | High-concurrency workloads, HA/managed DB clusters, PITR backups, multi-node readiness |
| **Setup** | Zero-config single file (`data/stentor.db`) | Connection URL + optional S3-compatible bucket |
| **Concurrency & Tuning** | `BEGIN IMMEDIATE` RMW safety, `WAL`, `synchronous = NORMAL`, `wal_autocheckpoint = 1000`, `cache_size = -64000`, `mmap_size = 268435456`, `temp_store = MEMORY` | `FOR UPDATE` CAS/refcount locking, `FOR UPDATE SKIP LOCKED` KeyPackage claims, sorted batched `UNNEST` CTE fan-out |
| **Readiness & Pub/Sub** | `/readyz` → `SELECT 1`; in-process bus | `/readyz` → `SELECT 1`; content-free **`LISTEN/NOTIFY`** bus adapter |
| **Backups** | Automated WAL checkpoint + Argon2id / `STREAM` encrypted snapshot CLI | Native `pg_dump` / PITR + encrypted snapshot CLI |

```toml
# Option A: Default zero-config SQLite (WAL mode)
[storage]
backend = "sqlite"
url = "sqlite://data/stentor.db?mode=rwc"
max_connections = 16
wal_checkpoint_interval_secs = 60

# Option B: PostgreSQL 19 (build with `--features postgres`)
# [storage]
# backend = "postgres"
# url = "postgres://stentor:change-me@127.0.0.1:5432/stentor"
# max_connections = 32
# postgres_min_connections = 4
# postgres_acquire_timeout_secs = 10
# listen_notify_enabled = true
# listen_notify_channel = "stentor_events"
```

### Coming in v2 (Target: January-February 2027)

- **True Multi-Node Horizontal Clustering:** Live multi-node `LISTEN/NOTIFY` / NATS pub/sub, sticky WebSocket routing, distributed SFU/TURN room registry, and 50k-connection rolling-restart soak verification.
- **Developer-Configurable Privacy & Moderation Mode:** Per-deployment or per-room choice between **Blind-Server E2EE (Default)** and opt-in **Server-Managed Mode (TLS + At-Rest)** with logging, retention policies, server-side search, and AI moderation webhooks — always surfaced with explicit protocol & UI trust badges (zero silent downgrades).
- **Auto-Managed Database Scaling & Migration Tooling:** Automated DB pool/checkpoint management, read-replica/failover readiness, and seamless SQLite → PostgreSQL migration tooling.
- **Expanded `@stentor/ui` Template Pack:** Floating customer-support widget, Discord/Slack-style team/community workspace, and minimalist consumer chat layout.
- **Security Patch Cycle & Production Hardening:** Post-audit security patches, production-hardened reconnects & offline replay, and automated Linux CI/soak verification.

---

## How to Use: Code Snippets & Developer Docs

### 1. Run the Server (Prebuilt Docker Image, Binary, or Source)

```sh
# Pull the prebuilt 1.0.0-rc.1 container image from GHCR
docker pull ghcr.io/iforge-technologies/stentor:1.0.0-rc.1

# Or launch the full stack with Docker Compose (Stentor + PostgreSQL + Caddy + Prometheus + Grafana)
docker compose -f deploy/docker-compose.yml up -d

# Or run locally from source (auto-creates config & SQLite database)
cargo run -p stentor -- init
cargo run -p stentor -- doctor
cargo run -p stentor -- serve
```

Endpoints: `GET /healthz` (liveness) · `GET /readyz` (`SELECT 1` readiness) · `GET /metrics` (content-free Prometheus).

### 2. Scaffold a Client App in One Command

```sh
# Drop-in @stentor/ui React starter (7 themes, AuthGate, 5-tab shell)
node packages/create-stentor-app/bin/create-stentor-app.mjs \
  --name my-messenger \
  --template ui-kit \
  --server-url http://127.0.0.1:8443 \
  --brand "Acme Chat" \
  --theme midnight-emerald

# Headless @stentor/web TypeScript starter (zero UI lock-in)
node packages/create-stentor-app/bin/create-stentor-app.mjs \
  --name my-client \
  --template headless \
  --server-url http://127.0.0.1:8443
```

### 3. Drop-In React UI (`@stentor/ui`)

```tsx
import { useState } from "react";
import "@stentor/ui/tokens.css";
import "@stentor/ui/styles.css";
import {
  StentorProvider,
  I18nProvider,
  AuthGate,
  type StentorThemeId,
} from "@stentor/ui";

export function App() {
  const [theme, setTheme] = useState<StentorThemeId>("midnight-emerald");

  return (
    <I18nProvider defaultLocale="en">
      <StentorProvider theme={theme} onThemeChange={setTheme}>
        <AuthGate
          defaultServerUrl={window.location.origin}
          brandName="Acme Chat"
          tagline="Encrypted messaging for your team."
          onAuthenticated={(auth) => console.log("Connected:", auth.device_id)}
        />
      </StentorProvider>
    </I18nProvider>
  );
}
```

### 4. Headless TypeScript Client (`@stentor/web`)

```ts
import { StentorClient, acquireStoreLock } from "@stentor/web";

const client = new StentorClient({ httpUrl: "http://127.0.0.1:8443" });

await acquireStoreLock("stentor-store-lock", async () => {
  const auth = await client.register("alice", "strong-passphrase", "web-pwa");
  const peer = await client.lookupAccount("bob");
  const turn = await client.fetchTurnCredentials();
  console.log({ deviceId: auth.device_id, peerId: peer.account_id, urls: turn.urls });
});
```

### 5. Verify Signed Metadata-Only Webhooks (Node.js)

Stentor signs every webhook with `HMAC-SHA256` over `"{timestamp}.{event_id}.{rawBody}"` and sends `X-Stentor-Timestamp`, `X-Stentor-Event-Id`, and `X-Stentor-Signature-256: sha256=<hex>`:

```js
import crypto from "node:crypto";

export function verifyStentorWebhook({ secret, timestamp, eventId, rawBody, signatureHeader }) {
  const expected =
    "sha256=" +
    crypto
      .createHmac("sha256", secret)
      .update(`${timestamp}.${eventId}.${rawBody}`)
      .digest("hex");

  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(String(signatureHeader ?? "").trim(), "utf8");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
```

### 6. Mobile & Desktop Targets

- **Android (`sdks/android/`):** UniFFI-generated Kotlin bindings (`stentor_client_ffi.kt`) for MLS sessions, SFrame secrets, identity pinning, rich messaging, local search, and push wake sanitization.
- **iOS (`sdks/ios/`):** UniFFI-generated Swift bindings (`stentor_client_ffi.{swift,h,modulemap}`) with matching API surface.
- **Desktop (`apps/desktop/`):** Standalone Tauri v2 app (`#![forbid(unsafe_code)]`) with system tray, single-instance lock, persisted window bounds, and decrypted-only native OS notifications.

### 7. Workspace Layout & Full Developer Docs Index

| Path | Description |
|---|---|
| `crates/stentor` | Server binary, CLI, Axum gateway, TURN, SFU, push, webhooks, admin RBAC |
| `crates/stentor-proto` | Protobuf v1 wire contract (`stentor.v1`) |
| `crates/stentor-core` | UUIDv7 IDs, config, errors, `Clock`/`RngSource` traits, plugin contracts |
| `crates/stentor-crypto` | OpenMLS, SFrame, `STREAM` AEAD, identity/linking, padding, zeroized keys |
| `crates/stentor-storage` | Repository traits, migrations (`0001`–`0007`), SQLite WAL & PostgreSQL 19 |
| `crates/stentor-client-core` | Headless client engine (outbox, sync, calls, media, search, channels) |
| `crates/stentor-client-wasm` · `crates/stentor-client-ffi` | WASM (`@stentor/web`) & UniFFI (Kotlin / Swift) bindings |
| `ui/` · `sdks/` · `apps/` | `@stentor/ui`, Web/Android/iOS SDKs, Reference PWA, Admin Console, Tauri v2 |
| `packages/create-stentor-app` · `deploy/` · `fuzz/` | Scaffolding CLI, Docker/Helm/systemd/Grafana manifests, `cargo-fuzz` targets |

**Documentation Index:**
[Documentation Site (`mdBook`)](docs/book/) ·
[UI Kit Showcase](docs/features/ui-kit.md) ·
[Rich Messaging](docs/features/rich-messaging.md) ·
[Push Notifications](docs/features/push-notifications.md) ·
[Mobile & Desktop](docs/features/mobile-desktop.md) ·
[Admin & Privacy](docs/features/admin-privacy.md) ·
[Plugins & Webhooks](docs/features/plugins-webhooks.md) ·
[Channels & Communities](docs/features/channels-communities.md) ·
[Deployment](docs/ops/deployment.md) ·
[PostgreSQL / S3 / Backups](docs/ops/postgres-s3-backup.md) ·
[Release Process](docs/ops/release-process.md) ·
[Threat Model](docs/threat-model.md) ·
[Audit Scope](docs/security/audit-scope.md) ·
[API Stability](docs/api-stability.md) ·
[SECURITY.md](SECURITY.md) ·
[CHANGELOG.md](CHANGELOG.md)

---

## Frequently Asked Questions

<details>
<summary><strong>Why doesn't Stentor include server-side AI moderation in E2EE mode?</strong></summary>

In **Blind-Server E2EE** mode, the server cryptographically never holds plaintext messages, attachment bytes, or group keys — running automated server-side AI scanning would break that guarantee. Stentor supports opt-in **Message Franking** (HMAC-SHA256 verifiable user-submitted abuse reports) and metadata-only plugin/webhook events today. In **v2**, deployments needing automated server-side moderation or compliance logging can opt into an explicit **Server-Managed Mode (TLS + At-Rest)** with mandatory UI trust badges so users always know the room's security mode.
</details>

<details>
<summary><strong>Can a \$10–\$20/mo 2 vCPU / 2 GB Ubuntu 24.04 LTS VPS + S3 really run Stentor?</strong></summary>

Yes for small-to-medium workloads. Stentor's measured active RSS is **`34–40 MB`**, leaving nearly all of the 2 GB RAM for Linux, TLS termination, socket buffers, and SQLite/PostgreSQL caches. Offloading encrypted media blobs to an S3-compatible bucket keeps the 50 GB disk focused on the database WAL and audit logs. See the [Safe Operating Capacity table](#3-safe-operating-capacity--linux-vps-ubuntu-2404-lts--2-vcpu--2-gb-ram--50-gb-disk--s3-bucket) for exact smooth vs. hard safe limits.
</details>

<details>
<summary><strong>SQLite vs. PostgreSQL — which should I start with?</strong></summary>

Start with **SQLite (WAL mode)** for single-node deployments and 2 GB VPS setups — it requires zero external services, auto-migrates, tunes PRAGMAs automatically, and ships with all 12 composite/partial performance indexes. Switch to **PostgreSQL 19** (`--features postgres`) when you need managed HA clustering, PITR backups, higher write concurrency, or readiness for v2 multi-node `LISTEN/NOTIFY` scaling.
</details>

<details>
<summary><strong>Do I need Firebase, AWS, Twilio, or Agora?</strong></summary>

No. Stentor ships an **embedded Rust STUN/TURN server** (`UDP`/`TCP`), a **single-node `str0m` SFU**, **Web Push (VAPID)**, and **UnifiedPush** out of the box. Optional adapters for FCM, APNs, and S3-compatible object storage sit behind traits and are off by default.
</details>

<details>
<summary><strong>Is Stentor certified for regulated production today?</strong></summary>

Not yet. Stentor is **`1.0-rc` / audit-ready locally**: automated unit, integration, fuzz-corpus, blind-server, and live-binary E2E checks pass, but an independent third-party cryptographic audit, penetration test, and Linux 50k-connection soak run have not been completed yet. Review [docs/security/audit-scope.md](docs/security/audit-scope.md) and [docs/threat-model.md](docs/threat-model.md) before deploying for sensitive workloads.
</details>

<details>
<summary><strong>Can I rebrand the UI or use Vue, Svelte, or native mobile instead of <code>@stentor/ui</code>?</strong></summary>

Yes. `@stentor/ui` is optional and token-driven: swap themes, override `--st-*` CSS variables, pass custom branding props to `<AuthGate>`, or consume `@stentor/web` (WASM), Kotlin (Android), or Swift (iOS) directly in your own UI.
</details>

---

## License, Credits & Contributing

- **License:** Defined in the GitHub repository's root `LICENSE` file (applied upon GitHub publishing).
- **Credits:** Created and maintained by **iForge Technologies LLP** ([iforge.in](https://iforge.in)). Built on top of the Rust open-source ecosystem including `OpenMLS`, `str0m`, `sframe`, `Axum`, `Tokio`, `Tauri`, and `UniFFI`.
- **Contributing:**
  - Read [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [docs/api-stability.md](docs/api-stability.md) before opening a PR.
  - Run local verification: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace`, `cargo deny check`, and `npm --prefix ui run build && npm --prefix apps/reference-web run build`.
  - Report vulnerabilities privately following [SECURITY.md](SECURITY.md) — never open public issues for security bugs.

---

<div align="center">

**iForge Technologies LLP** · [iforge.in](https://iforge.in)

*Architected and maintained by **iForge Technologies LLP** — Custom Web & App Engineering, AI Systems, Cloud Infrastructure & Cybersecurity.*

<sub>
  <a href="docs/book/">Documentation</a> ·
  <a href="docs/features/ui-kit.md">UI Kit</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</sub>

</div>
