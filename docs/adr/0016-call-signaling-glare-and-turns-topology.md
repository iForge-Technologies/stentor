# ADR-0016: 1:1 Call Signaling, Glare Tie-Breaking, and TURNS Port Topology

- Status: Accepted (Phase 6 Wave 1 design; wire contract & core config landed)
- Date: 2026-12-22

## Context

1:1 calls in Stentor must satisfy four competing constraints:

1. **Multi-device accounts:** both caller and callee may have multiple active devices online or asleep behind push wake-ups. Forking raw SDP offers onto a single `RTCPeerConnection` causes multi-answer SDP state conflicts and leaks device media capabilities before a user answers.
2. **Simultaneous calls (glare):** Alice and Bob may dial each other concurrently across any pair of devices, risking a dual-offer deadlock if both sides wait for an answer to their own offer.
3. **Blind server & content-free push:** SDP offers/answers, ICE candidates, DTLS fingerprints, and caller display names must never be exposed to the server or third-party push relays.
4. **Firewall traversal on TCP 443:** corporate/mobile networks frequently block UDP and non-443 TCP ports, yet TLS-wrapped TURN (TURNS) cannot share TCP 443 with HTTPS/WSS behind a standard L7 HTTP reverse proxy.

## Decision

### 1. Two-stage 1:1 ringing protocol

All signaling rides on the `priority` lane using `stentor.v1.CallSignal` (`call_id = 1`, `target_device = 2`, `ciphertext = 3`, `kind = 4`, `target_account = 5`):

1. **Stage 1 — Wake & Ring:**
   - Caller sends `CallSignal { kind: RING, call_id, target_account, ciphertext }`.
   - The server records an ephemeral call session keyed by `call_id` (bounded TTL = `calls.ring_timeout_secs`, default `45` s), fans out the encrypted `RING` frame to all active devices of `target_account` (excluding the caller device if calling another own device), and invokes `CallWakeNotifier::notify_call_ring` with a strictly **content-free** `PushPayload` (`kind: call_ring`, `call_id`, `expires_in_secs`, `high_priority: true`).
   - No SDP offer is exchanged yet; `ciphertext` carries caller identity metadata, call capabilities (audio/video), and optional pre-gathered relay hints encrypted end-to-end.
2. **Atomic Accept Race:**
   - Callee devices may emit `CallSignal { kind: ACCEPT, call_id, target_device: caller_device, ciphertext }`.
   - The server performs an **atomic compare-and-set** transitioning the call state from `Ringing` to `Accepted { winner_device }`.
   - **First `ACCEPT` wins.** The server forwards the winner's `ACCEPT` to the caller device and fans out `ANSWERED_ELSEWHERE` to every sibling device of `target_account` (plus `CallWakeNotifier::notify_call_cancel`).
   - Late `ACCEPT` frames from losing sibling devices are rejected/dropped by returning `ANSWERED_ELSEWHERE` to the losing device.
3. **Stage 2 — Direct Media Negotiation:**
   - Once `winner_device` is bound, caller and `winner_device` exchange `OFFER`, `ANSWER`, trickle `ICE_CANDIDATE`, `ICE_RESTART`, and `HANGUP` addressed directly via `target_device`.
   - SDP, ICE candidates, and DTLS fingerprints stay strictly inside `CallSignal.ciphertext`.

```mermaid
sequenceDiagram
    participant C as Caller Device
    participant S as Stentor Server (blind)
    participant D1 as Callee Device 1
    participant D2 as Callee Device 2

    C->>S: CallSignal(RING, call_id, target_account, ct)
    S->>D1: CallSignal(RING, call_id, ct)
    S->>D2: CallSignal(RING, call_id, ct)
    Note over S: + content-free CallWakeNotifier::notify_call_ring
    D1->>S: CallSignal(ACCEPT, call_id, ct)
    Note over S: Atomic CAS: Ringing -> Accepted(D1)
    S->>C: CallSignal(ACCEPT, call_id, from=D1, ct)
    S->>D2: CallSignal(ANSWERED_ELSEWHERE, call_id)
    Note over S: + content-free CallWakeNotifier::notify_call_cancel(D2)
    C->>S: CallSignal(OFFER, call_id, target_device=D1, ct)
    S->>D1: CallSignal(OFFER, call_id, ct)
    D1->>S: CallSignal(ANSWER, call_id, target_device=C, ct)
    S->>C: CallSignal(ANSWER, call_id, ct)
    C-->>D1: Trickle ICE_CANDIDATE / ICE_RESTART (via S, encrypted)
```

### 2. Deterministic glare tie-breaking

When two devices simultaneously have active outgoing calls targeting each other (Alice→Bob and Bob→Alice, or even two devices of the same account), glare is resolved deterministically without server coordination heuristics using the lexicographic ordering of the 32-byte tuple `(account_id, device_id)` (16-byte big-endian UUIDv7 bytes, matching Rust `Ord` on `(AccountId, DeviceId)`):

- Compare `local = (local_account_id, local_device_id)` against `remote = (remote_account_id, remote_device_id)`.
- **Smaller tuple wins** (`local < remote`): keeps its outgoing `call_id` and offer, ignores the incoming conflicting ring/offer from the loser (or replies with a glare-yield signal referencing the winning `call_id`).
- **Larger tuple yields** (`local > remote`): tears down its outgoing local proposal cleanly (no error surfaced to the user), adopts the winning incoming `call_id`, and transitions into the incoming call / answer path.
- Same-account multi-device glare is resolved identically because `account_id` ties and `device_id` is unique.

This guarantees both endpoints reach the exact same winner/loser decision in a single round-trip with zero possibility of dual-offer deadlock.

### 3. Multi-device `Decline`, `Busy`, `Hangup`, and ring-timeout semantics

| Event | Scope | Server & sibling-device behavior |
|---|---|---|
| `DECLINE` while `Ringing` | Single callee device | Marks only the sending device as `Declined` and stops ringing it. Sibling callee devices continue ringing. If **all** notified callee devices have declined or reported `BUSY`, the call transitions to `Ended(Declined)` and the caller receives `DECLINE`. |
| `BUSY` while `Ringing` | Single callee device | Marks the sending device as `Busy`. Sibling idle devices continue ringing. If **all** notified callee devices are `Busy` (or a mix of `Busy`/`Declined` with zero ringing devices left), the call transitions to `Ended(Busy)` and the caller receives `BUSY` (if at least one reported `BUSY` and none accepted). |
| `HANGUP` while `Ringing` (caller cancel) | Whole call | Transitions call to `Ended(Cancelled)`, forwards `HANGUP` to all still-ringing callee devices, and emits content-free `CallWakeNotifier::notify_call_cancel`. |
| `HANGUP` after `Accepted` | Whole call | Transitions call to `Ended(Hangup)` and forwards `HANGUP` to the peer (`caller` or `winner_device`). |
| Ring timeout (`calls.ring_timeout_secs`, default `45` s) | Whole call | Transitions call from `Ringing` to `Ended(Missed)`, sends `HANGUP` (cancel) to still-ringing callee devices and caller, and triggers `CallWakeNotifier::notify_call_cancel`. |

Client call state machines also enforce the local `ring_timeout_secs` timer so a dropped server connection never leaves a UI stuck ringing indefinitely.

### 4. Blind-server invariant

- **What the server may inspect:** `call_id`, `target_account`, `target_device`, and `CallSignalKind` (enum routing tag) — strictly the minimum needed for two-stage atomic accept, multi-device ring fan-out, cancel fan-out, glare correlation, and rate limiting.
- **What the server never sees:** SDP offers/answers, ICE candidates, reflexive/relay addresses, DTLS fingerprints, codec lists, caller display names, or call intent text. All of these travel inside `CallSignal.ciphertext`.
- **Logging & metrics:** never log `ciphertext`; redact identifiers via `stentor_core::Redacted`; metrics count only aggregate states (rings, accepts, declines, busy, timeouts, glare resolutions, setup latency).
- **Push payloads:** `stentor_core::push::PushPayload` contains only `kind` (`message_wake | call_ring | call_cancel`), optional `call_id`, `expires_in_secs`, and `high_priority`. No plaintext or identity strings ever enter push adapters.

### 5. TURNS port topology (`TurnsMode`)

STUN/TURN defaults in `[calls]` (`stentor_core::config::CallsConfig`):

- Plain UDP/TCP STUN/TURN listens on `0.0.0.0:3478` (`turn_listen_udp`, `turn_listen_tcp`).
- Ephemeral credentials follow `draft-uberti-behave-turn-rest-00` with `credential_ttl_secs = 3600` and `udp_port_range = [50000, 50999]`.
- `turn_shared_secret` defaults to `None`: operators supply it via env (`STENTOR__CALLS__TURN_SHARED_SECRET`) or file, never hardcoded; when unset, the server generates an ephemeral CSPRNG secret at startup.
- For TLS-wrapped TURN (**TURNS**), operators choose one explicit `turns_mode`:

| `turns_mode` | Default listener | Topology | Notes |
|---|---|---|---|
| `port_5349` *(default)* | `0.0.0.0:5349` | TURNS on dedicated port `:5349`; HTTPS/WSS on `:443` | Zero reverse-proxy coupling; works out of the box on single-IP solo deployments. |
| `dedicated_ip_443` | Operator-assigned second IP `:443` | Separate IP/hostname for TURNS `:443` vs HTTPS/WSS `:443` | Best firewall traversal without mux complexity; recommended for production scale-out. |
| `external_sni_mux` | `127.0.0.1:<internal>` behind L4 mux | L4 SNI/ALPN multiplexer (e.g., nginx `stream`, HAProxy) splits TLS `:443` by SNI/ALPN between HTTPS/WSS and TURNS | **Standard L7 HTTP reverse proxies (Caddy, Nginx HTTP mode) do not forward raw TURNS.** |
| `off` | Disabled | UDP/TCP `:3478` only (or external coturn) | Useful behind trusted LANs or when delegating TLS termination externally. |

`stentor doctor` verifies reachability for `:3478`, the configured TURNS listener, and flags invalid `:443` sharing attempts.

## Consequences

- Multi-device ringing avoids SDP fork/multi-answer conflicts and prevents leaking SDP/ICE before user consent.
- Adding `kind = 4` and `target_account = 5` to `CallSignal` is wire- and source-compatible with tags `1..=3` (`call_id`, `target_device`, `ciphertext`).
- Operators get safe single-IP defaults (`port_5349`) with explicit, documented paths to `:443` traversal.
- Server-side ephemeral call state adds a tiny bounded memory footprint (evicted on terminal state or `ring_timeout_secs`).

## Revisit Triggers

- If Phase 6 Playwright benchmarks miss `plan.md` §12 call setup targets (`p95 < 3 s` direct / `< 5 s` TURN) due to the extra ring → accept → offer round-trip, evaluate **forked provisional offers** as an opt-in optimization in a follow-up ADR.
- If cross-node clustering (Phase 10) moves call sessions off a single gateway node, promote the atomic `Ringing -> Accepted(winner_device)` CAS into the shared storage/bus contract (`call_sessions`).
