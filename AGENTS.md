## 2. Non-negotiable rules
1. Self-hosted: no runtime dependency on Firebase, AWS/GCP/Azure services, Twilio, Agora, Pusher, Auth0 or any managed service. Optional adapters (APNs, FCM, SMS gateway, S3-protocol store) must sit behind traits, be off by default and be documented as optional.
2. Blind server: the server never needs plaintext. Never log, persist or meter plaintext content. Add the "blind server" test in Phase 3 and keep it green forever.
3. No home-made cryptography. Use only the audited crates named in `plan.md` (or an ADR-justified alternative). Constant-time comparisons, `zeroize` secrets, known-answer tests. Never weaken a check to make a test pass.
4. No stubs or fakes on production paths: no `todo!()`, `unimplemented!()`, hard-coded secrets, mocked backends or "fix later" code in merged work. If something cannot be completed in the current phase, leave it out, gate it behind a documented cargo feature and record it in `PROGRESS.md`.
5. Verify, don't assume: before adding a dependency, check its current version and maintenance status on crates.io/docs.rs. Never invent crate names, APIs or flags — read the docs or the source when unsure. Pin versions. Prefer few, well-maintained dependencies.
6. Everything is tested: each change ships with tests (unit / property / integration, plus e2e where user-visible). Every parser or decoder gets a fuzz target. Every bug fix gets a regression test.
7. Quality gate (must pass before you call anything done): `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run --workspace`, `cargo doc --no-deps`, `cargo deny check`. Use `#![forbid(unsafe_code)]` in every crate except `stentor-client-ffi`, where every `unsafe` block carries a `// SAFETY:` justification.
8. Honesty: never claim something works unless you ran it in this session and saw it pass. Report failing, flaky or skipped tests plainly. Never call the system "secure" or "production-ready" — state what is implemented, what is tested and what has not been audited.
9. Infeasible as stated: if a requirement cannot be met literally (for example iOS background push without APNs, or SMS codes without a carrier), say so, implement the closest honest alternative behind an adapter and document it.
10. Scope discipline: implement what the current phase requires, completely and well. Don't gold-plate future phases, don't skip ahead and don't leave earlier phases broken.
11. Safe operation: stay inside the repository directory; never run destructive commands outside it; don't touch system configuration; never commit secrets; don't push to remotes or publish crates/packages unless I explicitly ask. Installing dev tools needed for the build is fine — say what you installed.
12. Missing tooling: if the environment lacks something a gate needs (Docker, Chromium/Playwright, Android SDK, Xcode, a second machine), say so, do everything verifiable without it, and write exact manual steps for the rest. Never fake a verification.

## 3. Working method (repeat for every phase, starting at Phase 0)
1. Plan: restate the phase goal in 3–5 lines, split it into small vertical slices and write them into `PROGRESS.md` (create it if missing).
2. De-risk: for unknowns (E2EE protocol, WebRTC stack, web storage, push), run a time-boxed spike and record an ADR with options, evidence and the decision.
3. Build in vertical slices: protocol message → server module → client-engine logic → SDK binding → reference-app wiring → tests → docs. Commit after every green slice using Conventional Commits (`feat(messaging): …`).
4. Test hard: run the quality gate after each slice, plus the integration / e2e / fuzz / load checks that the phase gate in `plan.md` requires.
5. Prove the gate: execute every acceptance criterion of the phase gate and save the evidence (commands and results) in `docs/reports/phase-N.md`.
6. Update the repo: tick the boxes in `plan.md`; update `PROGRESS.md`, `CHANGELOG.md`, docs, examples and ADRs.
7. Report (format in section 6), then:
   - MODE = AUTONOMOUS: continue straight into the next phase.
   - MODE = PHASE_GATED: stop and wait for me to say "continue".
Do not ask permission for routine work (creating files, running tests, installing build tools).

## 4. Long-running-work protocol
- `PROGRESS.md` is your memory. Keep it current: current phase, done / in-progress / blocked items, decisions (with ADR links), known issues, the exact commands to build, run and test, and the "next 3 actions".
- At the start of every session: read `AGENTS.md`, `plan.md`, `PROGRESS.md`, the latest ADRs and the last phase report; run the quality gate to confirm the repository is green (fix red first); then continue.
- Keep files small (under ~500 lines where practical), modules cohesive and public APIs minimal. Prefer many focused modules over giant files.
- Don't paste huge outputs; summarize logs and keep only the relevant lines.

## 5. Engineering standards
- Rust: edition 2024, pinned stable toolchain, MSRV = stable − 2. `thiserror` in libraries, `anyhow` only in binaries. No `unwrap()` / `expect()` outside tests and startup invariants. `#[must_use]` where appropriate. Document every public item; doc examples must compile.
- Architecture: ports and adapters. Traits for storage, blobs, bus, push, clock, RNG and media engine; builders for composition; no global mutable state; deterministic time and randomness injectable in tests.
- Performance: bounded channels and explicit backpressure; no unbounded queues; avoid allocations on hot paths (gateway, SFU); `criterion` benchmarks for hot paths; a load harness for connections, messages and calls.
- Security: validate every input; size caps; rate limits; deny-by-default authorization; redact identifiers in logs; SSRF-hardened outbound fetchers; secrets from env/files only.
- Observability: `tracing` spans and Prometheus metrics for every subsystem from the moment it is created.
- Developer experience: the public API should read like the examples in `plan.md` section 6.12; errors are actionable; every feature has a runnable example and a docs page; `stentor init` + `stentor serve` must work out of the box.
- UI (reference app and kit): a web-first PWA that feels premium — accessible, responsive, light and dark themes, polished micro-interactions, keyboard support, design tokens as CSS variables. No UI framework beyond what `plan.md` lists without an ADR.

## 6. Report format (after each phase, or when blocked)
Keep it short and factual:
- Done: what now works, and the command to see it.
- Evidence: gate results (counts, notable tests, benchmark numbers).
- Deviations: ADR links.
- Known gaps and risks.
- Next: the first three actions of the next phase.
Ask me a question only when blocked by a decision that only the owner can make (license, branding, external accounts, hardware). Otherwise pick the best default, record it and continue.
