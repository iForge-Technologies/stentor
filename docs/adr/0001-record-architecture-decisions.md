# ADR-0001: Record Architecture Decisions

- Status: Accepted
- Date: 2026-12-22

## Context

Stentor spans a Rust server framework, wire protocol, E2EE layer, WebRTC SFU/TURN, storage backends, and cross-platform SDKs. Decisions need durable rationale so future contributors and AI sessions do not silently reverse trade-offs.

## Decision

Record every non-trivial architectural or dependency decision as a numbered Markdown file in `docs/adr/NNNN-slug.md` using `docs/adr/0000-template.md`. Keep decisions concise, evidence-backed, and link them from `PROGRESS.md` and `plan.md`.

## Consequences

Slightly more upfront writing when resolving spikes, in exchange for traceable design history and fewer repeated debates.
