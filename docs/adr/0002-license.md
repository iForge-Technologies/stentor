# ADR-0002: Project Licensing

- Status: Accepted (owner may revisit before external contributions)
- Date: 2026-12-22

## Context

Stentor is an open-source framework meant for broad developer adoption without viral license friction for commercial or self-hosted deployments.

## Options considered

1. **Apache-2.0 OR MIT** — Rust ecosystem standard, permissive, maximum adoption, avoids AGPL-only dependency contamination.
2. **AGPL-3.0** — forces hosted modifications open, reduces enterprise embedding adoption.

## Decision

Adopt dual **Apache-2.0 OR MIT** licensing across the workspace, matching `plan.md` §13. Enforce license allowlists in `deny.toml` (`cargo deny check`) so transitive GPL/AGPL crates cannot enter the core tree accidentally.

## Consequences

Anyone can embed or self-host Stentor freely. If the project owner later wants copyleft protection for server crates, that change must happen before accepting external contributions.
