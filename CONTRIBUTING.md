# Contributing to Stentor

Thank you for contributing!

## Principles

1. Follow `AGENTS.md` and `plan.md`. Never deviate silently — record architectural decisions as ADRs in `docs/adr/`.
2. Use Conventional Commits (`feat(gateway): ...`, `fix(storage): ...`, `docs: ...`).
3. Every change ships with tests; every parser ships with a fuzz target; every bug fix ships with a regression test.
4. Keep files small and focused. Avoid `unwrap()` / `expect()` outside tests and startup invariants.
5. Sign off commits with DCO (`git commit -s`).

## Local verification

```sh
just ci       # fmt, clippy -D warnings, nextest/test, doc, deny (offline-safe)
just audit    # cargo-audit advisory check (networked)
```

## Licensing

Contributions are licensed under **Apache-2.0 OR MIT** (`docs/adr/0002-license.md`).
