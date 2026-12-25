# Stentor Release Process (`1.0-rc` → `1.0.0`)

> **Honesty Statement:** Releases prior to signed external audit completion are **release candidates (`1.0-rc` / audit-ready)**, not externally audited or production-certified builds. Never advertise a release as audited until the independent audit report and remediation verification are published.

## 1. Pre-Release Gates (Before Tagging)

- [ ] Working tree is clean on `main`; all required ADRs and `CHANGELOG.md` entries are merged.
- [ ] Local & CI quality gates green on `.github/workflows/ci.yml`:
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo nextest run --workspace` (Linux, macOS, Windows; toolchain `1.100.1`)
  - `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`
  - `cargo check -p stentor-client-wasm --target wasm32-unknown-unknown`
  - Release `insecure-test-cipher` compile-ban check passes
  - `cargo deny check` and networked `cargo audit` pass (or every ignore in `deny.toml` is documented and current)
  - `buf lint proto` and `buf breaking proto` pass
  - Live PostgreSQL 17 conformance (`stentor-storage --features postgres` + `postgres_phase10`) passes
  - Web SDK (`sdks/web`), UI kit (`ui`), `apps/reference-web`, `apps/admin-web`, `packages/create-stentor-app/test/smoke.mjs`, and Playwright specs (`pwa_phase8.spec.ts`, `phase11_ui.spec.ts`) pass
  - `mdbook build docs/book` passes
  - Ops checks (`docker compose -f deploy/docker-compose.yml config`, `helm lint deploy/helm/stentor`, `promtool check rules deploy/grafana/alerts.yml`, `deploy/Dockerfile` smoke build) pass
- [ ] Weekly fuzz job (`.github/workflows/fuzz-soak.yml`) shows zero unresolved crashes across all `fuzz/fuzz_targets/` (`decode_envelope`, `mls_decrypt_and_pad`, `media_sframe_rtp`, `ssrf_urls`).
- [ ] Version numbers updated consistently across `Cargo.toml`, `sdks/web/package.json`, `ui/package.json`, `apps/reference-web/package.json`, `apps/admin-web/package.json`, `apps/desktop/package.json`, `apps/desktop/src-tauri/tauri.conf.json`, `packages/create-stentor-app/package.json`, and `deploy/helm/stentor/Chart.yaml`.
- [ ] `docs/api-stability.md` reflects any intentional API/wire/CLI/config changes.

## 2. External Audit Sign-Off (`1.0-rc` → `1.0.0` Gate)

Do **not** promote `1.0-rc` to `1.0.0` until:

- [ ] Independent third-party cryptography & protocol audit covers MLS (`openmls`), identity/device certs, `stentor-crypto` SFrame/STREAM wrappers, key recovery vault, auth/token handling, and blind-server boundaries.
- [ ] All Critical and High findings are fixed with regression tests and re-verified by the auditor.
- [ ] Accepted Medium/Low findings and residual risks are recorded in `docs/threat-model.md` and release notes.
- [ ] Dedicated-host soak/chaos runs (`scripts/soak/`) and extended nightly `cargo-fuzz` campaigns across all 4 fuzz targets are completed and archived in `docs/reports/`.

## 3. Tagging & Automated Release Pipeline

1. Create a signed annotated tag on the verified release commit:
   ```bash
   git tag -s v1.0.0-rc.1 -m "Stentor v1.0.0-rc.1 (audit-ready release candidate)"
   git push origin v1.0.0-rc.1
   ```
2. `.github/workflows/release.yml` automatically executes:
   - `cargo-semver-checks` against the previous `v*` tag (skipped on the initial tag).
   - Cross-platform server/CLI builds (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-pc-windows-msvc`).
   - Android NDK `libstentor_client_ffi.so` (`arm64-v8a`, `armeabi-v7a`, `x86_64`) and AAR build when `sdks/android/gradlew` is configured.
   - iOS `StentorClientFFI.xcframework` + SwiftPM manifest check.
   - Tauri v2 desktop bundles (`apps/desktop`) across Linux, macOS, and Windows.
   - CycloneDX 1.5 SBOM generation via `node scripts/generate-sbom.mjs`.
   - `SHA256SUMS` creation, Cosign keyless signing, GitHub Artifact Attestations (SLSA provenance), and draft/prerelease upload.
3. Mark prerelease tags (`-alpha`, `-beta`, `-rc`) accurately — workflow sets `prerelease: true` automatically.

## 4. Verification of Reproducible Checksums, SBOM & Attestations

Operators and reviewers can verify downloaded release artifacts before deployment:

```bash
# 1. Verify SHA-256 checksums
sha256sum -c SHA256SUMS

# 2. Verify Cosign keyless signature on SHA256SUMS and SBOM
cosign verify-blob \
  --certificate SHA256SUMS.pem \
  --signature SHA256SUMS.sig \
  --certificate-identity-regexp 'https://github.com/.+/.github/workflows/release.yml@refs/tags/v.*' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  SHA256SUMS

cosign verify-blob \
  --certificate stentor-v1.0.0-rc.1.cdx.json.pem \
  --signature stentor-v1.0.0-rc.1.cdx.json.sig \
  --certificate-identity-regexp 'https://github.com/.+/.github/workflows/release.yml@refs/tags/v.*' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  stentor-v1.0.0-rc.1.cdx.json

# 3. Verify GitHub SLSA provenance attestation
gh attestation verify stentor-v1.0.0-rc.1-x86_64-unknown-linux-gnu.tar.gz --owner <org>

# 4. Inspect CycloneDX 1.5 SBOM structure
node scripts/generate-sbom.mjs --out /tmp/local-sbom.cdx.json
```

## 5. Post-Release Monitoring

- Verify Prometheus metrics scrape and alert rules from `deploy/grafana/alerts.yml` (availability, auth failure rate, gateway backpressure drops, max-connections rejections, TURN packet drops, push failures).
- Watch `/healthz`, `/readyz`, structured JSON logs (`observability.log_format = "json"`), and database migration status.
- Confirm encrypted backup & verify cycle (`stentor backup` + `stentor backup-verify`) succeeds on the new release binary (see `docs/ops/postgres-s3-backup.md`).

## 6. Hotfix & Rollback Procedure

1. **Rollback**:
   - Stop the new binary/container, redeploy the previous signed release artifact verified via `SHA256SUMS`.
   - Note: Database migrations (`crates/stentor-storage/migrations/`) are **forward-only**; if a release introduced a schema migration, restore the pre-upgrade encrypted backup (`stentor restore`) rather than running an older binary against an incompatible schema.
2. **Hotfix**:
   - Branch from the affected release tag (`git checkout -b hotfix/v1.0.x v1.0.0`).
   - Apply the minimal fix + regression test; run the full CI gate.
   - Cut a patch tag (`v1.0.1`), publish via `release.yml`, and cherry-pick the fix back to `main`.
   - For security advisories, publish affected versions, impact, fixed tag, and upgrade instructions cleanly without leaking exploit details prior to patch availability.
