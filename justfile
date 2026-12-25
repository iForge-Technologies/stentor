# Stentor local task runner (PowerShell on Windows, sh on Unix)
set windows-shell := ["powershell.exe", "-NoLogo", "-Command"]

default: ci

fmt:
    cargo fmt --all -- --check

clippy:
    cargo clippy --workspace --all-targets -- -D warnings

test:
    cargo nextest run --workspace

test-std:
    cargo test --workspace

doc:
    cargo doc --workspace --no-deps

deny:
    cargo deny check

ci: fmt clippy test doc deny proto-lint

audit:
    cargo audit

proto-lint:
    buf lint proto

wasm-check:
    cargo check -p stentor-client-wasm --target wasm32-unknown-unknown

wasm-build:
    wasm-pack build crates/stentor-client-wasm --target web --out-dir ../../sdks/web/pkg

e2e:
    Set-Location apps/reference-web; npx playwright --version

pg-up:
    if (-not (Test-Path ".local/pgdata/PG_VERSION")) { Write-Error "Run PostgreSQL init first (see PROGRESS.md)"; exit 1 }
    pg_ctl -D .local/pgdata -l .local/postgres.log start

pg-down:
    pg_ctl -D .local/pgdata -m fast stop

pg-status:
    pg_ctl -D .local/pgdata status

test-pg:
    $started = $false; try { pg_ctl -D .local/pgdata status *> $null; if ($LASTEXITCODE -ne 0) { pg_ctl -D .local/pgdata -l .local/postgres.log start; $started = $true; Start-Sleep -Seconds 2 }; $env:STENTOR_TEST_PG_URL = "postgres://stentor_test:stentor_test@127.0.0.1:5432/stentor_test"; psql "$env:STENTOR_TEST_PG_URL" -c "SELECT current_database(), current_user, version();" } finally { if ($started) { pg_ctl -D .local/pgdata -m fast stop } }

serve:
    cargo run -p stentor -- serve
