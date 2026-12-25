# Quickstart

Go from zero to a running local Stentor server and branded web app in minutes.

## 1. Initialize and Start the Server

From the repository root:

```sh
cargo run -p stentor -- init
cargo run -p stentor -- doctor
cargo run -p stentor -- serve
```

Verify health and metrics:

- `GET http://127.0.0.1:8443/healthz` — liveness probe
- `GET http://127.0.0.1:8443/readyz` — readiness probe
- `GET http://127.0.0.1:8443/metrics` — Prometheus metrics (content-free)

Useful CLI commands:

```sh
cargo run -p stentor -- user add --username alice
cargo run -p stentor -- user list
cargo run -p stentor -- invite create
cargo run -p stentor -- keys info
cargo run -p stentor -- migrate
```

## 2. Scaffold a Branded Client App

Use the zero-dependency `create-stentor-app` CLI (`packages/create-stentor-app/`):

```sh
# Drop-in @stentor/ui React starter (7 themes, AuthGate, 4/5-tab shell)
node packages/create-stentor-app/bin/create-stentor-app.mjs \
  --name my-messenger \
  --template ui-kit \
  --server-url http://127.0.0.1:8443 \
  --brand "Acme Chat" \
  --theme midnight-emerald

# Headless @stentor/web TypeScript starter (zero UI framework lock-in)
node packages/create-stentor-app/bin/create-stentor-app.mjs \
  --name my-headless-client \
  --template headless \
  --server-url http://127.0.0.1:8443 \
  --brand "Acme Client"
```

See [SDKs, Apps & Templates](sdks.md) for wiring workspace packages, mobile SDKs, and Tauri v2 desktop builds.

## 3. Run Quality Checks

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo nextest run --workspace
cargo doc --workspace --no-deps
cargo deny check
```

See `justfile` for helper recipes (`just ci`, `just pg-up`, `just test-pg`).
