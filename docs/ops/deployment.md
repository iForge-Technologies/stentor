# Stentor Production Deployment & Operations

Stentor ships deployment artifacts for solo and scale-out topologies under `deploy/`.

## 1. Docker & Compose (`deploy/Dockerfile`, `deploy/docker-compose.yml`)

- **Dockerfile:** multi-stage build (`rust:1.98-bookworm` builder → non-root runtime image `uid 65532`), exposes `8443/tcp` (HTTPS/WSS), `3478/udp` + `3478/tcp` (STUN/TURN), `5349/tcp` (TURNS), and `3480/udp` (SFU media), with `/data` and `/certs` volumes and `/healthz` check.
- **Compose stack:** Stentor + PostgreSQL 17 + Caddy TLS reverse proxy (`deploy/Caddyfile`) + Prometheus (`deploy/prometheus.yml`) + Grafana (provisioned dashboards & alerts).

```bash
# Supply real secrets via environment variables or an untracked .env file:
export POSTGRES_PASSWORD="<strong-random-password>"
export STENTOR_ADMIN_TOKEN_HASH="<sha256-hex-of-admin-token>"
export GRAFANA_ADMIN_PASSWORD="<strong-random-password>"

docker compose -f deploy/docker-compose.yml up -d
```

> **Note on TURNS:443:** standard HTTP reverse proxies like Caddy do not forward raw TURNS. Keep `turns_mode = "port_5349"` (default), use a dedicated IP for `:443`, or run an L4 SNI/ALPN multiplexer (see ADR-0016).

## 2. Systemd (`deploy/systemd/stentor.service`)

Hardened single-node unit featuring `DynamicUser=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `NoNewPrivileges=yes`, `PrivateTmp=yes`, `ReadWritePaths=/var/lib/stentor`, `MemoryMax=4G`, `TasksMax=4096`, `LimitNOFILE=131072`, and `Restart=on-failure`.

```bash
sudo install -m 0644 deploy/systemd/stentor.service /etc/systemd/system/stentor.service
sudo systemctl daemon-reload
sudo systemctl enable --now stentor
```

## 3. Kubernetes / Helm v3 (`deploy/helm/stentor/`)

Chart layout: `Chart.yaml`, `values.yaml`, `templates/` (`serviceaccount`, `configmap`, `secret`, `pvc`, `deployment`, `service`, `ingress`, `hpa`, `_helpers.tpl`, `NOTES.txt`).

```bash
helm lint deploy/helm/stentor
helm upgrade --install stentor deploy/helm/stentor \
  --namespace stentor --create-namespace \
  --set storage.backend=postgres \
  --set-string secrets.databaseUrl="postgres://..."
```

> **Honest verification note:** `docker` and `helm` binaries were not installed on the Windows build host used for Phase 10. All YAML/JSON syntax and template balance checks passed; run `docker compose config`, `docker build`, and `helm lint`/`helm template` in a Docker/Helm-equipped environment before deploying.

## 4. Observability & Alerts (`deploy/grafana/`)

Provisioned dashboards (using real `stentor_*` Prometheus metrics):
- `stentor-overview.json` — gateway connections, message rates, backpressure drops, HTTP health.
- `stentor-media-calls.json` — TURN allocations/drops, SFU packets/rooms, call signaling.
- `stentor-push-storage.json` — content-free push sent/failed/coalesced counters, storage metrics.

Prometheus alert rules in `deploy/grafana/alerts.yml` cover instance down, sustained backpressure drops, push failure spikes, TURN SSRF/drop anomalies, and resource/latency thresholds.
