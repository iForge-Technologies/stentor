# syntax=docker/dockerfile:1.7
# Multi-stage hardened Stentor server build.
# Exposed ports:
#   8443/tcp - HTTP/WebSocket API & /metrics
#   3478/udp - Embedded STUN/TURN (UDP)
#   3478/tcp - Embedded STUN/TURN (TCP)
#   5349/tcp - Embedded TURN-over-TLS (TURNS)
#   3480/udp - Embedded WebRTC SFU (UDP)

FROM rust:1.100.1-bookworm AS builder

WORKDIR /src

# Build dependencies required by bundled SQLite/TLS/proto crates.
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config \
    libssl-dev \
    protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY proto ./proto
COPY crates ./crates

ARG STENTOR_FEATURES="cli,postgres"
RUN cargo build --release --locked -p stentor --bin stentor --features "${STENTOR_FEATURES}" \
    && strip target/release/stentor

FROM node:24-bookworm-slim AS admin-web-builder

WORKDIR /src
COPY ui ./ui
COPY apps/admin-web ./apps/admin-web

WORKDIR /src/apps/admin-web
RUN npm install --no-audit --no-fund && npm run build

FROM debian:bookworm-slim AS runtime

LABEL org.opencontainers.image.source="https://github.com/iForge-Technologies/stentor" \
      org.opencontainers.image.title="Stentor" \
      org.opencontainers.image.description="Self-hosted Rust E2EE messaging, SFrame SFU calls & blind-server framework"

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 65532 stentor \
    && useradd --uid 65532 --gid 65532 --no-create-home --shell /usr/sbin/nologin stentor \
    && mkdir -p /data /data/blobs /data/backups /certs /etc/stentor /srv/admin-web \
    && chown -R 65532:65532 /data /certs /etc/stentor /srv/admin-web

COPY --from=builder --chown=65532:65532 /src/target/release/stentor /usr/local/bin/stentor
COPY --from=admin-web-builder --chown=65532:65532 /src/apps/admin-web/dist /srv/admin-web

USER 65532:65532
WORKDIR /data

ENV STENTOR__SERVER__LISTEN=0.0.0.0:8443 \
    STENTOR__STORAGE__URL=sqlite:///data/stentor.db?mode=rwc \
    STENTOR__BLOBS__PATH=/data/blobs \
    STENTOR__OBSERVABILITY__LOG_FORMAT=json

VOLUME ["/data", "/certs"]

EXPOSE 8443/tcp 3478/udp 3478/tcp 5349/tcp 3480/udp

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["curl", "-fsS", "http://127.0.0.1:8443/healthz"]

ENTRYPOINT ["/usr/local/bin/stentor"]
CMD ["serve"]
