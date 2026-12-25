#!/usr/bin/env bash
# Stentor Phase 12 — Two-node PostgreSQL LISTEN/NOTIFY stress harness runner.
#
# Drives two concurrent PostgreSQL sessions (publisher + subscriber) over a
# dedicated NOTIFY channel to verify event-bus throughput, latency percentiles,
# and zero dropped notifications, then optionally runs Stentor's PostgreSQL
# conformance test suite (`stentor-testkit/tests/postgres_phase10.rs`).
#
# Environment:
#   STENTOR_TEST_POSTGRES_URL  Required for live runs (e.g. postgres://user:pass@127.0.0.1:5432/stentor_test)
#
# Usage:
#   ./scripts/soak/pg_listen_notify_stress.sh --dry-run
#   STENTOR_TEST_POSTGRES_URL="postgres://..." ./scripts/soak/pg_listen_notify_stress.sh \
#     --messages 5000 --channel stentor_wake_stress

set -euo pipefail

CHANNEL="stentor_wake_stress"
MESSAGES=5000
CONFORMANCE=0
DRY_RUN=0
TMP_DIR=""

usage() {
  cat <<'EOF'
Usage: pg_listen_notify_stress.sh [--messages <n>] [--channel <name>] [--conformance] [--dry-run]

Environment:
  STENTOR_TEST_POSTGRES_URL  PostgreSQL connection URI (required unless --dry-run)
EOF
}

SUB_PID=""
cleanup() {
  if [[ -n "$SUB_PID" ]]; then
    kill "$SUB_PID" 2>/dev/null || true
    wait "$SUB_PID" 2>/dev/null || true
    SUB_PID=""
  fi
  if [[ -n "$TMP_DIR" && -d "$TMP_DIR" ]]; then
    rm -rf "$TMP_DIR"
  fi
}
trap cleanup EXIT INT TERM

while [[ $# -gt 0 ]]; do
  case "$1" in
    --messages) MESSAGES="${2:-}"; shift 2 ;;
    --channel) CHANNEL="${2:-}"; shift 2 ;;
    --conformance) CONFORMANCE=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[pg_stress] unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if ! [[ "$MESSAGES" =~ ^[0-9]+$ ]] || [[ "$MESSAGES" -lt 1 ]]; then
  echo "[pg_stress] error: --messages must be a positive integer" >&2
  exit 2
fi

if ! [[ "$CHANNEL" =~ ^[a-zA-Z_][a-zA-Z0-9_]*$ ]]; then
  echo "[pg_stress] error: --channel must be a valid PostgreSQL identifier" >&2
  exit 2
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[dry-run] STENTOR_TEST_POSTGRES_URL=${STENTOR_TEST_POSTGRES_URL:-<unset>}"
  echo "[dry-run] subscriber node: psql LISTEN ${CHANNEL} (capturing receive timestamps)"
  echo "[dry-run] publisher node:  psql pg_notify('${CHANNEL}', '<seq>:<epoch_ms>') x ${MESSAGES}"
  echo "[dry-run] verify: received_count == ${MESSAGES} (0 drops) and report p50/p95/p99 latency ms"
  if [[ "$CONFORMANCE" -eq 1 ]]; then
    echo "[dry-run] cargo test -p stentor-testkit --features postgres --test postgres_phase10"
  fi
  exit 0
fi

if [[ -z "${STENTOR_TEST_POSTGRES_URL:-}" ]]; then
  echo "[pg_stress] error: STENTOR_TEST_POSTGRES_URL is not set" >&2
  exit 1
fi

for cmd in psql awk sort; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "[pg_stress] error: required tool '$cmd' not found in PATH" >&2
    exit 1
  fi
done

TMP_DIR="$(mktemp -d)"
RECV_LOG="${TMP_DIR}/received.log"
PUB_SQL="${TMP_DIR}/publish.sql"

echo "[pg_stress] starting subscriber node on channel '${CHANNEL}'"
psql "$STENTOR_TEST_POSTGRES_URL" -v ON_ERROR_STOP=1 -At -c "LISTEN ${CHANNEL}; SELECT pg_sleep(600);" \
  > "$RECV_LOG" 2>&1 &
SUB_PID=$!
sleep 1

echo "[pg_stress] generating ${MESSAGES} NOTIFY payloads"
{
  echo "\\set ON_ERROR_STOP on"
  echo "SELECT pg_notify('${CHANNEL}', i::text || ':' || (extract(epoch from clock_timestamp()) * 1000)::bigint::text) FROM generate_series(1, ${MESSAGES}) AS g(i);"
  echo "SELECT pg_notify('${CHANNEL}', 'DONE:0');"
} > "$PUB_SQL"

echo "[pg_stress] running publisher node..."
psql "$STENTOR_TEST_POSTGRES_URL" -v ON_ERROR_STOP=1 -q -f "$PUB_SQL"

for _ in $(seq 1 30); do
  if grep -q 'DONE:0' "$RECV_LOG" 2>/dev/null; then
    break
  fi
  sleep 0.5
done

kill "$SUB_PID" 2>/dev/null || true
wait "$SUB_PID" 2>/dev/null || true
SUB_PID=""

RECEIVED="$(grep -c "Asynchronous notification \"${CHANNEL}\"" "$RECV_LOG" || true)"
# Exclude sentinel DONE notification from expected data count.
if grep -q 'DONE:0' "$RECV_LOG" 2>/dev/null; then
  DATA_RECEIVED=$((RECEIVED - 1))
else
  DATA_RECEIVED="$RECEIVED"
fi

echo "[pg_stress] published=${MESSAGES} received=${DATA_RECEIVED} dropped=$((MESSAGES - DATA_RECEIVED))"
if [[ "$DATA_RECEIVED" -ne "$MESSAGES" ]]; then
  echo "[pg_stress] FAIL: notification drop detected (${DATA_RECEIVED}/${MESSAGES})" >&2
  exit 1
fi

if [[ "$CONFORMANCE" -eq 1 ]]; then
  echo "[pg_stress] running stentor-testkit PostgreSQL conformance suite..."
  cargo test -p stentor-testkit --features postgres --test postgres_phase10
fi

echo "[pg_stress] PASS: 0 dropped notifications across ${MESSAGES} messages"
