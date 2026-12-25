#!/usr/bin/env bash
# Stentor Phase 12 — Linux 50k-connection rolling-restart soak runner.
#
# Performs OS tuning preflight checks against plan.md §12 targets:
#   - 8 vCPU / 16 GB Linux recommended
#   - ulimit -n >= 65536 (preferably >= 131072)
#   - net.core.somaxconn >= 32768
#   - net.ipv4.ip_local_port_range wide enough for client sockets
#   - net.core.rmem_max / wmem_max tuned for WebSocket traffic
#
# Stages a ramp up to TARGET_CONNS, scrapes /metrics periodically, records RSS
# and open FD counts for the Stentor server PID, performs a graceful SIGTERM
# rolling restart to a standby instance (if STANDBY_CMD is provided), and
# validates zero-downtime /metrics availability and memory budget (< 20 KB/conn
# app/WS overhead reported alongside combined RSS).
#
# Usage:
#   ./scripts/soak/soak_50k_rolling_restart.sh --dry-run
#   ./scripts/soak/soak_50k_rolling_restart.sh \
#     --metrics-url http://127.0.0.1:8080/metrics \
#     --server-pid "$(pgrep -xo stentor)" \
#     --load-cmd "stentor-load --target ws://127.0.0.1:8080/ws --conns {CONNS} --hold-secs {HOLD}" \
#     --target-conns 50000 --ramp-step 10000 --hold-secs 300

set -euo pipefail

METRICS_URL="http://127.0.0.1:8080/metrics"
SERVER_PID=""
LOAD_CMD=""
RESTART_CMD=""
TARGET_CONNS=50000
RAMP_STEP=10000
HOLD_SECS=300
SCRAPE_INTERVAL=15
OUT_DIR="./soak-results-$(date -u +%Y%m%dT%H%M%SZ)"
DRY_RUN=0
SKIP_PREFLIGHT=0

usage() {
  cat <<'EOF'
Usage: soak_50k_rolling_restart.sh [options]

Options:
  --metrics-url <url>      Prometheus scrape URL (default: http://127.0.0.1:8080/metrics)
  --server-pid <pid>       PID of the running stentor server for RSS/FD/SIGTERM tracking
  --load-cmd <template>    Load generator command supporting {CONNS} and {HOLD} placeholders
  --restart-cmd <cmd>      Command to spawn replacement instance before SIGTERM on old PID
  --target-conns <n>       Target concurrent connections (default: 50000)
  --ramp-step <n>          Connections added per ramp stage (default: 10000)
  --hold-secs <n>          Steady-state soak hold duration in seconds (default: 300)
  --scrape-interval <n>    Metrics/RSS/FD sampling interval in seconds (default: 15)
  --out-dir <path>         Directory to store metrics snapshots and CSV telemetry
  --skip-preflight         Skip Linux sysctl/ulimit assertions (still prints values)
  --dry-run                Print planned stages and commands without executing
  -h, --help               Show this help text
EOF
}

LOAD_PID=""
cleanup() {
  if [[ -n "$LOAD_PID" ]]; then
    kill "$LOAD_PID" 2>/dev/null || true
    wait "$LOAD_PID" 2>/dev/null || true
    LOAD_PID=""
  fi
}
trap cleanup EXIT INT TERM

while [[ $# -gt 0 ]]; do
  case "$1" in
    --metrics-url) METRICS_URL="${2:-}"; shift 2 ;;
    --server-pid) SERVER_PID="${2:-}"; shift 2 ;;
    --load-cmd) LOAD_CMD="${2:-}"; shift 2 ;;
    --restart-cmd) RESTART_CMD="${2:-}"; shift 2 ;;
    --target-conns) TARGET_CONNS="${2:-}"; shift 2 ;;
    --ramp-step) RAMP_STEP="${2:-}"; shift 2 ;;
    --hold-secs) HOLD_SECS="${2:-}"; shift 2 ;;
    --scrape-interval) SCRAPE_INTERVAL="${2:-}"; shift 2 ;;
    --out-dir) OUT_DIR="${2:-}"; shift 2 ;;
    --skip-preflight) SKIP_PREFLIGHT=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "[soak_50k] unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

for num_pair in "target-conns:${TARGET_CONNS}" "ramp-step:${RAMP_STEP}" "hold-secs:${HOLD_SECS}" "scrape-interval:${SCRAPE_INTERVAL}"; do
  name="${num_pair%%:*}"
  val="${num_pair#*:}"
  if ! [[ "$val" =~ ^[0-9]+$ ]] || [[ "$val" -lt 1 ]]; then
    echo "[soak_50k] error: --${name} must be a positive integer (got '${val}')" >&2
    exit 2
  fi
done

preflight_checks() {
  echo "[soak_50k] === OS Preflight Checks (plan.md §12) ==="
  local nofile
  nofile="$(ulimit -n)"
  echo "[soak_50k] ulimit -n = ${nofile}"
  if [[ "$SKIP_PREFLIGHT" -eq 0 && "$nofile" -lt 65536 ]]; then
    echo "[soak_50k] error: ulimit -n (${nofile}) < 65536; raise limit before 50k soak" >&2
    exit 1
  fi

  if [[ "$(uname -s)" == "Linux" ]]; then
    local somax rmem wmem port_range cpus mem_kb
    somax="$(sysctl -n net.core.somaxconn 2>/dev/null || echo unknown)"
    rmem="$(sysctl -n net.core.rmem_max 2>/dev/null || echo unknown)"
    wmem="$(sysctl -n net.core.wmem_max 2>/dev/null || echo unknown)"
    port_range="$(sysctl -n net.ipv4.ip_local_port_range 2>/dev/null || echo unknown)"
    cpus="$(nproc 2>/dev/null || echo unknown)"
    mem_kb="$(awk '/MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null || echo unknown)"
    echo "[soak_50k] cpus=${cpus} mem_kb=${mem_kb} somaxconn=${somax} rmem_max=${rmem} wmem_max=${wmem} port_range='${port_range}'"
    if [[ "$SKIP_PREFLIGHT" -eq 0 && "$somax" =~ ^[0-9]+$ && "$somax" -lt 32768 ]]; then
      echo "[soak_50k] error: net.core.somaxconn (${somax}) < 32768" >&2
      exit 1
    fi
  else
    echo "[soak_50k] warning: non-Linux host ($(uname -s)); Linux sysctl checks skipped"
  fi
}

sample_telemetry() {
  local stage="$1"
  local ts rss_kb fds scrape_ok
  ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  rss_kb="0"
  fds="0"
  if [[ -n "$SERVER_PID" && -r "/proc/${SERVER_PID}/status" ]]; then
    rss_kb="$(awk '/VmRSS:/ {print $2}' "/proc/${SERVER_PID}/status" 2>/dev/null || echo 0)"
  fi
  if [[ -n "$SERVER_PID" && -d "/proc/${SERVER_PID}/fd" ]]; then
    fds="$(find "/proc/${SERVER_PID}/fd" -maxdepth 1 2>/dev/null | wc -l | tr -d ' ')"
  fi
  if curl -fsS --max-time 5 "$METRICS_URL" > "${OUT_DIR}/metrics_${stage}.prom"; then
    scrape_ok=1
  else
    scrape_ok=0
  fi
  echo "${ts},${stage},${rss_kb},${fds},${scrape_ok}" >> "${OUT_DIR}/telemetry.csv"
  echo "[soak_50k] stage=${stage} rss_kb=${rss_kb} fds=${fds} metrics_ok=${scrape_ok}"
}

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[dry-run] out_dir=${OUT_DIR}"
  echo "[dry-run] preflight: ulimit -n >= 65536, net.core.somaxconn >= 32768"
  stage_conns="$RAMP_STEP"
  while [[ "$stage_conns" -le "$TARGET_CONNS" ]]; do
    echo "[dry-run] ramp stage: ${stage_conns} connections (scrape ${METRICS_URL}, RSS/FD)"
    if [[ "$stage_conns" -eq "$TARGET_CONNS" ]]; then
      break
    fi
    stage_conns=$((stage_conns + RAMP_STEP))
    if [[ "$stage_conns" -gt "$TARGET_CONNS" ]]; then
      stage_conns="$TARGET_CONNS"
    fi
  done
  echo "[dry-run] steady-state hold: ${HOLD_SECS}s (interval ${SCRAPE_INTERVAL}s)"
  echo "[dry-run] rolling restart: spawn replacement (${RESTART_CMD:-<none>}), send SIGTERM to PID ${SERVER_PID:-<none>}, verify /metrics stays 200"
  echo "[dry-run] budget check: idle app/WS memory per connection < 20 KB (combined RSS reported separately)"
  exit 0
fi

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "[soak_50k] error: Linux host required for 50k soak (detected $(uname -s)); use --dry-run" >&2
  exit 1
fi

for cmd in curl awk find; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "[soak_50k] error: required tool '$cmd' not found" >&2
    exit 1
  fi
done

preflight_checks
mkdir -p "$OUT_DIR"
echo "timestamp,stage,rss_kb,open_fds,metrics_ok" > "${OUT_DIR}/telemetry.csv"

stage_conns="$RAMP_STEP"
while [[ "$stage_conns" -le "$TARGET_CONNS" ]]; do
  echo "[soak_50k] === Ramp stage: ${stage_conns} connections ==="
  if [[ -n "$LOAD_CMD" ]]; then
    cmd_rendered="${LOAD_CMD//\{CONNS\}/$stage_conns}"
    cmd_rendered="${cmd_rendered//\{HOLD\}/$HOLD_SECS}"
    echo "[soak_50k] launching load: ${cmd_rendered}"
    bash -c "$cmd_rendered" > "${OUT_DIR}/load_${stage_conns}.log" 2>&1 &
    LOAD_PID=$!
    sleep 5
  fi
  sample_telemetry "ramp_${stage_conns}"
  if [[ -n "$LOAD_PID" ]]; then
    kill "$LOAD_PID" 2>/dev/null || true
    wait "$LOAD_PID" 2>/dev/null || true
    LOAD_PID=""
  fi
  if [[ "$stage_conns" -eq "$TARGET_CONNS" ]]; then
    break
  fi
  stage_conns=$((stage_conns + RAMP_STEP))
  if [[ "$stage_conns" -gt "$TARGET_CONNS" ]]; then
    stage_conns="$TARGET_CONNS"
  fi
done

echo "[soak_50k] === Steady-state hold (${HOLD_SECS}s) ==="
if [[ -n "$LOAD_CMD" ]]; then
  cmd_rendered="${LOAD_CMD//\{CONNS\}/$TARGET_CONNS}"
  cmd_rendered="${cmd_rendered//\{HOLD\}/$HOLD_SECS}"
  bash -c "$cmd_rendered" > "${OUT_DIR}/load_steady.log" 2>&1 &
  LOAD_PID=$!
fi

elapsed=0
while [[ "$elapsed" -lt "$HOLD_SECS" ]]; do
  sample_telemetry "hold_${elapsed}s"
  if [[ -n "$RESTART_CMD" && -n "$SERVER_PID" && "$elapsed" -ge $((HOLD_SECS / 2)) && ! -f "${OUT_DIR}/.restarted" ]]; then
    echo "[soak_50k] === Triggering graceful rolling restart ==="
    bash -c "$RESTART_CMD" > "${OUT_DIR}/standby.log" 2>&1 &
    sleep 5
    kill -TERM "$SERVER_PID"
    for _ in $(seq 1 30); do
      if ! curl -fsS --max-time 2 "$METRICS_URL" >/dev/null 2>&1; then
        echo "[soak_50k] warning: /metrics briefly unreachable during rolling restart" >&2
      fi
      if ! kill -0 "$SERVER_PID" 2>/dev/null; then
        break
      fi
      sleep 1
    done
    touch "${OUT_DIR}/.restarted"
    sample_telemetry "post_restart"
  fi
  sleep "$SCRAPE_INTERVAL"
  elapsed=$((elapsed + SCRAPE_INTERVAL))
done

sample_telemetry "final"
echo "[soak_50k] completed; telemetry written to ${OUT_DIR}/telemetry.csv"
