#!/usr/bin/env bash
# Stentor Phase 12 — Linux tc netem network chaos harness.
#
# Applies transient fault-injection profiles to a network interface for WebRTC
# (direct, TURN-forced, SFU) and gateway soak testing, always removing the qdisc
# on EXIT (including Ctrl-C / SIGTERM).
#
# Usage:
#   sudo ./scripts/soak/tc_netem_chaos.sh --iface lo --profile loss --duration 60
#   ./scripts/soak/tc_netem_chaos.sh --iface eth0 --profile delay --duration 30 --dry-run
#
# Profiles:
#   loss       5% packet loss with 25% Gilbert-Elliott correlation
#   delay      120ms base delay, +/- 40ms normal jitter
#   jitter     60ms base delay, +/- 50ms uniform jitter
#   reorder    10ms delay, 25% reordered with 50% correlation
#   corrupt    2% bit corruption
#   partition  100% drop (full network partition simulation)

set -euo pipefail

IFACE=""
PROFILE=""
DURATION=30
DRY_RUN=0
RULE_APPLIED=0

usage() {
  cat <<'EOF'
Usage: tc_netem_chaos.sh --iface <ifname> --profile <name> [--duration <secs>] [--dry-run]

Profiles:
  loss       5% packet loss (25% correlation)
  delay      120ms delay +/- 40ms jitter (normal distribution)
  jitter     60ms delay +/- 50ms jitter (uniform distribution)
  reorder    10ms delay, 25% packet reorder (50% correlation)
  corrupt    2% packet corruption
  partition  100% packet loss (simulated partition)
EOF
}

cleanup() {
  if [[ "$RULE_APPLIED" -eq 1 && "$DRY_RUN" -eq 0 ]]; then
    echo "[tc_netem_chaos] cleaning up qdisc on ${IFACE}..." >&2
    tc qdisc del dev "$IFACE" root 2>/dev/null || true
    RULE_APPLIED=0
  fi
}

trap cleanup EXIT INT TERM

while [[ $# -gt 0 ]]; do
  case "$1" in
    --iface)
      IFACE="${2:-}"
      shift 2
      ;;
    --profile)
      PROFILE="${2:-}"
      shift 2
      ;;
    --duration)
      DURATION="${2:-}"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[tc_netem_chaos] unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "$IFACE" || -z "$PROFILE" ]]; then
  echo "[tc_netem_chaos] error: --iface and --profile are required" >&2
  usage >&2
  exit 2
fi

if ! [[ "$DURATION" =~ ^[0-9]+$ ]] || [[ "$DURATION" -lt 1 ]]; then
  echo "[tc_netem_chaos] error: --duration must be a positive integer" >&2
  exit 2
fi

case "$PROFILE" in
  loss)
    NETEM_ARGS="loss 5% 25%"
    ;;
  delay)
    NETEM_ARGS="delay 120ms 40ms distribution normal"
    ;;
  jitter)
    NETEM_ARGS="delay 60ms 50ms"
    ;;
  reorder)
    NETEM_ARGS="delay 10ms reorder 25% 50%"
    ;;
  corrupt)
    NETEM_ARGS="corrupt 2%"
    ;;
  partition)
    NETEM_ARGS="loss 100%"
    ;;
  *)
    echo "[tc_netem_chaos] error: unknown profile '$PROFILE'" >&2
    usage >&2
    exit 2
    ;;
esac

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[dry-run] tc qdisc replace dev ${IFACE} root netem ${NETEM_ARGS}"
  echo "[dry-run] sleep ${DURATION}"
  echo "[dry-run] tc qdisc del dev ${IFACE} root"
  exit 0
fi

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "[tc_netem_chaos] error: Linux host required (detected $(uname -s)); use --dry-run to validate syntax" >&2
  exit 1
fi

if ! command -v tc >/dev/null 2>&1; then
  echo "[tc_netem_chaos] error: 'tc' (iproute2) not found in PATH" >&2
  exit 1
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "[tc_netem_chaos] error: must run as root (or with CAP_NET_ADMIN)" >&2
  exit 1
fi

if ! ip link show "$IFACE" >/dev/null 2>&1; then
  echo "[tc_netem_chaos] error: interface '$IFACE' not found" >&2
  exit 1
fi

echo "[tc_netem_chaos] applying profile '${PROFILE}' (${NETEM_ARGS}) on ${IFACE} for ${DURATION}s"
# shellcheck disable=SC2086
tc qdisc replace dev "$IFACE" root netem $NETEM_ARGS
RULE_APPLIED=1
tc qdisc show dev "$IFACE"

sleep "$DURATION"
echo "[tc_netem_chaos] duration elapsed; exiting and restoring ${IFACE}"
