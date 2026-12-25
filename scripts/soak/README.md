# Stentor Phase 12 — Linux Chaos & Soak Runbook

This directory contains runnable Linux scripts for the Phase 12 hardening items
that require kernel/OS features unavailable on Windows development hosts (`tc netem`,
high `ulimit -n` sockets, `sysctl` TCP tuning, and a live PostgreSQL server).

## Windows Host Limitations

On a Windows host:
- `tc netem` (Linux `iproute2` / `CAP_NET_ADMIN`) does not exist.
- Linux `/proc/<pid>/status`, `/proc/<pid>/fd`, and `sysctl` tuning parameters do not exist.
- A live PostgreSQL server is not assumed to be running locally.

All scripts support `--dry-run` for syntax/plan inspection on Windows (via Git Bash)
or Linux without root privileges. Deterministic malformed-input regression tests
run natively on Windows via:

```powershell
$env:RUSTUP_TOOLCHAIN="1.100.1-x86_64-pc-windows-gnu"
cargo test -p stentor-testkit --test fuzz_corpus_phase12
```

## `plan.md` §12 Target Thresholds

| Area | Target Threshold |
| --- | --- |
| Gateway capacity | `>= 50,000` concurrent connections on 8 vCPU / 16 GB Linux (`ulimit -n`, tuned TCP `rmem`/`wmem`) |
| Idle memory | `< 20 KB` app/WS memory per connection (report `rustls` TLS buffers and combined RSS separately) |
| 1:1 message latency | p99 send → delivery `< 200 ms` in-region at `1k msg/s` per node |
| Group fan-out | 1,024-member group reaches online members p95 `< 1 s` |
| Group calls (SFU) | `last-N = 9`, VP8/Opus simulcast 180p/360p/720p, 25 participants within CPU budget |
| Rolling restart | Zero-downtime SIGTERM handoff (`/metrics` remains reachable) |
| PG event bus | `0` dropped `LISTEN/NOTIFY` events under burst stress |

## Linux Execution Commands

### 1. Network Chaos (`tc_netem_chaos.sh`)

```bash
# Dry-run check (no root required)
./scripts/soak/tc_netem_chaos.sh --iface lo --profile loss --duration 60 --dry-run

# Live fault injection (always restores qdisc on EXIT/SIGINT/SIGTERM)
sudo ./scripts/soak/tc_netem_chaos.sh --iface eth0 --profile loss --duration 60
sudo ./scripts/soak/tc_netem_chaos.sh --iface eth0 --profile delay --duration 60
sudo ./scripts/soak/tc_netem_chaos.sh --iface eth0 --profile reorder --duration 30
sudo ./scripts/soak/tc_netem_chaos.sh --iface eth0 --profile corrupt --duration 30
sudo ./scripts/soak/tc_netem_chaos.sh --iface eth0 --profile partition --duration 15
```

### 2. 50k-Connection Rolling-Restart Soak (`soak_50k_rolling_restart.sh`)

Tune kernel parameters first on the Linux soak host:

```bash
ulimit -n 131072
sudo sysctl -w net.core.somaxconn=65535
sudo sysctl -w net.ipv4.ip_local_port_range="1024 65535"
sudo sysctl -w net.core.rmem_max=16777216
sudo sysctl -w net.core.wmem_max=16777216
```

Run the staged ramp, `/metrics` scraper, RSS/FD logger, and graceful SIGTERM restart:

```bash
./scripts/soak/soak_50k_rolling_restart.sh \
  --metrics-url http://127.0.0.1:8080/metrics \
  --server-pid "$(pgrep -xo stentor)" \
  --load-cmd "<your-ws-load-gen> --conns {CONNS} --hold-secs {HOLD}" \
  --restart-cmd "stentor serve --config /etc/stentor/standby.toml" \
  --target-conns 50000 \
  --ramp-step 10000 \
  --hold-secs 300
```

### 3. Two-Node PostgreSQL `LISTEN/NOTIFY` Stress (`pg_listen_notify_stress.sh`)

```bash
export STENTOR_TEST_POSTGRES_URL="postgres://stentor:secret@127.0.0.1:5432/stentor_test"
./scripts/soak/pg_listen_notify_stress.sh --messages 5000 --channel stentor_wake_stress --conformance
```
