# Deployment & Backups

Stentor supports two deployment shapes from a single codebase:

- **Solo (default):** Single `stentor` binary with SQLite WAL (periodic passive checkpointing), local content-addressed disk blobs, embedded STUN/TURN, and embedded SFU.
- **Scale-out:** Stateless gateway/API nodes backed by PostgreSQL (`--features postgres`), `LISTEN/NOTIFY` event bus, self-hosted S3-protocol blob store (Garage, SeaweedFS, MinIO, Ceph), and dedicated TURN/SFU capacity.

## Operational Runbooks

- **Docker, Compose, Systemd, Helm v3, Grafana & Alerts:** [docs/ops/deployment.md](../../ops/deployment.md)
- **PostgreSQL, S3-Compatible Blobs & Encrypted Backup/Restore CLI:** [docs/ops/postgres-s3-backup.md](../../ops/postgres-s3-backup.md)

## Quick Backup & Restore Reference

```sh
export STENTOR_BACKUP_PASSPHRASE="<strong-random-passphrase>"
stentor backup --output data/backups/stentor.stbk
stentor backup-verify --input data/backups/stentor.stbk
stentor restore --input data/backups/stentor.stbk --db-path data/restored.db --blob-dir data/restored-blobs
```

> Remember: standard HTTP reverse proxies do not forward raw TURNS traffic. Keep `turns_mode = "port_5349"` (default), bind `:443` on a dedicated IP, or place an L4 SNI/ALPN multiplexer in front — see [ADR-0016](../../adr/0016-call-signaling-glare-and-turns-topology.md).
