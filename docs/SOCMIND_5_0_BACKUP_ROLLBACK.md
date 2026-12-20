# SOCMind AI 5.0 — Backup & Rollback Runbook

## Backup (PostgreSQL 16 Containerized)
```bash
./scripts/backup.sh
```
Writes `/var/backups/socmind-ai/socmind_<UTC>.sql` with `chmod 600` using `docker compose exec -T db pg_dump`.

## Restore
```bash
./scripts/restore.sh /var/backups/socmind-ai/socmind_<UTC>.sql
```

## Application Rollback (Preserves All Volumes)
```bash
./scripts/rollback.sh <PREVIOUS_COMMIT_SHA>
```
Checks out the previous commit, rebuilds and restarts with `--scale worker=1`, and runs `./scripts/healthcheck.sh`. Never runs `docker volume prune`.
