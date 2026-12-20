# SOCMind AI 5.0 — Azure Deployment Guide (NOT EXECUTED)

> **Boundary:** Do **not** execute until the owner explicitly approves the release.

## Target VM
- Host: `socmind-server` (`52.184.97.227`, `https://52.184.97.227.sslip.io`)
- Capacity: 2 vCPUs, 3.8 GiB RAM, Ubuntu 24.04 LTS
- Directory: `/opt/socmind-ai`

## Deployment Steps (Owner-Operated)
```bash
cd /opt/socmind-ai
git fetch origin
git checkout <APPROVED_RELEASE_COMMIT>
./scripts/deploy_azure.sh
```
`deploy_azure.sh` automatically runs:
1. `./scripts/preflight.sh` (CPU, RAM, disk, Docker, Compose, `.env` presence without printing secrets)
2. `./scripts/backup.sh` (containerized PostgreSQL 16 `pg_dump` with `chmod 600`)
3. `docker compose -f docker-compose.yml -f compose.azure.yml run --rm migrate` (expects `0008_fix_users_role_check`)
4. `docker compose -f docker-compose.yml -f compose.azure.yml up -d --build --scale worker=1`
5. `./scripts/healthcheck.sh` (`db_ready: true`, `ai_enabled: false`)
