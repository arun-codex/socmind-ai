# SOCMind AI 5.2 — Production Deployment Plan (NOT EXECUTED)

> **Status:** Plan only — do **not** merge into `main` or execute on Azure without explicit owner approval.

## What Is Preserved
- Existing PostgreSQL 16 data (`users`, `alerts`, `events`, `infra_assets`, `infra_collectors`, `infra_metrics`, `website_checks`, `docker_container_snapshots`, `network_devices`).
- Existing `/opt/socmind-ai/.env` and `/etc/socmind-collectors/provision.json`.
- Existing 2-minute Azure VM/Docker cron (`/etc/cron.d/socmind-azure-push`), 5-minute Website cron (`/etc/cron.d/socmind-website-probe`), and local Kali/`wlan0` cron (`edge_push.py`).
- Existing Caddy HTTPS certificates and volumes.
- Zero new Alembic migrations required (remains at `0008_fix_users_role_check`).

## Owner-Operated Deployment Steps (Upon Approval)
```bash
cd /opt/socmind-ai
# 1. Back up DB & .env privately
sudo ./scripts/backup.sh
sudo cp -p .env "/var/backups/socmind-ai/env_pre52_$(date -u +%Y%m%dT%H%M%SZ).bak"

# 2. Fetch and checkout approved Phase 5.2 commit
git fetch origin feature/socmind-5-2-network-intelligence
git checkout <APPROVED_COMMIT_SHA>

# 3. Validate Compose quietly (no secrets printed) and rebuild
sudo docker compose -f docker-compose.yml -f compose.azure.yml config --quiet
sudo docker compose -f docker-compose.yml -f compose.azure.yml build migrate api worker web
sudo docker compose -f docker-compose.yml -f compose.azure.yml up -d --force-recreate --scale worker=1 api worker web

# 4. Verify health & data preservation
curl -fsS https://52.184.97.227.sslip.io/api/v1/health
```

## Rollback (Preserves All Data Volumes)
```bash
cd /opt/socmind-ai
git checkout 8ac0832
sudo docker compose -f docker-compose.yml -f compose.azure.yml build migrate api worker web
sudo docker compose -f docker-compose.yml -f compose.azure.yml up -d --force-recreate --scale worker=1 api worker web
```

## Remaining External Owner Dependencies
- Authenticated Airtel AAP4221ZY polling (5 cycles): requires interactive owner login on `https://192.168.1.1/cgi-bin/indexmain.cgi` and trusted local CA bundle (`SOCMIND_ROUTER_CA_BUNDLE`).
- Public UDP `5514` stays disabled by default; prefer HTTPS Edge Relay or WireGuard/VPN transport.
