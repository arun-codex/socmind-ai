# SOCMind AI 4.13 — Azure Deployment Plan (NOT EXECUTED)

> **Status:** Planning document only. Do **not** execute without explicit owner approval.

## Target Environment

- Host: `socmind-server` (Ubuntu 24.04 LTS, 2 vCPUs, 3.8 GiB RAM)
- Directory: `/opt/socmind-ai`
- Public URL: `https://52.184.97.227.sslip.io`
- Stack: Docker Compose (`docker-compose.yml` + `compose.azure.yml`) with PostgreSQL 16, FastAPI API, 1 detection worker, Next.js web, Caddy HTTPS gateway.

## Pre-Deployment Steps

1. Record currently deployed commit hash and inspect `docker compose ps`.
2. Back up PostgreSQL 16 inside the container:
   ```bash
   sudo docker compose -f docker-compose.yml -f compose.azure.yml exec -T db \
     pg_dump -U postgres socmind > /tmp/socmind_pre_413.sql
   ```
3. Back up `/opt/socmind-ai/.env` privately (`chmod 600`, never commit or print).
4. Verify `GEMINI_ENABLED=false` and `AI_ALLOW_EXTERNAL_DATA=false` in `.env`.

## Deployment Steps (Upon Approval)

1. Pull approved release commit (do not merge into `main` until owner review completes).
2. Run migrations:
   ```bash
   sudo docker compose -f docker-compose.yml -f compose.azure.yml run --rm migrate
   ```
   Expected head: `0008_fix_users_role_check`.
3. Rebuild and restart services keeping `--scale worker=1` to fit 2 vCPU / 3.8 GiB RAM:
   ```bash
   sudo docker compose -f docker-compose.yml -f compose.azure.yml up -d --build --scale worker=1
   ```
4. Verify health:
   - `GET https://52.184.97.227.sslip.io/api/v1/health` → HTTP 200, `db_ready: true`, `copilot.ai_enabled: false`.
   - `GET https://52.184.97.227.sslip.io/` → HTTP 200.
   - Verify `/threat-map`, `/infrastructure/command-center` (`Live stream: connected`), login, and existing users/alerts/events.
