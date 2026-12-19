# SOCMind AI 4.0 — Azure Deployment & Rollback Plan (`socmind-server`)

> **Status**: Preparation only. Do NOT run against production without explicit approval.
> Target VM: `socmind-server` (`52.184.97.227`, Ubuntu 24.04 LTS, 2 vCPUs, 3.8 GiB RAM, `/opt/socmind-ai`).
> Branch: `feature/live-infrastructure-v4` (never merge into `main` before review).

## 1. Pre-Deployment Backup (Preserves DB & Caddy Volumes)

```bash
cd /opt/socmind-ai
BACKUP_DIR="/opt/socmind-ai-backups/$(date -u +%Y%m%dT%H%M%SZ)"
sudo mkdir -p "$BACKUP_DIR" && sudo chmod 700 "$BACKUP_DIR"
git rev-parse HEAD | sudo tee "$BACKUP_DIR/previous_commit.txt"
sudo cp -a .env "$BACKUP_DIR/.env.bak" && sudo chmod 600 "$BACKUP_DIR/.env.bak"
sudo docker exec socmind-ai-db-1 pg_dump -U socmind_owner -d socmind -Fc \
  | sudo tee "$BACKUP_DIR/socmind_pre_v4.dump" >/dev/null
sudo chmod 600 "$BACKUP_DIR/socmind_pre_v4.dump"
```

## 2. Pull Review Branch & Run Migrations (`0006` + `0007`)

```bash
cd /opt/socmind-ai
git fetch origin feature/live-infrastructure-v4
git checkout feature/live-infrastructure-v4
git pull origin feature/live-infrastructure-v4

# Keep Gemini isolated to verified_demo_only and AI_ALLOW_EXTERNAL_DATA=false
sudo sed -i '/^AI_ALLOW_EXTERNAL_DATA=/d' .env
printf 'AI_ALLOW_EXTERNAL_DATA=false\n' | sudo tee -a .env >/dev/null
sudo chmod 600 .env

# Build and migrate (1 worker to stay well within 2 vCPU / 3.8 GiB RAM)
sudo docker compose -f docker-compose.yml -f compose.azure.yml up -d --build --scale worker=1
sudo docker exec socmind-ai-db-1 psql -U socmind_owner -d socmind -c "SELECT version_num FROM alembic_version;"
```

## 3. Collector Systemd Installation (Least Privilege)

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin socmind-collector || true
sudo mkdir -p /opt/socmind-collector /etc/socmind-collector /var/lib/socmind-collector
sudo cp /opt/socmind-ai/collector/*.py /opt/socmind-collector/
sudo chown -R socmind-collector:socmind-collector /var/lib/socmind-collector

# Populate token privately (never paste into chat or shell history)
read -rsp "Enter collector token: " CTOKEN && echo
sudo tee /etc/socmind-collector/collector.env >/dev/null <<EOF
SOCMIND_API_URL=https://52.184.97.227.sslip.io
SOCMIND_COLLECTOR_TOKEN=${CTOKEN}
SOCMIND_ASSET_ID=<asset-uuid-from-integrations-page>
SOCMIND_INTERVAL_SECONDS=60
SOCMIND_ENABLE_DOCKER=false
SOCMIND_BUFFER_PATH=/var/lib/socmind-collector/buffer.jsonl
EOF
unset CTOKEN
sudo chmod 600 /etc/socmind-collector/collector.env
sudo cp /opt/socmind-ai/collector/socmind-collector.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now socmind-collector
```

## 4. Verification & Health Checks

```bash
curl -fsS https://52.184.97.227.sslip.io/api/v1/health
curl -fsS https://52.184.97.227.sslip.io/api/v1/auth/config
sudo docker compose -f docker-compose.yml -f compose.azure.yml ps
sudo systemctl status socmind-collector --no-pager
```

## 5. Rollback Procedure (Preserves PostgreSQL & Caddy Volumes)

```bash
cd /opt/socmind-ai
PREV=$(sudo cat /opt/socmind-ai-backups/<TIMESTAMP>/previous_commit.txt)
sudo systemctl stop socmind-collector || true
sudo cp -a /opt/socmind-ai-backups/<TIMESTAMP>/.env.bak .env
git checkout "$PREV"
sudo docker compose -f docker-compose.yml -f compose.azure.yml up -d --build --scale worker=1
```

If schema downgrade is required, restore `/opt/socmind-ai-backups/<TIMESTAMP>/socmind_pre_v4.dump` into PostgreSQL via `pg_restore --clean --if-exists --no-owner --no-acl`.
