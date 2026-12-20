#!/usr/bin/env bash
set -euo pipefail

# Safe production deployment wrapper (NOT executed automatically).
# Requires explicit owner execution on Azure VM /opt/socmind-ai.
APP_DIR="${APP_DIR:-/opt/socmind-ai}"
BACKUP_DIR="${BACKUP_DIR:-/var/backups/socmind-ai}"
COMPOSE_FILES="${COMPOSE_FILES:--f docker-compose.yml -f compose.azure.yml}"
read -r -a COMPOSE_ARR <<< "$COMPOSE_FILES"

cd "$APP_DIR"
[[ -f ".env" ]] || { echo "ERROR: .env missing in $APP_DIR"; exit 1; }
[[ -f "compose.azure.yml" ]] || { echo "ERROR: compose.azure.yml missing in $APP_DIR"; exit 1; }

./scripts/preflight.sh
mkdir -p "$BACKUP_DIR"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
cp -p .env "$BACKUP_DIR/env_${TS}.bak"
chmod 600 "$BACKUP_DIR/env_${TS}.bak"
echo "Backed up .env privately to $BACKUP_DIR/env_${TS}.bak"

./scripts/backup.sh
echo "Validating Compose config (quiet, no secrets printed)..."
docker compose "${COMPOSE_ARR[@]}" config --quiet

echo "Running database migrations..."
docker compose "${COMPOSE_ARR[@]}" run --rm migrate
echo "Starting services (single worker for 2 vCPU / 4 GB RAM)..."
docker compose "${COMPOSE_ARR[@]}" up -d --build --scale worker=1
./scripts/healthcheck.sh
echo "Deployment complete."
