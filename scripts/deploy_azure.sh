#!/usr/bin/env bash
set -euo pipefail

# Safe production deployment wrapper (NOT executed automatically).
# Requires explicit owner execution on Azure VM /opt/socmind-ai.
APP_DIR="${APP_DIR:-/opt/socmind-ai}"
COMPOSE_FILES="${COMPOSE_FILES:--f docker-compose.yml -f compose.azure.yml}"

cd "$APP_DIR"
./scripts/preflight.sh
./scripts/backup.sh
echo "Running database migrations..."
docker compose $COMPOSE_FILES run --rm migrate
echo "Starting services (single worker for 2 vCPU / 4 GB RAM)..."
docker compose $COMPOSE_FILES up -d --build --scale worker=1
./scripts/healthcheck.sh
echo "Deployment complete."
