#!/usr/bin/env bash
set -euo pipefail

TARGET_COMMIT="${1:?Usage: ./scripts/rollback.sh <previous-commit-sha>}"
COMPOSE_FILES="${COMPOSE_FILES:--f docker-compose.yml -f compose.azure.yml}"
echo "Rolling back code to $TARGET_COMMIT (preserving PostgreSQL & Caddy volumes)..."
git checkout "$TARGET_COMMIT"
docker compose $COMPOSE_FILES up -d --build --scale worker=1
./scripts/healthcheck.sh
echo "Rollback complete."
