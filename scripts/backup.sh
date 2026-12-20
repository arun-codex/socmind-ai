#!/usr/bin/env bash
set -euo pipefail

BACKUP_DIR="${BACKUP_DIR:-/var/backups/socmind-ai}"
COMPOSE_FILES="${COMPOSE_FILES:--f docker-compose.yml -f compose.azure.yml}"
mkdir -p "$BACKUP_DIR"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="$BACKUP_DIR/socmind_${TS}.sql"
echo "Creating PostgreSQL 16 backup inside db container -> $OUT"
docker compose $COMPOSE_FILES exec -T db pg_dump -U postgres socmind > "$OUT"
chmod 600 "$OUT"
echo "Backup saved: $OUT ($(wc -c < "$OUT") bytes)"
