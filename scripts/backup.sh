#!/usr/bin/env bash
set -euo pipefail

BACKUP_DIR="${BACKUP_DIR:-/var/backups/socmind-ai}"
COMPOSE_FILES="${COMPOSE_FILES:--f docker-compose.yml -f compose.azure.yml}"
PG_USER="${POSTGRES_USER:-postgres}"
PG_DB="${POSTGRES_DB:-socmind}"
read -r -a COMPOSE_ARR <<< "$COMPOSE_FILES"

mkdir -p "$BACKUP_DIR"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="$BACKUP_DIR/socmind_${TS}.sql"
echo "Creating PostgreSQL 16 backup inside db container -> $OUT"
docker compose "${COMPOSE_ARR[@]}" exec -T db pg_dump -U "$PG_USER" "$PG_DB" > "$OUT"
chmod 600 "$OUT"
[[ -s "$OUT" ]] || { echo "ERROR: backup file is empty: $OUT"; exit 1; }
echo "Backup saved: $OUT ($(wc -c < "$OUT") bytes)"
