#!/usr/bin/env bash
set -euo pipefail

DUMP_FILE="${1:?Usage: ./scripts/restore.sh <path-to-sql-dump>}"
COMPOSE_FILES="${COMPOSE_FILES:--f docker-compose.yml -f compose.azure.yml}"
PG_USER="${POSTGRES_USER:-postgres}"
PG_DB="${POSTGRES_DB:-socmind}"
read -r -a COMPOSE_ARR <<< "$COMPOSE_FILES"

[[ -f "$DUMP_FILE" && -s "$DUMP_FILE" ]] || { echo "ERROR: dump file missing or empty: $DUMP_FILE"; exit 1; }
echo "Restoring $DUMP_FILE into db container ($PG_DB)..."
cat "$DUMP_FILE" | docker compose "${COMPOSE_ARR[@]}" exec -T db psql -v ON_ERROR_STOP=1 -U "$PG_USER" -d "$PG_DB"
echo "Restore complete."
