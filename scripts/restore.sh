#!/usr/bin/env bash
set -euo pipefail

DUMP_FILE="${1:?Usage: ./scripts/restore.sh <path-to-sql-dump>}"
COMPOSE_FILES="${COMPOSE_FILES:--f docker-compose.yml -f compose.azure.yml}"
[[ -f "$DUMP_FILE" ]] || { echo "ERROR: dump file not found: $DUMP_FILE"; exit 1; }
echo "Restoring $DUMP_FILE into db container..."
cat "$DUMP_FILE" | docker compose $COMPOSE_FILES exec -T db psql -U postgres -d socmind
echo "Restore complete."
