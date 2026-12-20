#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${BASE_URL:-http://127.0.0.1:18100}"
echo "Checking API health at ${BASE_URL}/api/v1/health..."
curl -fsS "${BASE_URL}/api/v1/health" | python3 -c '
import json, sys
d = json.load(sys.stdin)
assert d.get("status") == "ok", d
assert d.get("db_ready") is True, d
print("HEALTH OK:", "db_ready=", d["db_ready"], "ai_enabled=", d.get("copilot", {}).get("ai_enabled"))
'
