#!/usr/bin/env bash
set -euo pipefail

echo "=== SOCMind AI 5.0 Preflight ==="
echo "Git branch: $(git rev-parse --abbrev-ref HEAD)"
echo "Git commit: $(git rev-parse --short HEAD)"
echo "CPU cores: $(nproc)"
free -h | head -n 2
df -h / | tail -n 1
command -v docker >/dev/null || { echo "ERROR: docker not found"; exit 1; }
docker compose version
if [[ -f ".env" ]]; then
  echo ".env present (contents NOT printed)"
else
  echo "WARN: .env not present in $(pwd)"
fi
echo "Preflight OK"
