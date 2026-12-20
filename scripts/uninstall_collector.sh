#!/usr/bin/env bash
set -euo pipefail

echo "Stopping and removing SOCMind AI collector systemd unit (preserves env file)..."
sudo systemctl disable --now socmind-collector.service 2>/dev/null || true
sudo rm -f /etc/systemd/system/socmind-collector.service
sudo systemctl daemon-reload
echo "Uninstall complete."
