#!/usr/bin/env bash
set -euo pipefail

ENV_FILE="/etc/socmind-collector.env"
SERVICE_FILE="/etc/systemd/system/socmind-collector.service"
echo "Installing SOCMind AI collector systemd unit (no secrets passed on CLI)..."
[[ -f "$ENV_FILE" ]] || { echo "ERROR: create $ENV_FILE (chmod 600) first."; exit 1; }
sudo chmod 600 "$ENV_FILE"
sudo cp collector/socmind-collector.service "$SERVICE_FILE"
sudo systemctl daemon-reload
sudo systemctl enable --now socmind-collector.service
sudo systemctl status --no-pager socmind-collector.service | head -n 10
