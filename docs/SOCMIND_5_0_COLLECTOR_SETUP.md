# SOCMind AI 5.0 — Unified Edge Collector Setup

## Environment File (`/etc/socmind-collector.env`, `chmod 600`)
Never pass collector tokens on the command line or store them in Git.
```env
SOCMIND_API_URL=https://52.184.97.227.sslip.io
SOCMIND_ROUTER_ASSET_ID=<asset-uuid>
SOCMIND_COLLECTOR_TOKEN=<one-time-scoped-token>
SOCMIND_WIFI_INTERFACE=wlan0
SOCMIND_SYSLOG_BIND=0.0.0.0
SOCMIND_SYSLOG_PORT=5514
SOCMIND_ROUTER_ALLOWED_IPS=192.168.1.1
SOCMIND_POLL_INTERVAL_SECONDS=30
```

## Airtel AAP4221ZY Remote Syslog (Optional)
1. Open router **Maintenance → Log Setting**.
2. Set **Syslog Logging:** Active, **Mode:** Local File and Remote.
3. Set **Syslog Server IP:** local Kali/collector IP (e.g. `192.168.1.8`), **Port:** `5514` (UDP).
4. Start locally: `python3 collector/router_syslog.py`.

## Commands
- Status check: `python3 collector/edge_collector.py --status`
- Install systemd unit: `./scripts/install_collector.sh`
- Uninstall systemd unit: `./scripts/uninstall_collector.sh`
