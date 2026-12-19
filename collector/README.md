# SOCMind AI 4.0 Collector

Lightweight, zero-dependency Python collector for **Cloud Server (Azure VM)** and **local Docker** telemetry.

- Uses only Python 3.10+ standard library (`/proc`, `os.statvfs`, and optional local `/var/run/docker.sock` Unix socket HTTP).
- Never exposes the Docker socket to the public API or frontend.
- Authenticates with a per-collector `smc_...` token via `X-Collector-Token`.
- Buffers up to 500 failed payloads locally and retries with exponential backoff.

## Environment File (`/etc/socmind-collector/collector.env`, `chmod 600`)

```env
SOCMIND_API_URL=https://52.184.97.227.sslip.io
SOCMIND_COLLECTOR_TOKEN=<one-time-token-from-integrations-page>
SOCMIND_ASSET_ID=<asset-uuid-from-integrations-page>
SOCMIND_INTERVAL_SECONDS=60
SOCMIND_ENABLE_DOCKER=false
SOCMIND_DOCKER_SOCKET=/var/run/docker.sock
SOCMIND_BUFFER_PATH=/var/lib/socmind-collector/buffer.jsonl
```

## One-Shot Smoke Test

```bash
set -a && source /etc/socmind-collector/collector.env && set +a
python3 /opt/socmind-collector/socmind_collector.py --once
```
