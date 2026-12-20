# SOCMind AI 4.16 — Live Integration Setup Guide

All integrations use least-privilege authentication and keep `LIVE` and `DEMO` modes strictly isolated. Never paste tokens or API keys into chat, Git, or browser code.

## 1. Websites
1. Switch the header pill to **Live**.
2. Go to **Infrastructure → Websites** (`/infrastructure/websites`).
3. Enter display name and HTTPS URL (e.g. `https://www.arunx.xyz/`).
4. Click **Add Website**, then **Check Now**. SSRF protection blocks private/loopback/link-local targets and enforces TLS verification (`follow_redirects=False`).

## 2. Azure VM (`socmind-server`) — Future Approved Enrollment
1. On `LIVE` mode, register asset type `vm` named `socmind-server` via **Integrations** (`/infrastructure/integrations`).
2. Create a scoped collector (`collector_type: "vm"`) and store its one-time token privately (`chmod 600`).
3. Deploy `collector/socmind_collector.py` via systemd using the token in an environment file (never in CLI flags).

## 3. Local Docker Host
- Never mount `/var/run/docker.sock` inside the public API or web containers.
- Use a restricted host-side collector with a `collector_type: "docker"` token posting snapshots to `POST /api/v1/infra/ingest/docker`.

## 4. Wi-Fi & Local Network (Authorized Neighbor Observations)
- Register asset type `router` and create a `collector_type: "network"` token.
- Run `collector/network_collector.py` to POST `ip neigh` observations to `POST /api/v1/infra/ingest/network`.
- Dual-stack IPv4+IPv6 entries sharing the same MAC are deduplicated automatically.

## 5. Endpoints (Linux & Windows)
- Linux: `collector/socmind_collector.py` with `linux_auth_events.py` (`(dev, inode, offset)` rotation checkpointing).
- Windows: `collector/windows_collector.py` with opt-in `SOCMIND_WINDOWS_SECURITY_EVENTS=true` for Event IDs `4624`/`4625`.

## 6. GitHub (Optional Read-Only)
- Create a fine-grained read-only token and configure backend webhook HMAC secret privately in `.env`.

## 7. Local GeoIP (Optional Live Threat Map Coordinates)
- Mount a licensed `GeoLite2-City.mmdb` read-only and set `GEOIP_DB_PATH` in `.env`, then restart `api`.
