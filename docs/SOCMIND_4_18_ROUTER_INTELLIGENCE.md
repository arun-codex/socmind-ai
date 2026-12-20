# SOCMind AI 4.18 — Advanced Live Router Intelligence

**Branch:** `feature/router-intelligence-4-18` (branched from `feature/wifi-monitoring-4-17` @ `5247fa8`)  
**Worktree:** `/mnt/Projects/SOCMind-Ai-4-12`  
**Preview URL:** `http://127.0.0.1:13100/infrastructure/networks` (API: `http://127.0.0.1:18100`)

## Architecture & Security Design

- **Zero DB Migration:** Reuses existing `InfraAsset`, `InfraCollector`, `InfraMetric`, `NetworkDevice`, and `InfraIncident` tables.
- **Router Backend APIs** (`apps/service/socmind_service/routes_router.py`, registered in `main.py`):
  - `POST /api/v1/infra/ingest/router` — Scoped collector token (`X-Collector-Token`) + cross-asset `403` enforcement, counter-reset-safe delta throughput calculation (`compute_rate_kbps`), dual-stack IPv4+IPv6 MAC deduplication, conservative deterministic detection (`router_reboot`, `router_wan_down`, `router_high_cpu`, `router_high_memory`, `router_cellular_degraded`, informational `new_device_{mac}`, and `router_sec_*`), SSE publish (`router_ingested`).
  - `GET /api/v1/infra/router/status` — Returns `configured`, `authenticated`, `stale`, `last_seen_at`, `router_info`, and disclaimer.
  - `GET /api/v1/infra/router/capabilities` — Reports verified capability flags only.
  - `GET /api/v1/infra/router/metrics` — Time-series `router_*` metrics strictly separate from laptop `wlan0` metrics.
  - `GET /api/v1/infra/router/devices` — Authenticated router-reported devices (`source == "router_authenticated"`).
  - `GET /api/v1/infra/router/events` — Operational and security router incidents.
  - All `GET` endpoints enforce `403` for `viewer` role in `live` mode.
- **Read-Only Collector** (`collector/router_collector.py`):
  - Strict TLS verification (no silent `verify=False`; accepts owner CA bundle via `SOCMIND_ROUTER_CA_BUNDLE`).
  - Environment-only configuration (`SOCMIND_API_URL`, `SOCMIND_COLLECTOR_TOKEN`, `SOCMIND_ROUTER_ASSET_ID`, `SOCMIND_ROUTER_URL`, `SOCMIND_POLL_INTERVAL_SECONDS`).
  - Session expiry / login-redirect detection (`RouterSessionExpiredError`), exponential backoff, bounded offline ring buffer (`deque(maxlen=200)`), graceful shutdown.
  - Never guesses credentials, bypasses login, modifies router settings, or logs passwords/cookies/tokens.
- **Frontend `/infrastructure/networks`:**
  - Added 7 tabs: `Overview`, `Connected Devices`, `Network Traffic`, `Wi-Fi Radios`, `Cellular / 5G`, `Router Health`, `Security Events`.
  - Honest banner: **`Router-wide telemetry awaiting authentication`** when no authenticated router session has pushed data; never fabricates WAN, CPU/RAM, radio, or 5G/cellular numbers.

## Real Router Reachability & External Dependency Status

- `https://192.168.1.1/cgi-bin/indexmain.cgi` returned HTTPS `200` (reachable on local LAN).
- **Unauthenticated / Owner Action Required:** Live authenticated scraping / SNMPv3 polling of Airtel AAP4221ZY was intentionally **NOT** performed without owner login and trusted TLS certificate/CA configuration.
- **5 real authenticated router collection cycles:** Pending owner authentication directly on the router (simulated/fixture end-to-end ingestion verified in `tests/test_router_418.py`).

## Verification Results

- **Backend pytest:** **47 / 47 passed** (`45` prior regression + `2` new tests in `tests/test_router_418.py`: counter reset/delta rates, cross-asset `403`, dual-stack MAC dedup, reboot detection, security event ingestion, viewer live-mode `403`).
- **Frontend:** `npx tsc --noEmit` (`0` errors) and clean `npm run build` (`38` static + `1` dynamic route; `/infrastructure/networks` = `10.2 kB`).
- **Playwright:** `tabs: 7`, `awaitingAuthBanner: true`, `ssidGolu: true`, `cellularTabOk: true`, `1440`/`768`/`390` `0px` overflow, `consoleErrors: []`, `pageErrors: []`.
- **Screenshot inspected:** `scratch/lab412/shots/router-418-1440.png` (showing live `SSID: Golu (wlan0)`, `Badroom Display` custom label, `Gateway Router (Golu)`, 7 tabs, and awaiting-auth notice).

## Installation & Rollback

- **Install collector (after owner authenticates & trusts router CA):**
  ```bash
  export SOCMIND_API_URL=http://127.0.0.1:18100
  export SOCMIND_ROUTER_ASSET_ID=<router-asset-uuid>
  export SOCMIND_COLLECTOR_TOKEN=<one-time-scoped-token>
  export SOCMIND_ROUTER_CA_BUNDLE=/path/to/trusted-router-ca.pem
  python3 collector/router_collector.py
  ```
- **Rollback:** Stop `router_collector.py` and revert to `5247fa8` (zero DB migrations were added).
