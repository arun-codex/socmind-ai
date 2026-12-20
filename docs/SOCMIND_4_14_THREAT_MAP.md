# SOCMind AI 4.14 — Advanced Real-Time Cyber Threat Map

**Branch:** `feature/threat-map-4-14` (branched from `feature/socmind-4-13` @ `962edb4`)  
**Worktree:** `/mnt/Projects/SOCMind-Ai-4-12`  
**Preview URL:** `http://127.0.0.1:13100/threat-map` (API: `http://127.0.0.1:18100`, isolated PG16: `127.0.0.1:55434` / `socmind_412`)

## Architecture

- **Mapping Engine:** MapLibre GL JS using locally hosted GeoJSON country boundaries (`/geo/world.json`) and local web worker (`/geo/maplibre-gl-worker.mjs`). Zero paid APIs or external map tile requests.
- **Bundle Footprint:** `/threat-map` route size `311 kB` (`429 kB` First Load JS; only `+6 kB` over Phase 4.13).
- **Backend APIs** (`apps/service/socmind_service/routes_phase3.py`):
  - `GET /api/v1/threat-map`: Authoritative SQL aggregates (`total_alerts`, `critical_threats`, `high_threats`, `unique_source_ips`, `monitored_assets`, `by_severity`), deterministic categories (`ssh_brute_force`, `password_spray`, `suspicious_auth`, `firewall_block`, `web_suspicious`, `detection_rule`), filters (`data_mode`, `severity`, `region`, `category`, `country`, `asset`, `source_ip`, `from`, `to`), `history` time buckets, `recent_critical`, `unlocated_feed`, `destination_assets`, `geoip_status`, and sanitized `facts` + rule-based `remediation`.
  - `GET /api/v1/geoip/{ip}`: Returns approximate location, `confidence` (`simulated` | `city` | `country` | `unavailable`), and explicit accuracy disclaimer.
- **Real-Time Updates:** Reuses authenticated SSE stream (`useInfraStream`) with `5s` polling fallback, duplicate-free feed merge, pause/resume toggle, and last-updated timestamp.

## Implemented Features

1. **6 Authoritative KPI Cards:** Total Observed Events, Critical Threats, High-Severity Threats, Unique Source IPs, Source Countries, Monitored Assets.
2. **Interactive Map Layers:** Clustering, heatmaps, severity-colored markers (`critical` red `#F43F5E`, `high` orange `#F97316`, `medium` amber `#F59E0B`, `low` blue `#3B82F6`, `informational` neutral `#64748B`), destination asset rings, trajectories only when both endpoints have valid/configured coordinates, country hover tooltips, reset view, fullscreen, and `prefers-reduced-motion` support.
3. **Filters & Playback:** Time range (`15m`, `1h`, `24h`, `7d`, `all`), severity, category, region, country code, destination asset, source IP search, reset button, historical scrubber, and speed selector (`0.5x`, `1x`, `2x`, `4x`).
4. **Investigation Slide-Over Drawer:** Timestamp, source IP, approximate source location + confidence disclaimer, destination asset, category, severity, risk score, detection rules, sanitized evidence (`facts`), deterministic remediation, links to `/investigation`, `/alerts`, `/incidents`, `/events`, and Ask Copilot button.
5. **Panels:** Severity Distribution, Threat Categories, Most Targeted Assets, Security Event History mini bar chart, Most Observed Countries, Live Security Event Feed (including `No Geo` items), and Recent Critical Alerts.

## Data Sources & Strict Isolation

- **Security-only feed:** Threat Map aggregates detection-engine `Alert` records; ordinary operational metrics (CPU, website downtime, normal traffic) do not automatically appear as cyberattacks.
- **Demo Mode:** Explicitly labeled synthetic alerts mapped from RFC 5737 test ranges.
- **Live Mode:** Never falls back to synthetic data or `SIMULATED_DEMO_GEO` / `SIMULATED_DEMO_ASSETS`. Private, loopback, link-local, multicast, reserved, unspecified, and RFC 5737 documentation IPs return `is_private=true`, `latitude=null`, `longitude=null`, `provider="private_ip"`.
- **RBAC:** `viewer` role receives `403` on live `/api/v1/threat-map` and live `/api/v1/geoip/{ip}`.
- **External AI:** Gemini remains disabled (`ai_enabled: false`, `allow_external_data: false`).

## Local GeoIP Setup Instructions

To enable approximate public IP geolocation in Live Mode without sending private logs to external APIs:

1. Obtain a properly licensed local MaxMind GeoLite2-City `.mmdb` file (or compatible DB-IP `.mmdb`).
2. Mount it read-only into the backend container and set:
   ```env
   GEOIP_DB_PATH=/opt/socmind-ai/geoip/GeoLite2-City.mmdb
   GEOIP_CACHE_TTL_HOURS=24
   ```
3. Restart the `api` container. `GET /api/v1/health` will report `geoip.available: true`.

## Verification Results

- **Backend pytest:** **45 / 45 passed in 31.17s** (includes 3 new tests in `tests/test_threat_map_414.py`: private/reserved/doc IP rejection, viewer live-mode 403 block, demo filtering/secret-redaction & live isolation).
- **Frontend:** `npx tsc --noEmit` (`0` errors) and clean `npm run build` (`38` static routes + `1` dynamic route).
- **Playwright (`verify_414.cjs` on `http://127.0.0.1:13100`):**
  - `login: true`, `kpiCards: 6`, `streamConnected: true`
  - All filters, speed selector, reset, and reset-view buttons present
  - `1440×900`, `768×1024`, `390×844`: `0px` horizontal overflow
  - `consoleErrors: []`, `pageErrors: []`
- **Screenshots:**
  - `scratch/lab412/shots/threat-map-414-1440.png`
  - `scratch/lab412/shots/threat-map-414-768.png`
  - `scratch/lab412/shots/threat-map-414-390.png`

## Security Findings & Remaining Limitations

- **Secret sanitization:** `_sanitize_facts()` strips keys containing `password`, `secret`, `token`, `key`, or `cookie` before sending alert facts to the browser.
- **No external GeoIP MMDB mounted in local lab:** Public live IPs remain `offline_unavailable` (`No Geo`) until a local `.mmdb` file is configured.
- **No schema migration required:** Phase 4.14 reuses existing `Alert` and `GeolocationCache` tables.
- **Deployment status:** Not deployed to Azure; `main` and production remain untouched.
