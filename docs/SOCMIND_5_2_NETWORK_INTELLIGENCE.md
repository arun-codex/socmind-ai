# SOCMind AI 5.2 — Complete Network & Router Intelligence Hardening

**Branch:** `feature/socmind-5-2-network-intelligence` (branched from `8ea97e7`)  
**Status:** Validated locally — **NOT** merged into `main` and **NOT** deployed to Azure.

## Root-Cause Bugs Fixed

1. **Syslog Overwriting Router Polling Metrics:** Previously `POST /api/v1/infra/ingest/router` blindly replaced `meta["router_info"]` with `body.*`, wiping out CPU, RAM, uptime, WAN, radio, and cellular data whenever a Syslog-only push arrived. Fixed via `_merge_router_info()` source-aware partial merge.
2. **False `authenticated=True` from Metadata Presence:** `GET /api/v1/infra/router/status` previously returned `authenticated: bool(r_info)`. Now `authenticated` is strictly `bool(last_polling_at)` (Syslog-only pushes never set `authenticated=True`).
3. **Separate Per-Source Timestamps & Health:** Returns independent `sources.syslog`, `sources.polling`, and `sources.local_wifi` statuses (`active` / `stale` / `awaiting_events` / `awaiting_auth` / `unconfigured`), timestamps, and total Syslog event counts.
4. **Cosmetic Integration Mode Selector:** Added `PATCH /api/v1/infra/router/mode` (admin-only, CSRF-protected, audit-logged) persisting `syslog` | `edge` | `hybrid` on `InfraAsset.metadata_json` without touching firewall rules or exposing UDP ports.
5. **Raw JSON Dumps Replaced with Structured Cards:** Replaced `<pre>{JSON.stringify(...)}</pre>` in **Wi-Fi Radios** (2.4 GHz & 5 GHz cards) and **Cellular / 5G** (RSRP/RSRQ/RSSI/SINR/Band/Technology cards).
6. **Occurrence Counting & Filters:** Recurring identical router events increment `occurrences` (`×N`) while preserving `original_timestamp` and `last_event_at`. Added severity filter & CSV export to **Security Events** and search input to **Connected Devices**.
7. **SSE Debouncing & Pinned Syslog Image:** Preserves `collector/syslog.Dockerfile` (`httpx==0.28.1`), `compose.syslog.azure.yml` (internal network, loopback-only default), and 1500 ms SSE debouncing from `8ea97e7`.

## Verification Results

- **Backend pytest suite:** **53 / 53 passed in 34.39s** (`tests/test_router_52.py` proves Syslog never overwrites polling metrics, independent timestamps, occurrence counting, and persistent mode RBAC).
- **Frontend:** `npx tsc --noEmit` (`0` errors) and clean `npm run build` (`38` static + `1` dynamic route; `/infrastructure/networks` = `11.6 kB`).
- **Schema:** Zero new DB migrations required — fully compatible with PG16 `0008_fix_users_role_check`.

## Remaining External Dependencies

- Authenticated Airtel AAP4221ZY polling (5 cycles) requires interactive owner login and trusted local CA bundle (`SOCMIND_ROUTER_CA_BUNDLE`).
- Public UDP `5514` remains disabled by default; prefer HTTPS Edge Relay or WireGuard/VPN transport.
- Merging to `main` and deploying to Azure require explicit owner approval.
