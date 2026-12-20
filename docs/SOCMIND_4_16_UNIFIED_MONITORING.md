# SOCMind AI 4.16 — Unified Live Infrastructure Integration

**Branch:** `feature/unified-live-monitoring-4-16` (branched from `feature/modern-dashboard-4-15` @ `6c075ec`)  
**Worktree:** `/mnt/Projects/SOCMind-Ai-4-12`  
**Preview URL:** `http://127.0.0.1:13100` (API: `http://127.0.0.1:18100`, isolated PG16: `127.0.0.1:55434` / `socmind_412`)

## Root Causes Diagnosed

1. **Empty Live Infrastructure DB:** `socmind_412` previously had `0` live assets, `0` collectors, `0` website checks, `0` host metrics, `0` Docker snapshots, and `0` network devices.
2. **Main Dashboard Lacked Data-Backed Widgets:** The main `/` dashboard showed only count links (`Websites: 0`, `Cloud Servers: 0`, etc.) instead of real per-website latency/TLS, CPU/RAM/disk/load, observed Wi-Fi/LAN devices, Docker container counts, and operational timeline.
3. **Real Dual-Stack LAN Bug Found & Fixed:** `POST /api/v1/infra/ingest/network` crashed with HTTP `500` (`UniqueViolation: uq_network_devices_asset_mac`) when `ip neigh show` returned both IPv4 and IPv6 entries for the same MAC address in one batch. Fixed in `apps/service/socmind_service/routes_infra_ext.py` by deduplicating within the batch (preferring IPv4 and `online` entries).

## Real Authorized Telemetry Connected & Verified (Live Mode)

| Source | Honest Label | Verified Telemetry |
|---|---|---|
| Website | `arunx.xyz` (`https://www.arunx.xyz/`) | HTTP `200`, `1132 ms`, TLS `60d`, security headers `5/5` |
| Website | `SOCMind AI (Azure Prod)` (`https://52.184.97.227.sslip.io/`) | HTTP `200`, `461 ms`, TLS `89d`, security headers `4/5` |
| Local Linux Host | `Local Linux Workstation (Dev)` (`127.0.0.1`) | CPU `6.1%`, RAM `78.4%`, Disk `70.4%`, Load 1m `2.26` |
| Local Docker Host | `Local Docker Host` | `15` real containers (`14` running, `1` stopped) |
| Local LAN | `Local Network Interface (Observed)` | `11` unique real devices deduplicated from `14` dual-stack `ip neigh` entries |

> Local Linux metrics are explicitly labeled `Local Linux Workstation (Dev)` and are **never** presented as Azure VM `socmind-server` metrics.

## Dashboard & UI Improvements

- **Main `/` Dashboard** (`apps/web/src/app/page.tsx`):
  - Added 4 real data-backed monitoring widgets: **Websites**, **Server & Host Metrics**, **Wi-Fi & Network**, and **Docker Containers**.
  - Added **Recent Infrastructure Telemetry** timeline (distinct from security alerts/attacks).
  - Preserved Global Command Bar, Embedded Global Threat Map (MapLibre + automatic SVG fallback), Infrastructure Health strip, and all 21 classic sidebar links.
- Fixed `InfraMetricPoint.metric_value` TypeScript property reference.

## Remaining External / Unavailable Integrations

- **Azure VM `socmind-server` collector enrollment:** Not executed against production (read-only/no-deploy boundary). See `docs/LIVE_INTEGRATION_SETUP.md`.
- **Windows Security Event Log (4624/4625):** Collector implemented and unit-tested; live Windows host verification pending.
- **SNMPv3 router polling:** Not implemented; local collector uses authorized neighbor-table observations only.
- **GitHub API live token:** Read-only endpoints implemented and tested; no live PAT mounted in local lab.
- **Website visitor analytics:** Unavailable without connecting an authorized analytics provider.
- **Gemini external telemetry:** Disabled (`ai_enabled: false`, `allow_external_data: false`).
