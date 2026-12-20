# SOCMind AI 4.17 — Advanced Live Wi-Fi Monitoring

**Branch:** `feature/wifi-monitoring-4-17` (branched from `feature/unified-live-monitoring-4-16` @ `96903c6`)  
**Worktree:** `/mnt/Projects/SOCMind-Ai-4-12`  
**Preview URL:** `http://127.0.0.1:13100/infrastructure/networks` (API: `http://127.0.0.1:18100`)

## Bugs Fixed

1. **Virtual Interface Pollution:** Neighbor discovery previously mixed `docker0`, `br-*`, `veth*`, `lo`, and `tailscale0` entries into Wi-Fi counts (`11` devices). Added `_is_virtual_iface()` and `_is_virtual_device()` in `apps/service/socmind_service/routes_infra_ext.py`, plus `exclude_virtual` and `interface` query filters on `GET /api/v1/infra/networks/devices`. Historical virtual records remain preserved in PostgreSQL (`virtual_excluded: 8`).
2. **PostgreSQL Check Constraint on Device States:** `ck_network_devices_status` permits `online`, `offline`, `unknown`. Stored granular neighbor states (`online`/`stale`/`unreachable`) in `metadata_json["neighbor_state"]` while mapping DB column values safely — zero DB migration required.
3. **IPv4 + IPv6 Deduplication & False Alerts:** Dual-stack entries sharing the same MAC are merged cleanly (storing IPv6 addresses in `metadata_json["ipv6_addresses"]`), and new-device informational incidents are suppressed for virtual interfaces.

## Implemented Features

- **Backend APIs** (`apps/service/socmind_service/routes_infra_ext.py`):
  - `GET /api/v1/infra/networks/summary`: Wi-Fi radio info, device counts (real Wi-Fi vs excluded virtual), capabilities, and visibility disclaimer.
  - `GET /api/v1/infra/networks/devices`: Supports `exclude_virtual`, `interface`, returns `ipv6_addresses`, `is_virtual`, `neighbor_state`.
  - `PATCH /api/v1/infra/networks/devices/{device_id}`: Admin-only CSRF-protected device rename/label and trust toggle with audit log (resolves matching `new_device_{mac}` incident when trusted).
  - Extended `POST /api/v1/infra/ingest/network` to persist `wifi_info` (`ssid`, `freq_mhz`, `signal_dbm`, `rx_bitrate_mbps`, `tx_bitrate_mbps`, `rx_bytes`, `tx_bytes`, `packet_loss_pct`).
- **Frontend `/infrastructure/networks`** (`apps/web/src/app/infrastructure/networks/page.tsx`):
  - Live `SSID: Golu (wlan0)` badge, gateway/subnet line, SSE connection status (`connected`), **Hide Virtual (8)** toggle.
  - 6 KPI cards: Signal Strength, Link Speed (RX/TX), Gateway Latency & Loss, Wi-Fi Devices, Trust State, Local Bytes (RX/TX).
  - Interactive SVG **Observed Wi-Fi Topology** (`GW` → `wlan0` → observed neighbors).
  - Historical **Local Interface Bandwidth & Gateway Latency** charts.
  - Router capability pills (clearly distinguishing local interface BW from unavailable SNMPv3/total router BW).
  - Device inventory table with `+IPv6` badges, inline Rename, and Trust/Unmark actions.
- **Main `/` Dashboard:** Updated Wi-Fi widget query to pass `exclude_virtual: true`.

## Real `wlan0` Verification (3 Collection Cycles)

- `CYCLE_1`: HTTP `200`, `SSID=Golu`, `-55 dBm`, `0.869 ms`, `0.0%` loss, `updated_devices=3`
- `CYCLE_2`: HTTP `200`, `SSID=Golu`, `-55 dBm`, `0.841 ms`, `0.0%` loss, `129.9 kbps` down / `1176.7 kbps` up, `updated_devices=3`
- `CYCLE_3`: HTTP `200`, `SSID=Golu`, `-56 dBm`, `1.641 ms`, `0.0%` loss, `90.8 kbps` down / `17.7 kbps` up, `updated_devices=3`
- Summary: `wifi_total: 3`, `virtual_excluded: 8`, `SSID: Golu`.

## Verification Results

- **Backend pytest:** **45 / 45 passed in 40.67s**.
- **Frontend:** `npx tsc --noEmit` (`0` errors) and clean `npm run build` (`38` static + `1` dynamic route; `/infrastructure/networks` = `9.08 kB`).
- **Playwright (`verify_417.cjs`):** `ssidShown: true`, `hasHideVirtual: true`, `hasTopology: true`, `hasGatewayRouter: true`, `1440` & `390` `0px` overflow, `consoleErrors: []`, `pageErrors: []`.
- **Screenshots:** `scratch/lab412/shots/wifi-417-1440.png`, `scratch/lab412/shots/wifi-417-390.png`.
