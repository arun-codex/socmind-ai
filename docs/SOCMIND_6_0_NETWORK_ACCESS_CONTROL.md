# SOCMind AI 6.0 — Advanced Network Access Control (Review Branch)

- **Branch:** `feature/socmind-6-0-network-access-control` (based on `7333c73`)
- **Router target:** Airtel AAP4221ZY (`https://192.168.1.1/cgi-bin/indexmain.cgi`), Wi-Fi `Golu` (`wlan0`)
- **Live router changes:** **NONE** (dry-run by default; live writes blocked until owner-authenticated verification)
- **Azure deployment:** **NOT deployed** (review branch only; requires explicit owner approval)

## 1. Honest Router Capability Status

Because `192.168.1.1` presents a self-signed certificate and no owner-authenticated browser session or trusted CA bundle (`SOCMIND_ROUTER_CA_BUNDLE`) was active during this build, every native router write capability starts in `pending_discovery`:

| Capability | Status | Enforcement |
|---|---|---|
| Live connected-device inventory | Reuses existing `wlan0` / router inventory | Operational |
| Device rename & trust management | Reuses existing `PATCH /networks/devices/{id}` | Operational |
| New-device notifications | Reuses existing detection & alert pipeline | Operational |
| Gateway & workstation protection | Auto-protected (`192.168.1.1`, collector hosts) | Operational (`403 PROTECTED_DEVICE`) |
| `mac_filtering` | `pending_discovery` | Returns `409 UNSUPPORTED_CAPABILITY` |
| `device_block` (block / unblock) | `pending_discovery` | Returns `409 UNSUPPORTED_CAPABILITY` |
| `internet_pause` (temporary pause) | `pending_discovery` | Returns `409 UNSUPPORTED_CAPABILITY` |
| `access_schedule` | `pending_discovery` | Returns `409 UNSUPPORTED_CAPABILITY` |
| `device_quarantine` | `pending_discovery` | Returns `409 UNSUPPORTED_CAPABILITY` |
| `parental_control` | `pending_discovery` | Returns `409 UNSUPPORTED_CAPABILITY` |
| `qos` | `pending_discovery` | Returns `409 UNSUPPORTED_CAPABILITY` |
| `per_device_bandwidth_stats` | `pending_discovery` | Shown as unavailable |
| `per_device_bandwidth_limit` | `pending_discovery` | Returns `409 UNSUPPORTED_CAPABILITY` |

No wireless deauthentication, ARP poisoning, credential bypass, or undocumented exploits are used. Unsupported actions are never simulated.

## 2. Architecture

- **Database migration:** `db/migrations/versions/0010_network_access_control.py` adds:
  - `network_access_capabilities`
  - `network_device_policies`
  - `network_device_history`
  - `network_control_commands`
  - Grants `SELECT, INSERT, UPDATE` to `socmind_app` on PostgreSQL.
- **Backend API (`apps/service/socmind_service/routes_nac.py`):**
  - `GET /api/v1/nac/overview` — honest capabilities, device policies, `auto_block_enabled: false`, command log.
  - `GET /api/v1/nac/devices/{id}/history` — connection and action history.
  - `PATCH /api/v1/nac/devices/{id}/protection` — admin + CSRF; essential devices cannot be unprotected.
  - `POST /api/v1/nac/commands` — admin + CSRF + mandatory `confirm: true` + expiry (60–1800s) + unique replay-proof `nonce` + protected-device guard + capability guard + `previous_state_json` snapshot + audit log.
  - `POST /api/v1/nac/commands/{id}/rollback` — admin + CSRF; cancels pending or queues verified reversal restoring `previous_state_json`.
  - **Outbound Edge Agent endpoints** (scoped `X-Collector-Token`, zero inbound ports on Kali):
    - `POST /api/v1/nac/edge/poll`
    - `POST /api/v1/nac/edge/report`
    - `POST /api/v1/nac/edge/capabilities`
- **Edge Agent (`collector/nac_edge_agent.py`):**
  - Outbound HTTPS only with explicit `--allowed-origin`, `verify=True`, `trust_env=False`, `follow_redirects=False`.
  - Router credentials stay strictly local on Kali.
  - Dry-run by default (`--allow-live-router-writes` required); unverified router writes report `unsupported`.
- **UI (`apps/web/src/components/features/nac-panel.tsx`):**
  - Integrated as the **Access Control** tab on `/infrastructure/networks`, preserving all 7 existing tabs, classic styling, light/dark themes, and responsive layout.

## 3. Security Controls

- Auto-blocking is strictly **DISABLED** (`auto_block_enabled: false`).
- Viewer/analyst roles are blocked (`403`) from live NAC data and all mutating actions.
- Gateway (`192.168.1.1` / `192.168.0.1`) and monitoring workstations (`is_collector`, `kali`, `socmind`) are auto-protected (`403 PROTECTED_DEVICE`).
- Explicit confirmation (`confirm: true`), command expiry, unique SHA-random nonce replay protection, duplicate-report rejection (`409`), and audit logging on every state transition.

## 4. Next Steps for Live Airtel Verification (Owner Action Required)

1. Provide a locally trusted CA bundle for `192.168.1.1` (`SOCMIND_ROUTER_CA_BUNDLE`) and sign in interactively to `https://192.168.1.1/cgi-bin/indexmain.cgi`.
2. Inspect native read/write endpoints for MAC filtering, parental controls, scheduling, and QoS; implement and test the verified `AirtelAAP4221ZY` write methods inside `collector/nac_edge_agent.py`.
3. Test against an owner-approved test device only, verifying both block and rollback before marking any capability `supported`.
4. Only after explicit owner approval, deploy migration `0010_network_access_control` to Azure production.
