# SOCMind AI Phase 6.1.1 — Live Airtel Router Integration Status

- **Branch:** `feature/socmind-6-1-native-router-control` (based on `3dba479`)
- **Router:** Airtel `AAP4221ZY`, Firmware `AAP4221ZY_R_1.11`
- **Management URL:** `https://192.168.1.1/cgi-bin/indexmain.cgi`
- **Azure production / `main`:** **Untouched**
- **Live router access rules modified:** **NONE**

## 1. Completed Autonomous Verifications

| Check | Result | Evidence |
|---|---|---|
| Durable SIEM SQLite outbox E2E recovery | **PASS** | `OUTBOX_E2E_VERIFY=PASS deliveries=2 dup_flagged=true pending=0` (503 outage retention, 401 rejected token retention, recovery flush, duplicate handling) |
| Clean PostgreSQL 16 migration `0001 -> 0010_network_access_control` | **PASS** | `PG16_MIGRATION_0010=PASS` on disposable DB (`network_access_capabilities`, `network_control_commands`, `network_device_history`, `network_device_policies`, `network_devices`) |
| Next.js production rebuild (`API_INTERNAL_URL=http://127.0.0.1:18159`) | **PASS** | 38/38 static routes + dynamic SSE route; `PROXY_HEALTH=200` |
| Playwright desktop (`1440×900`) | **PASS (UI layout)** | `overflow: 0`, `tabs_count: 8`, `has_access_tab: true`, 1 expected console error (running `5.9` lab API does not yet expose `0010` `/api/v1/nac/overview`) |
| Playwright tablet (`768×1024`) | **PASS** | `overflow: 0`, `tabs_count: 8`, `has_access_tab: true`, `console_page_errors: 0` |
| Playwright mobile (`390×844`) | **PASS** | `overflow: 0`, `tabs_count: 8`, `has_access_tab: true`, `console_page_errors: 0` |
| Backend regression suite (unchanged from `3dba479`) | **PASS** | `120 passed, 1 warning` |

Screenshots captured:
- `/tmp/socmind-611-pw/networks-desktop.png`
- `/tmp/socmind-611-pw/networks-tablet.png`
- `/tmp/socmind-611-pw/networks-mobile.png`
- `/tmp/socmind-611-pw/nac-desktop.png`

## 2. Independent Router Certificate Verification Guide (Owner Action Required)

**Do NOT trust a SHA-256 fingerprint solely because `192.168.1.1` presented it over an untrusted connection.**

Previously observed leaf certificate metadata (unverified):
- Subject: `C=IN, ST=UP, L=NOIDA, O=Bharti Airtel, OU=Airtel-CPE, CN=Airtel-CPE-0001`
- Issuer: `DC=COM, DC=UCCLOCAL, CN=UCCLOCAL-CPUNLYNCOTZT01-CA-1`
- SHA-256: `00:F6:A8:4E:4D:23:5D:DE:56:EE:B2:E8:E5:E2:3B:56:90:DF:08:6B:BB:7B:9D:50:31:23:FA:F9:BA:60:2A:A7`

To verify independently before transmitting credentials:
1. Confirm the CA/certificate identity through an independent Airtel/vendor channel (router documentation, official support portal, or a trusted copy already installed on your device), OR
2. Export your independently verified CA bundle into `~/.config/socmind-airtel-polling/ca.pem` (`chmod 600`) and set:
   ```bash
   export SOCMIND_ROUTER_CA_BUNDLE="$HOME/.config/socmind-airtel-polling/ca.pem"
   ```
3. Only after independent trust is confirmed should you sign in interactively to `https://192.168.1.1/cgi-bin/indexmain.cgi` — **never paste router credentials into chat**.

## 3. Remaining External Blockers (Require Owner Participation)

1. **Independent certificate trust** (`SOCMIND_ROUTER_CA_BUNDLE` or independently verified pin).
2. **Interactive owner login** to `https://192.168.1.1/cgi-bin/indexmain.cgi` to discover actual `AAP4221ZY_R_1.11` native read/write endpoints for:
   - Connected-device inventory
   - MAC filtering / device block & unblock
   - Internet suspension / parental controls / access schedules
   - QoS / per-device traffic statistics
3. **Designation and approval of ONE non-critical test device** (name/MAC) before executing any live block → verify connectivity restriction → unblock → readback test.
4. **Five genuine authenticated router monitoring cycles** (pending steps 1 & 2).
5. **Deployment approval** before upgrading Azure production or merging `main`.

## 4. Deployment Readiness Verdict

**HOLD FOR LIVE ROUTER ENFORCEMENT** — Software, database migration `0010`, durable SIEM outbox, policy verification adapter, security guards, and responsive UI are verified. Live Airtel router integration remains pending independent certificate verification, interactive owner login, and owner designation of one test device.
