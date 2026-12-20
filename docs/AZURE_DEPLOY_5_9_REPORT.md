# SOCMind AI 5.9 — Azure Production Deployment Report

- **Date (UTC):** 2026-12-20
- **Repository:** `arun-codex/socmind-ai`
- **Deployed Branch:** `feature/socmind-kali-health-logs` (`main` untouched)
- **Deployed Commit:** `b764933` (`b7649332766c59d2e7abdaa1aea5765179296c1d`, based on `e53efa0` + strict HTTPS origin allowlist fix)
- **Previous Production Baseline:** `8f711b6`
- **Production URL:** https://52.184.97.227.sslip.io
- **Database Migration:** `0008_fix_users_role_check` → `0009_edge_intelligence` (verified `socmind_app` runtime role grants)

## 1. Pre-Deployment Validation

- **Secret scan (`git diff 8f711b6..e53efa0`):** `SECRET_SCAN=CLEAN`
- **Backend pytest suite:** `112 passed, 1 warning in 40.12s` (pre-edit baseline) + `7 passed, 1 warning in 4.35s` focused tests covering new origin allowlist guards (`test_kali_host_monitor.py`, `test_edge_siem_59.py`) = **113 tests passing**
- **TypeScript & ESLint:** `tsc --noEmit` passed; `npm run lint` passed with **0 warnings / 0 errors**
- **Next.js production build:** Next.js 15.5.31 passed (**38/38 static pages** + dynamic SSE route `/api/v1/infra/stream`)
- **Production compatibility fix (`b764933`):** Added strict HTTPS destination support (`--allow-remote` + explicit `--allowed-origin`) with `verify=True`, `trust_env=False`, `follow_redirects=False`, and `journalctl` path resolution to `collector/kali_host_monitor.py` and `collector/edge_siem_publish.py`.

## 2. Production Backup & Restore Verification

- **PostgreSQL dump:** `/var/backups/socmind-ai/socmind_pre59_20261220T193111Z.sql` (`2,271,706` bytes, `chmod 600`)
- **Config backup:** `/var/backups/socmind-ai/cfg_pre59_20261220T193111Z` (`.env`, Compose overrides, Caddyfile, `/etc/socmind-collectors`, `/etc/cron.d/socmind*`, `prev_commit.txt`)
- **Isolated restore test (`socmind_restore_verify_59`):** `RESTORE_VERIFY=EXACT_MATCH` across all 11 checked tables/alembic version:
  - `alembic=0008_fix_users_role_check`, `users=3`, `alerts=5`, `incidents=0`, `infra_assets=8`, `infra_metrics=5800`, `website_checks=294`, `docker_snapshots=2520`, `endpoint_security_events=0`, `network_devices=4`, `infra_incidents=155`

## 3. Deployment & Runtime Health

- Rebuilt images: `migrate`, `api`, `worker`, `web` (preserved `db`, `gateway`, `syslog`, and all persistent volumes).
- Migration applied cleanly: `0008_fix_users_role_check -> 0009_edge_intelligence`.
- `socmind_app` grants verified on `edge_intel_sources` and `edge_intel_episodes`.
- **Health endpoint (`/api/v1/health`):** HTTP `200`, `status: "ok"`, `api_instance: "azure-prod"`, `db_ready: true`, `copilot.ai_enabled: false`, `copilot.allow_external_data: false`.
- **HTTP smoke check:** **17/17** production HTTPS routes returned HTTP `200`.
- **Exposed ports check:** `NO_INTERNAL_PORTS_EXPOSED` (`5432`, `5514`, `8000`, `3000` remain internal only).
- **VM resources:** `2.6Gi` available RAM / `3.8Gi` total; `23G` free disk / `30G` total (`26%` used).
- **Container stats:**
  - `socmind-ai-api-1`: healthy (`107.3 MiB`, `0.11%` CPU)
  - `socmind-ai-db-1`: healthy (`67.07 MiB`, `0.04%` CPU)
  - `socmind-ai-worker-1`: up (`61.41 MiB`, `0.19%` CPU)
  - `socmind-ai-web-1`: up (`56.07 MiB`, `0.02%` CPU)
  - `socmind-ai-syslog-1`: up (`22.22 MiB`, `0.01%` CPU, preserved untouched)
  - `socmind-ai-gateway-1`: up (`21.04 MiB`, `0.07%` CPU)

## 4. Connected Persistent Collectors & Live Data

| Integration | Status | Mechanism | Notes |
|---|---|---|---|
| Azure VM (`socmind-server`) | VERIFIED LIVE | `/etc/cron.d/socmind-azure-push` | Active heartbeat verified |
| Azure Docker host | VERIFIED LIVE | `/etc/cron.d/socmind-azure-push` | `docker_snapshots`: `2520 -> 2534` |
| Website probes (`arunx.xyz`, SOCMind AI) | VERIFIED LIVE | `/etc/cron.d/socmind-website-probe` | `website_checks`: `294 -> 296` |
| Kali Linux host health + sanitized journal logs | VERIFIED LIVE | `socmind-kali-host-prod.service` (systemd, `Linger=yes`) | `endpoint_security_events`: `0 -> 68` (39 `kernel_warning/medium`, 26 `sudo_command/info`, 1 `kernel_warning/low`, 1 `system_service_warning/medium`, 1 `system_service_warning/low`); zero raw messages/usernames/commands |
| Golu Wi-Fi (`wlan0`) | VERIFIED LIVE | `~/.config/socmind-collector/edge_push.py` (`*/2` cron) | Kali VM section disabled (`kali=systemd`) to prevent duplicate metric pushes; `wifi=200 ssid=Golu devs=4` |
| Phase 5.9 SIEM finding publisher | VERIFIED LIVE (idle) | `socmind-siem-publisher-prod.service` (systemd, `Linger=yes`) | Dedicated `sme_` token enrolled (`edge_intel_sources=1`); `findings=0` open locally so no synthetic alerts fabricated |
| Airtel Direct Syslog | PRESERVED | `socmind-ai-syslog-1` | Internal-network receiver preserved untouched |
| Airtel router-wide authenticated polling | PENDING OWNER AUTH | `collector/router_collector.py` | Requires owner interactive login + trusted local CA bundle (`SOCMIND_ROUTER_CA_BUNDLE`) |
| Gemini external telemetry | DISABLED | Env policy | `ai_enabled: false`, `allow_external_data: false` |

- **Crash recovery verified:** `SIGKILL` sent to `socmind-kali-host-prod.service` PID `1250073` → systemd restarted as PID `1250438` after 15s and immediately reported `{"metrics": 10, "journal": "readable", "sent": 1, "pending": 0, "dropped": 0, "heartbeat_http": 200}`.
- **Production DB counts post-deploy:** `users=3`, `alerts=5`, `incidents=0`, `infra_assets=8`, `infra_metrics=5862`, `endpoint_security_events=68`, `website_checks=296`, `docker_snapshots=2534`, `network_devices=4`, `infra_incidents=155`, `edge_intel_sources=1`, `edge_intel_episodes=0`.

## 5. Remaining Limitations

- **Airtel AAP4221ZY router-wide authenticated polling** remains pending owner interactive login and trusted CA bundle (`SOCMIND_ROUTER_CA_BUNDLE`). Unsupported router-wide metrics are not fabricated.
- **SIEM publisher** has no durable outbox for short-lived closed findings that open and close during an outage (active findings retry automatically).
- **Authenticated browser screenshots** against Azure production were not taken during this session to avoid modifying or probing live production user credentials.

## 6. Rollback Procedure

To roll back application containers to `8f711b6` **without** dropping the `0009_edge_intelligence` tables or losing data:

```bash
ssh -i /home/codex/Arun/socmind-ssh-key.pem azureuser@52.184.97.227
cd /opt/socmind-ai
git checkout --detach 8f711b6
docker compose build api worker web
docker compose up -d --no-deps api worker web
curl -sf https://52.184.97.227.sslip.io/api/v1/health
```

If a full database restore is ever required:

```bash
# Use verified pre-5.9 backup:
# /var/backups/socmind-ai/socmind_pre59_20261220T193111Z.sql
# Stop api/worker first, restore with psql -U socmind_owner -d socmind, then restart api/worker/web.
```

To disable the new local production systemd collectors:

```bash
systemctl --user disable --now socmind-kali-host-prod.service socmind-siem-publisher-prod.service
```
