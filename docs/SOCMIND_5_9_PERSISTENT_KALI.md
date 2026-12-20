# SOCMind 5.9 — persistent Kali lab services

This addendum supersedes the temporary-process startup instructions in SOCMIND_5_9_UNIFIED_SIEM.md. Local only; Azure production was not changed. The existing production Linux/Wi-Fi cron remains unchanged and was returning HTTP 200.

## Startup
- User lingering was already enabled (Linger=yes), so user services launch without interactive desktop login.
- Existing socmind-edge-intelligence.service and socmind-secure-edge.service are enabled; the latter is LAN-only Syslog observation, not cloud upload.
- Existing Docker and cron system services were enabled and active. The isolated socmind_59_pg container now uses restart policy unless-stopped; its existing PG16 volume was preserved.
- Local lab API, web and publisher use the three units in scripts/systemd/socmind-59-local/. Installed copies are in ~/.config/systemd/user/.
- Python runtime in ~/.local/share/socmind-siem-59/venv; configuration and dedicated local token in ~/.config/socmind-siem-59/ (0700 directory, 0600 files). Do not commit or disclose credentials. API only listens at 127.0.0.1:18159; preview at http://127.0.0.1:13159. Publisher only targets loopback. The units assume this Kali's worktree path /mnt/Projects/SOCMind-Ai-5-9 and its built Next.js dependencies. /mnt/Projects is listed in fstab; if its mount is unavailable, services retry.
- API checks PostgreSQL readiness; web and publisher wait for API readiness and retry startup failures. Revoked/invalid/scoped-denied collector token returns exit 77; systemd stops publisher rather than retrying invalid credentials.
- Do not run the old /tmp nohup process commands; that would start duplicate services.

## Operations
```bash
systemctl --user status socmind-siem-59-api.service socmind-siem-59-web.service socmind-siem-59-publisher.service
journalctl --user -u socmind-siem-59-publisher.service -f
systemctl --user restart socmind-siem-59-api.service socmind-siem-59-web.service socmind-siem-59-publisher.service
```
Stop the local lab without touching production telemetry:
```bash
systemctl --user disable --now socmind-siem-59-publisher.service socmind-siem-59-web.service socmind-siem-59-api.service
docker update --restart no socmind_59_pg
docker stop socmind_59_pg
```
Do not stop existing shared Docker/cron services, remove PG volumes, or revoke unrelated tokens.

## Verification
All five local user services enabled/active, Linger=yes, PostgreSQL container running with unless-stopped. API DB readiness verified and web HTTP 200. Deliberate SIGKILL to isolated API: systemd restarted it with a different PID, DB readiness and HTTP 200 again verified. Three focused SIEM tests passed (3.58s, existing deprecation warning). Service restart tested, full machine reboot not performed. Current real publisher has zero open findings, so no upload request is made. Previous synthetic ingestion tests verified alert delivery; local only. Existing production collector recent HTTP results 200.
No data can be collected from a powered-off laptop; after startup, available network access and disk mount are required. Existing publisher retries active findings, but short-lived closed findings during outages can still be missed (no durable outbox); no continuous cloud heartbeat. Production 5.9 integration requires separately approved Azure deployment and scoped token enrollment. Secure Syslog reception still requires router forwarding to the LAN receiver; router settings were not changed.
