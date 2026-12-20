# SOCMind AI 5.9 — Unified SIEM integration

## Scope and architecture
Review branch feature/socmind-5-9-unified-siem, based on Phase 5.8 commit 597522b. No Azure deployment, main merge, GitHub push, router settings change or existing edge service modification.
Phase 5.8 SQLite status -> opt-in edge_siem_publish.py -> POST /api/v1/edge-intelligence/ingest -> PostgreSQL edge_intel_sources and edge_intel_episodes -> existing alerts/incidents -> edge_intel_alert SSE -> existing dashboard.
Local scope only: local wlan0 observations and pending Syslog summaries, not authenticated router-wide telemetry or confirmed attacks.

## API and security
Admin + CSRF enrollment at POST /api/v1/edge-intelligence/enroll; scoped dedicated sme_ token stored as SHA-256; revocation at POST /api/v1/edge-intelligence/sources/{id}/revoke. Ingestion requires X-Edge-Token, active owner and matching asset/mode. Strict bounded evidence schema and freshness validation, rejects future/old measurements; episode age limit 7 days. New episode per-source rolling-hour cap; this is not a general request-level flood limiter. Source and asset locking, episode key (source_id, group_key, opened_at), repeated evidence does not create duplicate alerts within the same source. Distinct logical log source per group; legacy non-null source IP sentinel 0.0.0.0 is displayed as local observation and excluded from threat map. No invented authentication events.
No device MAC/IP/hostname identifiers, credential material, raw logs or management pages are sent by this publisher. TLS validation on; --local-test permits HTTP loopback only, --allow-remote requires explicit approved HTTPS origin. Tokens read from restricted non-symlink file. No external Gemini data; deterministic edge-specific Copilot interpretation.
Risk scoring is server-derived: throughput, signal degradation and newly observed device aggregates 25; gateway latency/loss and operational overlap 45; security cluster 50; corroborated security activity 75. High priority can create a case owned by the enrolling authorized analyst/admin; cases remain analyst-controlled and terminal decisions are preserved. Risk peak is retained. No individual device compromise inference. No ATT&CK ID established from aggregate inputs; existing authentication mappings are untouched.

## Isolated lab and operator commands
Worktree /mnt/Projects/SOCMind-Ai-5-9. PG16 container socmind_59_pg, loopback 55435, DB socmind_59_test; API 127.0.0.1:18159, UI http://127.0.0.1:13159. Lab logs and local enrollment credentials under /tmp/socmind-59-lab (private directory); do not copy tokens to chat or Git.
A separate real local asset was enrolled for the lab; continuous publisher started with --local-test --send --follow, reading the existing Phase 5.8 service state. Example local-only command:
```bash
cd /mnt/Projects/SOCMind-Ai-5-9
/tmp/socmind-59-venv/bin/python collector/edge_siem_publish.py \
  --origin http://127.0.0.1:18159 \
  --asset-id "$(cat /tmp/socmind-59-lab/asset-id)" \
  --token-file /tmp/socmind-59-lab/edge-token --local-test --send --follow
```
Do not start another copy while the current publisher is running. Check tail of publisher.log; findings=0, http_statuses=[] means no open findings to publish, not successful HTTP ingestion. Stop only the lab publisher using its verified PID file. Phase 5.8 service remains unchanged; no reboot persistence added for the publisher.
Preview includes synthetic test alerts and incidents; the real local source is distinct and currently produces no open findings.

## Verification
Initial complete suite: 108 passed after setting SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt for uv Python 3.12 test runtime (not disabling TLS). Additional focused validation/viewer test: 3 focused tests passed. Final full regression: 109 passed, 1 Starlette deprecation warning in 39.60 seconds.
Pinned dependencies installed in isolated /tmp/socmind-59-venv; no system packages changed. PostgreSQL migration 0001 through 0009 verified on isolated DBs. PG16 focused tests and live HTTP + SSE + alert + incident + revocation verified using synthetic input. Disposable grant verification confirmed new table select/insert/update permissions and no audit update permission. HTTP ingestion used lab DB owner rather than restricted production runtime role.
Next.js production compilation, lint/type validation, 38 static routes and dynamic route passed. Playwright: LIVE_ALERT_AUTO_REFRESH=PASS, INCIDENT_LIST=PASS, MOBILE_OVERFLOW=0, PAGE_ERRORS=0; screenshots /tmp/socmind-59-lab/alert-desktop.png and alert-mobile.png. No production or authenticated-router test claimed.

## Remaining limitations and staging/rollback
No durable publisher outbox: closed/transient findings during outage can be missed, no no-finding heartbeat or automatic closure/reopen. Retry uses polling/backoff and exits on 401/403; source rotation creates a new dedup namespace. Use one source per asset until rotation/multi-source dedup semantics are hardened. Device assessment is aggregate only, no per-device identity risk history. No confirmed attack or real ATT&CK technique evidence available. This is local review, not production readiness certification.
Before Azure: obtain explicit approval, review migrations and runtime role ingestion, durable outbox and operational/retention/rate limits, rotate/revoke tokens as needed, backup+restore PG and config, stage upgrade 0009, test alerts/SSE under realistic load, then separately approve production release. Do not overwrite live collectors or enable public ingress. Rollback: stop/revoke new publishers, preserve a verified backup, return application to previous approved commit without dropping new tables; older UI can misrepresent edge alerts, so plan handling of those rows before reverting. Downgrade 0009 drops new tables and must not be run casually. No production changes performed.

**Startup update:** See [Persistent Kali services](SOCMIND_5_9_PERSISTENT_KALI.md) for the installed systemd units; the temporary publisher instructions above are historical.
