# SOCMind AI 5.3 — Router integration foundation (HOLD)

Baseline: 8f711b6. Review branch only. No deployment or production changes.

## Actual discovery and limitations

The requested local Kali machine was offline to the remote connector. The accessible browser did not contain the router session. No Airtel AAP4221ZY endpoint, login protocol, certificate, firmware or measurement was verified. No SNMPv3 support is asserted. Five real polling cycles: **0/5**. Do not enable or deploy the collector as if Airtel support were complete.

The previous collector never extracted or uploaded measurements. The replacement supplies a polling/transport core with a strict normalized field allowlist, private bounded atomic queue, TLS verification, timeouts and exponential backoff. Its optional JSON adapter is only for an independently verified HTTPS endpoint using HTTP Basic or Digest authentication which returns normalized fields and a confirmed authenticated response marker. It is **not** an Airtel-specific adapter. Form login, CSRF or proprietary challenge/session flows require an authorized firmware-specific adapter implementing RouterAdapter. Never guess an endpoint or use a password-bearing URL; do not export cookies or raw management pages.

## Backend

Only router_collector messages explicitly attesting router_auth_session and containing measurements can update polling data; heartbeat-only requests are rejected by router ingestion and should use the separate collector heartbeat endpoint. Syslog-only pushes cannot update health/radio/device measurements or polling authentication. Old or duplicate polling snapshots do not replace current state; status becomes unauthenticated after five minutes. This is a scoped collector's attestation, not cryptographic proof of the router session. Dedicated token creation and enforcement of distinct polling vs Syslog token purposes remain pending; asset scoping is retained. Syslog event occurrence handling is unchanged. Existing legacy polling data without the new timestamp will show awaiting authentication until a new valid snapshot arrives.

## Capabilities

CPU/RAM, uptime, flags, WAN byte counters, device identities, 2g/5g radio and cellular measurements can be normalized when an adapter supplies them. WAN rates are derived server-side from successive counters; counter resets do not create spikes. No physical data verified. Temperature, DHCP lease semantics, detailed WLAN and operational log extraction, authenticated form login, SNMPv3 and all seven real-data UI tests remain pending. Existing UI and Syslog collector were not altered in this patch.

## Installation (template only; do not enable before discovery)

On the authorized local host, after verifying adapter support and installing the reviewed branch:
- Create private directories ~/.config/socmind-router and ~/.local/state/socmind-router (0700), and ~/.local/share/socmind-router.
- Copy collector/router_collector.py into ~/.local/share/socmind-router; use a dedicated venv there and install the project's reviewed httpx dependency.
- Place a verified CA bundle on disk. Use local private polling.env (0600), never Git or chat, to configure SOCMIND_ROUTER_ADAPTER=verified_json, SOCMIND_ROUTER_AUTH_METHOD=basic or digest, SOCMIND_ROUTER_STATUS_URL, SOCMIND_ROUTER_AUTH_MARKER_KEY, SOCMIND_ROUTER_AUTH_MARKER_VALUE, SOCMIND_ROUTER_CA_BUNDLE, SOCMIND_ROUTER_USERNAME, SOCMIND_ROUTER_PASSWORD, SOCMIND_API_URL, SOCMIND_COLLECTOR_TOKEN, SOCMIND_ROUTER_ASSET_ID and SOCMIND_POLL_INTERVAL_SECONDS. These are placeholders and not confirmed Airtel settings.
- Provision a distinct token scoped to the actual router asset on the approved target environment. Use a staging API before production.
- Copy collector/socmind-router-polling.service to ~/.config/systemd/user/; systemctl --user daemon-reload; only then systemctl --user enable --now socmind-router-polling.service after successful verified foreground tests.
- Status: systemctl --user status socmind-router-polling.service. Stop: systemctl --user stop socmind-router-polling.service. Restart: systemctl --user restart socmind-router-polling.service.
- Uninstall: systemctl --user disable --now socmind-router-polling.service; remove only installed unit and reviewed local collector files; systemctl --user daemon-reload. Retain queue until reviewed, revoke only the dedicated polling token. Do not touch existing collectors.
- User service normally runs during login; enable lingering only if separately authorized and needed.

## Security and tests

Offline unittest suite: 6/6 passed with HTTPX mock transport; Python compileall passed. No-adapter startup fails closed. Tests cover filtered normalized fields, empty read rejection, HTTPS validation, persistent queue and retry, rejected upload retention, and JSON auth marker/redirect rejection. Backend integration tests extended but not executed here (SQLAlchemy/pytest/full checkout unavailable). Mock transport cannot verify actual TLS, credentials or physical router. Queue is single-process; retry preserves the recorded timestamp, and invalid/expired snapshots may be discarded. No actual user credentials, router data, browser screenshots, PostgreSQL or production verification performed. No full build or E2E pass claimed.

## Deployment gate and rollback

HOLD: authenticate privately on the local router; prove the exact protected status endpoint(s) and certificate, implement any vendor adapter required, run five real staging cycles, test separate scoped tokens, PostgreSQL, existing Syslog/Wi-Fi, full backend suite, clean frontend build and all seven tabs. Before any approved Azure deployment verify backup/restore and inventory current revisions. No new DB migration in this patch. Roll back to the verified baseline 8f711b6 using the existing deployment plan and preserve volumes. Disable only the new local service and revoke only its token if rollback is necessary. Never modify main or production without approval.
