# SOCMind AI 4.13 — Feature Coverage Matrix

Allowed statuses:
- `IMPLEMENTED AND VERIFIED`
- `IMPLEMENTED — EXTERNAL VERIFICATION PENDING`
- `BLOCKED — EXTERNAL DEPENDENCY`
- `FAILED`
- `NOT IMPLEMENTED`

| Domain | Feature | Status | Notes |
|---|---|---|---|
| Navigation | Classic 21-link sidebar (4 groups incl. Threat Map `/threat-map`) | IMPLEMENTED AND VERIFIED | Exact count `21` verified in Playwright |
| Threat Map | `/threat-map` UI, filters, playback, desktop/tablet/mobile & empty state | IMPLEMENTED AND VERIFIED | 0 console errors, 0px overflow (`1440`/`768`/`390`) |
| Overview & Alerts | Authoritative `open_alerts`, `open_critical`, `closed_incidents`, `top_open_alert`, multi-value filters | IMPLEMENTED AND VERIFIED | Verified in `test_classic_412_accuracy.py` |
| RBAC | `viewer` blocked from live overview/alerts/network/endpoint endpoints (403) | IMPLEMENTED AND VERIFIED | Backend pytest + PG16 `0008_fix_users_role_check` |
| Website Monitoring | Availability probe, TLS expiry, SSRF guard, security-header inspection | IMPLEMENTED AND VERIFIED | Unit tested + live `https://www.arunx.xyz/` verified in P4.11 |
| Website Analytics | Hosting/visitor traffic analytics | BLOCKED — EXTERNAL DEPENDENCY | Requires owner analytics API integration; no fake counts |
| Server Monitoring | Linux CPU/RAM/disk/uptime collector, heartbeat, offline buffer | IMPLEMENTED AND VERIFIED | Verified against real Linux host in P4.11 |
| Docker Monitoring | Restricted collector, container inventory/health/restarts | IMPLEMENTED AND VERIFIED | Backend tests + UI route verified |
| Network Monitoring | Authorized local neighbor/interface discovery & new device alerts | IMPLEMENTED AND VERIFIED | Tested via collector & API suites |
| Network SNMPv3 | Read-only SNMPv3 router polling | NOT IMPLEMENTED | Clearly shown as unavailable when unsupported |
| Endpoint (Linux) | journald/auth SSH, sudo, UFW tail with `(dev, inode, offset)` rotation | IMPLEMENTED AND VERIFIED | Verified in collector regression suite |
| Endpoint (Windows) | Event IDs 4624/4625 collector (opt-in `SOCMIND_WINDOWS_SECURITY_EVENTS`) | IMPLEMENTED — EXTERNAL VERIFICATION PENDING | Unit tested on Linux; no real Windows host attached |
| GitHub Monitoring | Read-only repo activity, workflows, webhook signature verification | IMPLEMENTED AND VERIFIED | Verified via `test_phase4_ext.py` |
| Command Center | Real-time SSE stream (`no-transform`), live timeline, incident Resolve button | IMPLEMENTED AND VERIFIED | `Live stream: connected`, resolve endpoint tested |
| Detection Engine | 5-min SSH burst (`>=5`), 40-min non-false-positive, dedup, operational vs security separation | IMPLEMENTED AND VERIFIED | Verified in P4.11 isolated PG16 checks |
| AI / Gemini | Deterministic local fallback; Gemini restricted to verified synthetic demo fixtures | IMPLEMENTED AND VERIFIED | `ai_enabled: false`, `allow_external_data: false` |
| Gemini Cloud Test | Live Google Gemini API smoke test | BLOCKED — EXTERNAL DEPENDENCY | Disabled pending fresh rotated key & owner approval |
| Auth & Audit | Argon2id, CSRF, `__Host-` cookies in prod, session management, audit logs | IMPLEMENTED AND VERIFIED | `resolve_infra_incident` & retention actions audited |
| Responsive & Themes | `1440×900`, `768×1024`, `390×844` + light/dark toggle | IMPLEMENTED AND VERIFIED | 15/15 viewport checks passed, 0px overflow |
