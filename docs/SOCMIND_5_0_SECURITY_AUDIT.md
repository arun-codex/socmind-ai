# SOCMind AI 5.0 — Security Audit

## Verified Controls

- **Authentication:** Argon2id hashing, HttpOnly `SameSite` cookies (`__Host-socmind` in prod HTTPS), CSRF token required on mutating endpoints, session revocation supported.
- **Authorization (RBAC):** `viewer` receives `403` on live `/overview`, `/alerts`, `/threat-map`, `/geoip/{ip}`, `/infra/networks/*`, `/infra/router/*`, and `/infra/endpoints/*`.
- **Collector Security:** Scoped `X-Collector-Token` hashed in DB (`token_hash` bytes), cross-asset `403` rejection, asset deletion revokes collectors, revoked collectors return `401`.
- **Router Syslog Hardening:** UDP listener allowlists `SOCMIND_ROUTER_ALLOWED_IPS` (default `192.168.1.1`), drops malformed/oversized datagrams (`>8192` bytes), redacts `password`/`psk`/`token`/`cookie`/`api_key`/`wpa_key` before forwarding over HTTPS.
- **SSRF Protection:** Website probes validate public IPs, enforce TLS verification, and disable unsafe redirects (`follow_redirects=False`).
- **AI / Telemetry Privacy:** `AI_ENABLED=false`, `AI_ALLOW_EXTERNAL_DATA=false`, `GEMINI_ENABLED=false`. Live network/router telemetry is never sent to Gemini.
- **Docker Isolation:** No Docker socket mounted in API or frontend containers.
- **Secret Hygiene:** No real API keys, tokens, or passwords committed to Git or printed in logs.

## Required Owner Rotation Actions

1. Replace the SSH `.pem` key previously shared in chat on Azure VM `socmind-server`.
2. Revoke/rotate any Gemini API key previously pasted in chat before authorizing a live cloud smoke test.
