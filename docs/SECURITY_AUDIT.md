# SOCMind AI 4.13 — Security Audit Summary

## Controls Verified

- **Authentication & Sessions:** Argon2id password hashing, HttpOnly session cookies (`__Host-socmind` in production HTTPS), CSRF token required on mutating endpoints (`X-CSRF-Token`), session revocation supported.
- **Role-Based Access Control (RBAC):**
  - `viewer` receives `403` on live `/api/v1/overview`, `/api/v1/alerts`, `/api/v1/infra/networks/devices`, and `/api/v1/infra/endpoints/events`.
  - Admin-only routes enforce `require_admin`.
  - PG16 migration `0008_fix_users_role_check.py` aligns the DB CHECK constraint with the `viewer` role.
- **Collector Token Security:**
  - Per-asset scoped tokens (`403` on cross-asset submission verified).
  - Asset deletion automatically revokes associated collectors.
  - Revoked collectors are rejected with `401`.
- **SSRF Protection (Website Probes):**
  - `_is_safe_public_url()` blocks private/loopback/link-local addresses.
  - `httpx.Client(follow_redirects=False, verify=True)` prevents redirect-based SSRF and enforces TLS certificate verification.
- **External AI / Telemetry Boundary:**
  - `AI_ENABLED=false`, `AI_ALLOW_EXTERNAL_DATA=false`, `GEMINI_ENABLED=false`.
  - Live telemetry is never transmitted to Gemini or any external AI provider.
- **Docker Privilege Isolation:** Public API and frontend do not mount the Docker socket.
- **SSE Integrity:** Authenticated stream with `Cache-Control: no-transform`, `X-Accel-Buffering: no`, and `Content-Encoding: identity` to prevent proxy buffering.
- **Secret Hygiene:** No real API keys, tokens, or passwords are committed to Git or logged in verification artifacts. Lab credentials are stored outside the repository with `chmod 600`.

## Open Security Hygiene Recommendations (Owner Action)

1. Rotate the SSH `.pem` key previously shared in chat on Azure VM `socmind-server`.
2. Revoke/rotate any Gemini API key previously pasted in chat before authorizing any future cloud smoke test.
3. Review UFW SSH allowlist (`22/tcp`) whenever your home public IP changes.
