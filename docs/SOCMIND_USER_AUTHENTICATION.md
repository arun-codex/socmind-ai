# SOCMind AI — User Authentication Architecture & Operations Guide

- **Branch:** `feature/user-auth-phase` (branched from `5bd1057`, `main` untouched)
- **Scope:** SOCMind dashboard user accounts only (GitHub authentication untouched)
- **Deployment status:** **Not deployed to Azure** (awaiting owner approval)

## 1. Authentication Architecture

SOCMind AI uses a single, unified authentication system across all endpoints (`apps/service/socmind_service/routes_auth.py`), with backward-compatible `/api/v1/session/*` routes delegating directly to `auth_login()`.

- **Password hashing:** Argon2id (`argon2-cffi`, tuned `time_cost=2`, `memory_cost=65536` / 64 MiB, `parallelism=2`). Plaintext passwords are never stored, returned, or logged.
- **Sessions:** Cryptographically random opaque tokens (`secrets.token_urlsafe(32)`) stored only as SHA-256 digests (`sessions.token_digest`). Cookies are `HttpOnly`, `SameSite=Strict`, and `Secure` over HTTPS (`__Host-socmind` in production).
- **CSRF protection:** HMAC-SHA256 derived token verified with constant-time `secrets.compare_digest` (`X-CSRF-Token`) plus strict `check_same_origin()`.
- **Rate limiting & lockout:** Dual sliding-window rate limits (per account+IP and per IP) plus DB-backed progressive lockout (`failed_login_attempts` / `locked_until`).
- **Session invalidation:** Changing password revokes all *other* active sessions. Resetting password, changing role, or suspending an account revokes *all* active sessions for that user.
- **Optional 2FA (TOTP):** Pure-Python RFC 6238 TOTP with encrypted secret storage and 8 single-use SHA-256-hashed recovery codes.

## 2. Database Changes (`db/migrations/versions/0005_user_auth_v2.py`)

Backward-compatible Alembic migration (no destructive table drops):
- Extended `users`: `full_name`, `email` (unique when set), `pending_approval`, `email_verified_at`, `updated_at`, `last_login_at`, `failed_login_attempts`, `locked_until`, `totp_secret_enc`, `totp_enabled_at`, expanded role check `('viewer','analyst','admin')`.
- Extended `sessions`: `id` (UUID for safe revocation UI), `ip_address`, `user_agent`, `remember_me`, `revoked_at`.
- Added tables: `password_reset_tokens`, `email_verification_tokens`, `mfa_recovery_codes`.
- Least-privilege PostgreSQL grants applied to `socmind_app`; `audit_log` remains strictly append-only (`REVOKE UPDATE, DELETE, TRUNCATE`).

## 3. Role Matrix (Enforced Server-Side)

| Capability | `admin` | `analyst` | `viewer` |
|-----------|---------|-----------|----------|
| View dashboards & demo data | Yes | Yes | Yes |
| View live telemetry (`/monitoring/*?data_mode=live`) | Yes | Yes | **403 Forbidden** |
| Import logs, triage alerts, manage incidents, run demo simulator | Yes | Yes | **403 Forbidden** |
| Manage own profile, password, sessions, 2FA | Yes | Yes | Yes |
| Manage users, approve registrations, change roles, revoke sessions, audit logs | Yes | **403 Forbidden** | **403 Forbidden** |

The last active administrator is protected against demotion or suspension (`409 LAST_ADMIN_PROTECTED`).

## 4. UI Routes

- `/login` — Email/username sign-in, show/hide password, Remember Me, optional 2FA code step, generic error messages
- `/signup` & `/register` — Public signup (disabled by default via `REGISTRATION_ENABLED=false`), password strength indicator, read-only `viewer` role only
- `/forgot-password` — Email reset request; reports honest `503 EMAIL_UNAVAILABLE` in production when SMTP is unconfigured
- `/reset-password` — Single-use expiring token reset form
- `/verify-email` — Single-use email verification form
- `/account` — Combined profile & security management view (`/profile` + `/settings/security`)
- `/admin/users` — Admin-only KPI summary, search/filter, create/approve/suspend/reactivate/role-change/revoke-sessions/reset with CSRF + explicit confirmation dialogs
- `/admin/audit-logs` — Filterable append-only authentication & admin audit log viewer

## 5. SMTP & Local Development Reset Flow

Configure in `.env` for production email delivery:
```env
SMTP_ENABLED=true
SMTP_HOST=smtp.example.com
SMTP_PORT=587
SMTP_USERNAME=<smtp-user>
SMTP_PASSWORD=<smtp-password>
SMTP_FROM_EMAIL=no-reply@example.com
SMTP_USE_TLS=true
```

**When SMTP is unconfigured:**
- **Production (`ENVIRONMENT=production`):** Password reset endpoints return `503 EMAIL_UNAVAILABLE` and never expose reset tokens. `LOCAL_DEV_RESET_PREVIEW=true` is rejected at startup by Pydantic validation. Use the owner-operated CLI (`python -m socmind_service.account_recovery`).
- **Local Development (`ENVIRONMENT=development` + `LOCAL_DEV_RESET_PREVIEW=true`):** Explicitly labeled non-production response includes a generated single-use reset link for local testing only (never logged).

## 6. Local Setup & Owner Admin CLI

```bash
# Run migrations locally
alembic -c db/alembic.ini upgrade head

# Create or update an administrator account interactively (masked password prompt)
python -m socmind_service.admin_bootstrap --username <handle> --full-name "<Full Name>" --confirm-project <API_INSTANCE_ID>
```

## 7. Azure Deployment & Rollback Plan (Held Pending Approval)

**Pre-deploy:** Take & restore-test a fresh `pg_dump -Fc` backup of PostgreSQL 16 and back up `/opt/socmind-ai/.env` (`chmod 600`).
**Deploy (after explicit approval):** Pull review branch, run `docker compose -f docker-compose.yml -f compose.azure.yml up -d --build --scale worker=1 migrate api worker web` (preserving `pgdata` and `caddy_data`).
**Rollback:** `git checkout <previous-commit>` and rebuild `migrate api worker web` (migration `0005_user_auth_v2` is backward-compatible; restore the `pg_dump` backup only if reverting schema columns).

## 8. Actual Verification Results

| Check | Status | Actual Output |
|-------|--------|---------------|
| Backend `pytest` (`test_auth_v2.py` + regression) | **PASS** | `105 passed` across repo (11 failed / 12 errors strictly in Linux-only POSIX `chmod`/`openssl`/home-dir tests on Windows; **0 auth failures**) |
| TypeScript (`npx tsc --noEmit`) | **PASS** | `TSC_EXIT=0` (0 errors) |
| ESLint (`npm run lint`) | **PASS** | `LINT_EXIT=0` (`No ESLint warnings or errors`) |
| Next.js production build (`npm run build`) | **PASS** | `40/40` static pages generated, 0 errors, 0 warnings |
| Disposable PostgreSQL 16 migration test (`upgrade head` → `downgrade 0004` → `upgrade head`) | **PASS** | Ran on Linux PG16 (`socmind_auth_val_16`, dropped on exit): `0013_github_account_wide` ↔ `0004_live_correlation_index` clean |
| All 12 Admin/RBAC/Audit/CSRF/Rate-Limit checks on Linux PG16 | **PASS** | **12/12 PASS** (`CHECK_1`–`CHECK_12`, rate limit `[401, 401, 401, 429]`, `14` audit entries, prod DB untouched) |
| Linux container OpenSSL availability | **PASS** | `OpenSSL 3.5.10 1 Dec 2026` confirmed inside `socmind-ai-api` |
| Playwright E2E (desktop/tablet/mobile) | **NOT RUN** | Not executed on this Windows laptop to preserve RAM |
