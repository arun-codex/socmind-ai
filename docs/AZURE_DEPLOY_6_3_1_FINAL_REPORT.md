# SOCMind AI 6.3.1 — GitHub App Auth Readiness & Azure Status Report

- **Branch:** `feature/socmind-6-3-github-management` (`main` untouched)
- **Current Azure Production Commit:** `22162de` (`0013_github_account_wide`, https://52.184.97.227.sslip.io)
- **Azure Redeploy of 6.3.1:** **HELD** pending owner deployment approval & GitHub App configuration

## 1. Completed Autonomous Engineering & Azure Preparation

1. **Renewable GitHub App installation credentials for the write engine (`collector/github_app_auth.py`, `routes_github_mgmt.py`):**
   - Verified `cryptography` and `PyJWT` are absent both locally and inside `socmind-ai-api-1`.
   - Implemented `sign_app_jwt_openssl()` using system `openssl dgst -sha256 -sign` (enforces non-symlink, `chmod 600` private key, zero extra dependencies, never exposes key bytes).
   - Wired `resolve_token_from_env()` into `routes_github_mgmt.py` so `GitHubWriteEngine` prefers renewable **GitHub App installation tokens** (`GITHUB_MGMT_APP_ID`, `GITHUB_MGMT_INSTALLATION_ID`, `GITHUB_MGMT_APP_PRIVATE_KEY_PATH`) over static `GITHUB_MGMT_TOKEN` PATs.
   - Server-side approval enforcement (`POST /approve` mandatory; client-supplied `owner_approved=true` ignored) and collaborator repository protection (`403 COLLABORATOR_WRITE_NOT_AUTHORIZED`) verified.
2. **Azure Private Credential Directory & Webhook Secret:**
   - Created `/etc/socmind-github/` (`chmod 700`) on Azure.
   - Generated a fresh 256-bit webhook secret directly on Azure at `/etc/socmind-github/webhook_secret` (`chmod 600`, never printed or logged).
3. **Fresh Azure PostgreSQL 16 Backup & Restore Verification:**
   - Dump: `/var/backups/socmind-ai/socmind_pre631_20261221T021132Z.sql` (`4,342,433` bytes, `chmod 600`)
   - Isolated restore (`socmind_restore_verify_631`): **`RESTORE_VERIFY=EXACT_MATCH`**
   - Live production counts: `alembic=0013_github_account_wide`, `users=3`, `alerts=5`, `infra_assets=33`, `infra_metrics=12088`, `endpoint_security_events=305`, `github_installations=1`, `github_repo_controls=25`.

## 2. Current Live Repository Counts

- **Public repositories discovered for `arun-codex`:** `25` (`22` owned + `3` collaborator public repos)
- **Private repositories discovered:** `0` (pending `SOCMind-AI-Monitor` App installation on Azure)
- **Live write operations executed:** `0` (pending `SOCMind-AI-Manager` App installation on a designated disposable test repository)

## 3. Remaining Owner Actions

1. Create **two private GitHub Apps** per [SOCMIND_6_3_1_GITHUB_APP_SETUP.md](SOCMIND_6_3_1_GITHUB_APP_SETUP.md):
   - `SOCMind-AI-Monitor` (read-only, **All repositories**, webhook URL `https://52.184.97.227.sslip.io/api/v1/github/intel/webhook`).
   - `SOCMind-AI-Manager` (scoped writes, **disposable test repository only** initially).
2. Upload the two `.pem` private keys privately to `/etc/socmind-github/monitor.pem` and `/etc/socmind-github/manager.pem` (`chmod 600`) on Azure.
3. Add `GITHUB_OWNER_ACCOUNT=arun-codex`, the App IDs, Installation IDs, key paths, and `GITHUB_WEBHOOK_SECRET` (copied privately from `/etc/socmind-github/webhook_secret`) to `/opt/socmind-ai/.env`.
4. Approve deploying the latest commit from `feature/socmind-6-3-github-management` to Azure and designate one disposable test repository for live read/write verification.
