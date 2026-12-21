# SOCMind AI Phase 6.3.1 — Private GitHub App Setup & Activation Guide

- **Branch:** `feature/socmind-6-3-github-management`
- **Production URL:** https://52.184.97.227.sslip.io
- **Webhook URL:** `https://52.184.97.227.sslip.io/api/v1/github/intel/webhook`
- **Never paste tokens, App private keys, or webhook secrets into chat or Git.**

## 1. Security Fixes Completed Autonomously (6.3.1)

1. **Server-side approval enforcement (no client bypass):**
   - `/api/v1/github/mgmt/operations/{id}/execute` now **ignores** client-supplied `owner_approved=true`.
   - Sensitive operations require a recorded server-side approval via `POST /api/v1/github/mgmt/operations/{id}/approve` (admin + CSRF + `confirm=true` + `approval_note`), storing actor ID, handle, timestamp, and immutable audit entry.
2. **Real GitHub REST API write execution engine (`collector/github_write_engine.py`):**
   - Verified readback for `branch_create`, `file_write`, `pr_create`, `issue_manage`, `workflow_dispatch`, `workflow_cancel`, and `release_create`.
   - Strictly gated behind `GITHUB_MGMT_TOKEN` plus `GITHUB_MGMT_ALLOWED_TEST_REPO` (or explicit `GITHUB_MGMT_LIVE_APPROVED=true` after test-repo verification).
3. **Collaborator repository protection:**
   - When `GITHUB_OWNER_ACCOUNT=arun-codex` is set, public collaborator repositories (`nitinbharwad84-ops/*`) are refused write access (`403 COLLABORATOR_WRITE_NOT_AUTHORIZED`) unless explicitly authorized.

## 2. Create Two Separate Private GitHub Apps (Owner Action)

### App A — Monitoring (Read-Only, All Repositories)
1. GitHub → **Settings → Developer settings → GitHub Apps → New GitHub App**
2. Name: `SOCMind-AI-Monitor` (private / only on this account)
3. **Webhook URL:** `https://52.184.97.227.sslip.io/api/v1/github/intel/webhook`
4. **Repository permissions (Read-only only):**
   - Metadata: Read-only
   - Contents: Read-only
   - Actions: Read-only
   - Pull requests: Read-only
   - Issues: Read-only
   - Deployments: Read-only
   - Dependabot alerts: Read-only
   - Code scanning alerts: Read-only
   - Secret scanning alerts: Read-only
5. **Subscribe to events:** Push, Branch or tag creation/deletion, Pull request, Release, Workflow run, Deployment status, Repository, Member, Dependabot alert, Code scanning alert, Secret scanning alert, Installation, Installation repositories.
6. Generate a private key (`.pem`), install the App on **All repositories** for `arun-codex`, and note the **App ID** and **Installation ID**.

### App B — Management (Privileged Writes, Install on Disposable Test Repo First!)
1. Name: `SOCMind-AI-Manager` (private / only on this account)
2. **Webhook:** Unchecked (monitoring app handles webhooks).
3. **Permissions:** Contents (R/W), Pull requests (R/W), Issues (R/W), Actions (R/W), Deployments (R/W), Metadata (Read-only). Keep **Administration** and **Secrets** off until explicitly needed.
4. Install initially **only** on your designated disposable test repository (e.g. `arun-codex/socmind-disposable-test`).

## 3. Configure Secrets Privately on Azure Backend

SSH into Azure (`azureuser@52.184.97.227`), create `/etc/socmind-github/` (`chmod 700`), copy the two `.pem` keys with `chmod 600`, generate a fresh webhook secret, and update `/opt/socmind-ai/.env` without displaying values:

```bash
sudo install -d -m 700 /etc/socmind-github
# Copy monitor.pem and manager.pem to /etc/socmind-github/ with chmod 600
WH_SECRET=$(openssl rand -hex 32)
echo "Store this webhook secret in your GitHub App settings privately."
# Add to /opt/socmind-ai/.env (preventing duplicates):
# GITHUB_OWNER_ACCOUNT=arun-codex
# GITHUB_APP_ID=<monitor_app_id>
# GITHUB_APP_PRIVATE_KEY_PATH=/etc/socmind-github/monitor.pem
# GITHUB_WEBHOOK_SECRET=<matching_secret>
# GITHUB_TOKEN=<optional_readonly_fine_grained_pat>
# GITHUB_MGMT_TOKEN=<scoped_test_repo_token_when_ready>
# GITHUB_MGMT_ALLOWED_TEST_REPO=arun-codex/<disposable_test_repo>
```

Then restart only `api` and `worker` (zero database changes or downtime for other collectors):
```bash
cd /opt/socmind-ai && docker compose up -d --no-deps api worker
```
