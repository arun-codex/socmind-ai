# SOCMind AI Phase 6.2 — Advanced GitHub Security Intelligence

- **Branch:** `feature/socmind-6-2-github-intelligence` (based on `af8d0a6`)
- **Azure deployment / `main` merge:** **NOT performed** (review branch only)
- **GitHub repository settings / App installation:** **NOT modified**

## 1. Initial Repository Accessibility Check (Read-Only)

| Repository | HTTP Status | Visibility | Default Branch |
|---|---|---|---|
| `arun-codex/socmind-ai` | `200` | Public | `main` |
| `arun-codex/CyberTube` | `200` | Public | `main` |
| `arun-codex/portfolio` | `200` | Public | `main` |
| `arun-codex/Cybersecurity-Journey` | `200` | Public | `main` |
| `arun-codex/project-2027` | `404` | Private / not found | Unknown without auth |

## 2. Architecture & Extended Components

Reuses existing `InfraAsset` (`asset_type="github_repo"`), `GitHubRepositoryState`, `GitHubWebhookDelivery`, `LogSource`, `Asset`, `Alert`, `sse_broker`, and `record_audit`.

- **Migration `0011_github_intelligence.py` & models (`models.py`):**
  - `github_events` — sanitized event log (no source code, exposed secret values, or raw logs).
  - `github_security_alerts` — normalized Dependabot, Code Scanning, and Secret Scanning metadata.
  - `github_sync_checkpoints` — per-repo cursor, visibility, `auth_status`, `rate_limit_remaining`, permissions, and errors.
- **Backend API & Webhook Processor (`routes_github_intel.py`):**
  - `GET /api/v1/github/intel/capabilities` — honest matrix explicitly marking GitHub account login history and enterprise audit logs as unavailable on personal accounts without Enterprise plan.
  - `GET /api/v1/github/intel/overview` — KPIs, severity breakdown, repo auth/rate-limit health.
  - `POST /api/v1/github/intel/repos` (admin + CSRF) — enroll authorized `owner/repo`.
  - `DELETE /api/v1/github/intel/repos/{id}` (admin + CSRF) — remove enrollment.
  - `GET /api/v1/github/intel/repos/{id}/check` — live connection & permission check (`ok | public_only | expired | rate_limited | not_found | error`).
  - `GET /api/v1/github/intel/events` & `/alerts` — filterable by repo, category, severity, state, search.
  - `POST /api/v1/github/intel/webhook` — HMAC-SHA256 constant-time verification (`hmac.compare_digest`), `X-GitHub-Delivery` replay/dedup, automated evidence-based detection:
    - Secret scanning alert → `kind="security"`, `severity="high"`, MITRE `T1552.001` (raw secret value NEVER stored).
    - Critical/high Dependabot alert → `kind="security"`, MITRE `T1190`.
    - Unexpected visibility change (`publicized`/`privatized`) → `kind="security"`, `severity="high"`, MITRE `T1530`.
    - Sensitive `.github/workflows/` push modification → `kind="security"`, `severity="medium"`, MITRE `T1195.002`.
    - Primary branch deletion (`main`/`master`) → `kind="security"`, `severity="high"`, MITRE `T1485`.
    - Collaborator/permission change → `kind="security"`, `severity="medium"`, MITRE `T1098`.
    - Repeated workflow failures (3× in 1h) → `kind="operational"`, `mitre_attack: []` (explicitly distinguished from cyberattacks).
- **Autonomous Poller (`collector/github_intel_poller.py`):**
  - Designed to run independently on Azure (even when Kali is offline) with fine-grained read-only PAT or GitHub App token.
  - Handles `401` expiry, `429`/`403` rate-limit backoff, and metadata-only workflow extraction.
- **Dashboard (`apps/web/src/app/infrastructure/github/page.tsx`):**
  - 8 tabs preserving existing SOCMind classic design and themes: **Overview**, **Repositories**, **Live Activity Logs**, **GitHub Actions**, **Security Alerts**, **Pull Requests**, **Access and Audit**, **Deployments**.
  - Includes KPI strip, repo/severity filters, search, CSV export, enroll/check/remove controls, and honest capability matrix.

## 3. Recommended Minimum Read-Only GitHub Permissions

For a GitHub App or fine-grained PAT (`GITHUB_TOKEN` on Azure backend only — never in Git or frontend):
- `Metadata`: Read-only
- `Contents`: Read-only
- `Actions`: Read-only
- `Pull requests`: Read-only
- `Issues`: Read-only
- `Deployments`: Read-only
- `Dependabot alerts`: Read-only
- `Code scanning alerts`: Read-only (when enabled)
- `Secret scanning alerts`: Read-only (when enabled)

## 4. Webhook Setup (Owner-Operated)

- **Payload URL:** `https://52.184.97.227.sslip.io/api/v1/github/intel/webhook` (after approved Azure deployment)
- **Content type:** `application/json`
- **Secret:** Store matching value only in Azure backend `.env` as `GITHUB_WEBHOOK_SECRET`
- **Events:** Push, Branch/tag creation & deletion, Pull requests, Releases, Workflow runs, Deployments, Repository, Member, Dependabot/Code/Secret scanning alerts.

## 5. Azure Deployment & Rollback Plan

- Deploy branch `feature/socmind-6-2-github-intelligence` after explicit owner approval.
- Back up PostgreSQL first; run `migrate` through `0011_github_intelligence`; recreate `api`, `worker`, `web`.
- Rollback: revert container images to previous approved commit without dropping `github_*` tables.
