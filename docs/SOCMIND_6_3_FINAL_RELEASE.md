# SOCMind AI Phase 6.3 — Final Release Preparation & Rollback Plan

- **Branch:** `feature/socmind-6-3-github-management` (based on `7ac5bf7`)
- **Azure Production Baseline:** `b764933` (`https://52.184.97.227.sslip.io`, migration `0009_edge_intelligence`)
- **Target Migration Head:** `0012_github_management` (`0009` → `0010` → `0011` → `0012`)
- **Azure Deployment / `main` Merge:** **HELD** pending explicit owner approval
- **Live Destructive GitHub Operations:** **NONE**

## 1. Integrated Release Scope

- **Phase 5.9 (`b764933`, already live on Azure):** Kali host health & sanitized journal logs (`socmind-kali-host-prod.service`), SIEM publisher (`socmind-siem-publisher-prod.service`), Golu Wi-Fi (`wlan0`), Azure VM, Docker, website probes, Airtel Direct Syslog, and threat map preserved intact.
- **Phase 6.0 (`91c9e34`):** Advanced Network Access Control API (`routes_nac.py`), migration `0010_network_access_control`, `nac_edge_agent.py`, **Access Control** tab on `/infrastructure/networks` (`auto_block_enabled: false`, gateway/workstation auto-protected).
- **Phase 6.1 / 6.1.1 (`3dba479`, `af8d0a6`):** Durable SQLite outbox for Phase 5.9 SIEM publisher (verified E2E), before/after router policy verification adapter (`airtel_nac_adapter.py`), `PauseTracker`, SHA-256 cert pin helper. Unverified Airtel native write enforcement remains **disabled**.
- **Phase 6.2 (`7ac5bf7`):** GitHub Security Intelligence (`routes_github_intel.py`, migration `0011_github_intelligence`, `github_intel_poller.py`, 8-tab dashboard).
- **Phase 6.3 (this branch):**
  - **Speculative MITRE ATT&CK mappings removed** from ordinary GitHub repository changes and vulnerability alerts (`mitre_attack: []` with explicit `mitre_reason`).
  - **Separate read-only vs. management credentials:** `GITHUB_TOKEN` (read-only) vs. `GITHUB_MGMT_TOKEN` / GitHub App installation token auto-renewal (`collector/github_app_auth.py`).
  - **Migration `0012_github_management` & `routes_github_mgmt.py`:** Audited operation planning with `review/*` default branch, `diff_preview`, `expected_impact`, unique replay nonce, expiry, admin + CSRF + `confirm: true`, `owner_approved: true` gate for sensitive actions (`merge_main`, `production_deploy`, `repo_delete`, `file_delete`, `workflow_edit`, `branch_protection_edit`, `secret_update`, `collaborator_change`), irreversible action protection (`repo_delete`, `secret_update`), and **Management** tab on `/infrastructure/github`.
  - **Honest credential refusal:** Returns `409 MGMT_CREDENTIAL_NOT_CONFIGURED` when `GITHUB_MGMT_TOKEN` is absent and `409 DISPOSABLE_TEST_REQUIRED` until verified against a disposable owner-authorized test repo. Never simulates success.

## 2. Deployment Procedure (Owner-Approved Only)

1. **Back up Azure PostgreSQL & configs** (same verified procedure as 5.9):
   ```bash
   # pg_dump to /var/backups/socmind-ai/socmind_pre63_<STAMP>.sql (chmod 600)
   # verify restore into disposable DB before upgrading
   ```
2. **Fetch & checkout pinned release commit on Azure `/opt/socmind-ai`:**
   ```bash
   git fetch origin feature/socmind-6-3-github-management
   git checkout --detach <PINNED_COMMIT>
   docker compose build migrate api worker web
   docker compose run --rm migrate
   docker compose up -d --no-deps api worker web
   curl -sf https://52.184.97.227.sslip.io/api/v1/health
   ```
3. **Verify Alembic version:** `0012_github_management`.
4. **Verify existing collectors remain untouched:** `azure-vm-prod`, `azure-docker-prod`, `golu-wifi-wlan0`, `socmind-kali-host-prod.service`, `socmind-siem-publisher-prod.service`, and `socmind-ai-syslog-1`.

## 3. Rollback Procedure

```bash
cd /opt/socmind-ai
git checkout --detach b764933
docker compose build api worker web
docker compose up -d --no-deps api worker web
curl -sf https://52.184.97.227.sslip.io/api/v1/health
```

Do **not** drop `0010`/`0011`/`0012` tables during application rollback; restore PostgreSQL from the pre-6.3 backup only if database corruption occurs.

## 4. Remaining External Limitations

- **Airtel `AAP4221ZY_R_1.11` native router enforcement:** Pending independent certificate trust (`SOCMIND_ROUTER_CA_BUNDLE`), interactive owner login, and designation of one non-critical test device.
- **GitHub private repo / live write verification:** Pending backend-only `GITHUB_TOKEN` (read-only) and `GITHUB_MGMT_TOKEN` / GitHub App credentials plus a disposable owner-authorized test repository.
- **`arun-codex/project-2027`:** Returned HTTP `404` without auth (private or renamed).
- **Gemini external telemetry:** Remains disabled (`ai_enabled: false`, `allow_external_data: false`).
