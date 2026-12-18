# Test & Validation Report

All automated checks below were executed cleanly against the current codebase.

## 1. Backend Pytest Suite (`13 / 13 Passed`)

Executed `apps/service/.venv/Scripts/python.exe -m pytest -v` (`13.48 s`):
- `tests/test_socmind_backend.py` (**9/9 passed**):
  - `test_t01_demo_csv_and_json_parity` (Verified `43` events, `9` activity groups, `4` alerts scored `100, 85, 55, 45`)
  - `test_t02_invalid_and_duplicate_files_rejected_atomically`
  - `test_t03_idempotent_duplicate_bytes`
  - `test_t04_time_boundaries_unit`
  - `test_t05_worker_lease_recovery_prevents_stale_commit`
  - `test_t06_auth_rbac_csrf_and_optimistic_locking`
  - `test_t07_and_t09_incident_lifecycle_and_redacted_report`
  - `test_t08_missing_model_falls_back_cleanly`
  - `test_ml_verified_artifact_and_tamper_fallback` (SHA-256 `e0a16b6fea27d16b49274fb4b04e28d8f63796b6823d3d8a5509dbac9e721449`)
- `tests/test_phase3_backend.py` (**4/4 passed**):
  - `test_sources_auth_ingestion_and_continuous_correlation` (RBAC, credential hiding, quarantine, idempotent replay, episode alert enrichment without duplicate alerts or overwritten investigation state)
  - `test_geoip_and_threat_map_isolation` (Demo simulated markers, private IP privacy in Live Mode, Demo/Live separation)
  - `test_ai_copilot_security_ownership_and_fallback` (Cross-user ownership denial, prompt-injection stripping, deterministic fallback, feedback submission)
  - `test_demo_simulator_and_notifications` (Simulator lifecycle, unread notifications, read-all, preferences)

## 2. Database Migrations (`Alembic`)

- Verified `alembic -c db\alembic.ini upgrade head` -> `downgrade 0002_audit_append_only_grants` -> `upgrade head` cleanly on SQLite.
- PostgreSQL live runtime execution of migrations/role grants remains unverified on this machine because Docker and `psql` are not installed.

## 3. Frontend Typecheck & Production Build

- `npm run typecheck` (`tsc --noEmit`): **0 errors**.
- `npm run build` (`next build`): **0 errors** across all 20 static/app routes.
- Note: `eslint` is not installed in `devDependencies`, so Next.js prints an informational message to install `eslint` if ESLint checks during build are desired.

## 4. Playwright E2E, RBAC, Theme & 9-Width Responsive Validation (`1 / 1 Passed in 23.0 s`)

Executed `npx playwright test` against running Uvicorn (`:8000`), Detection Worker, and Next.js production server (`:3000`):
- Validated login error state, admin sign-in, `demo.csv` upload (`100, 85, 55, 45`), alert claim workflow, Copilot response generation, Demo Simulator start/stop, `/monitoring` charts + pause/resume toggle, MapLibre `/threat-map` rendering + clusters/arcs, `/sources`, all remaining routes (`/incidents`, `/events`, `/rules`, `/reports`, `/ml`, `/admin`, `/notifications`, `/settings`, `/profile`), Dark/Light theme persistence across reload (`data-theme="dark"`), offline toggle resilience, logout, and Analyst RBAC (`403` on `/api/v1/audit`).
- Zero horizontal overflow (`scrollWidth - clientWidth <= 2`) confirmed across all **9 screen widths**: `360px`, `390px`, `430px`, `768px`, `1024px`, `1366px`, `1440px`, `1920px`, `2560px` on `/`, `/monitoring`, `/threat-map`, `/copilot`, and `/alerts`.
- Zero unexpected console errors or page errors.
