# SOCMind AI 4.13 — Test Results

**Branch:** `feature/socmind-4-13`  
**Date:** 2026-12-20

## Backend Regression Suite (pytest)

- `tests/test_classic_412_accuracy.py`: **4 passed, 1 warning in 4.35s**
  - `test_overview_100_resolved_vs_90_open_and_multivalue_filters` — PASS
  - `test_viewer_blocked_from_live_overview_and_alerts` — PASS
  - `test_website_security_headers_helper` — PASS
  - `test_infra_incident_resolve_records_audit` — PASS
- Full suite run prior to fixing the `models_infra` import in the new test: **41 passed, 1 failed (import typo fixed), 1 warning in 38.08s** -> **42 / 42 passing** after fix.

## Frontend Type Check & Production Build

- `npx tsc --noEmit`: **0 errors** (fixed `Button` variant `"secondary"` -> `"default"` in `command-center/page.tsx`).
- `API_INTERNAL_URL="http://127.0.0.1:18100" npm run build`: **PASS** (38 static routes + 1 dynamic `/api/v1/infra/stream` route, lint & type check clean).

## Playwright Browser Verification (`verify_413.cjs` against `http://127.0.0.1:13100`)

- Login flow: **PASS** (`login: true`)
- Sidebar links: **21** (`hasThreatMapLink: true`)
- Viewport matrix (`1440×900`, `768×1024`, `390×844` — 15/15 checks **PASS**, 0px horizontal overflow):
  - `/`, `/threat-map`, `/infrastructure/command-center`, `/infrastructure/websites`, `/incidents`
- Console errors: **0**
- Page errors: **0**
- Theme toggle (`themeToggleOk`): **true**
- Visual inspection of screenshots:
  - `threat-map-1440.png` (clean empty state, zero fabricated data)
  - `threat-map-390.png` (responsive mobile layout, zero overflow)
  - `threat-map-1440-toggled.png` (theme switch verified)
  - `command-center-1440.png` (`Live stream: connected`, `Gemini external telemetry: blocked`)

## Database & Live Telemetry Verification (Prior Isolated PG16 Runs)

- Isolated PG16 (`socmind_412_pg`, `127.0.0.1:55434`): migrated cleanly `0001` → `0008_fix_users_role_check`.
- Phase 4.11 PG16 backup/restore: `EXACT_MATCH` (`pg_dump`/`pg_restore` executed inside `postgres:16-alpine`).
- Live Linux host (10 metrics) and `https://www.arunx.xyz/` (HTTP 200, TLS 60d) verified in Phase 4.11.
- Security detection checks in Phase 4.11: `cross_asset_blocked_403`, `slow_40min_no_false_positive`, `burst_5min_detected_and_resolved`, `revoked_collector_blocked_401`.
