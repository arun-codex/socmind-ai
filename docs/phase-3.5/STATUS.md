# Phase 3.5 Validation Status

- **Run ID:** `run_20261218_210845`
- **Repository Root:** `C:\User\New folder` (branch: `main`)
- **Host Resources:** Intel Core i5-6500 (4 cores / 4 threads), 8 GB RAM (`1.2 GB` free Windows / `2.8 GiB` WSL2 Ubuntu), `19.7 GB` free on `C:`, Intel HD Graphics 530 (no CUDA GPU)
- **Migration Head Observed:** `0003_phase3_realtime_map_copilot`

## Milestone 3.5.1 Baseline Gap Table

| Area | Previous Claim | Reproduced Baseline Behavior | Pending Phase 3.5 Work |
|---|---|---|---|
| Backend Tests | 13 pytest passed (SQLite + TestClient) | `PASS` (`13 passed, 1 AnyIO warning` in `artifacts/phase-3.5/run_20261218_210845/baseline/pytest.log`) | Run against real PostgreSQL 16 + dual worker processes + fix AnyIO warning if compatible |
| Frontend Build & Lint | `tsc` + `next build` (20 routes), ESLint missing | `tsc --noEmit` `PASS` (exit 0); `npm run lint` `MISSING` (`eslint` not installed) | Install local `eslint`, split Playwright test, check 9 widths + a11y + SW cache |
| Sustained Load | 416.91 EPS from 500-event TestClient microbenchmark | Historical microbenchmark only | True 100,000 stored events + 5-min ~110 EPS sustained run with 5 readers + 2 SSE tabs |
| Docker / PG16 / HTTPS | Unverified (`docker` missing on Windows host) | **WSL Ubuntu has Docker Engine `29.9.2` + Compose `v5.6.1`**; isolated stack not started yet | Start isolated Compose stack in WSL Ubuntu, fix `0003` `ddl.split(';')` bug, verify Caddy HTTPS + grants |
| Local AI Copilot | Deterministic fallback verified (`AI_ENABLED=false`) | Deterministic mode works (`ollama=MISSING` on host & WSL) | Install/connect local Ollama model (subject to user approval) + 20-question eval |
| Real GeoIP `.mmdb` | Offline fallback (`GEOIP_DB_PATH=""`) | Zero `.mmdb` files found locally; simulated Demo Geo works | Verify with real `.mmdb` (subject to user approval/license) or document `BLOCKED` + edge tests |

## Acceptance Matrix

| Check ID | Scope / Milestone | Environment / Mode | Status | Result / Evidence |
|---|---|---|---|---|
| `3.5.1-PY` | Backend pytest (`test_socmind_backend.py` + `test_phase3_backend.py`) | Windows venv · SQLite | `PASS` | `13 passed, 0 failed, 0 skipped` (`artifacts/phase-3.5/run_20261218_210845/baseline/pytest.log`) |
| `3.5.1-TS` | TypeScript check (`npm run typecheck`) | Windows Node `v24.22.1` | `PASS` | `0` errors (`artifacts/phase-3.5/run_20261218_210845/baseline/typecheck.log`) |
| `3.5.1-LINT` | `npm run lint` | Windows Node | `FAIL` | Missing `eslint` dependency (Phase 3.5.9 remediation) |
| `3.5.1-E2E` | Combined Playwright E2E + 9 widths | Windows Chromium -> `localhost:3000` | `PASS` | `1 passed, 0 failed` in `22.9s` (`artifacts/phase-3.5/run_20261218_210845/baseline/playwright.log`) |
| `3.5.2-COMPOSE` | Isolated WSL Compose (`postgres:16-alpine`, `caddy:2.8-alpine`, `api`, `worker`, `web`) | WSL Docker Compose · Production env | `PASS` | Built with `.dockerignore`; `db`, `api` healthy, `migrate` exit `0` |
| `3.5.2-HTTPS` | Caddy HTTPS (`https://localhost:8443`), `__Host-sid`, CSRF, Origin, SSE, restart persistence | Windows -> Caddy TLS (`caddy-root.crt`) | `PASS` | `worker-src 'self' blob:` CSP verified; `demo.csv` `[100,85,55,45]`, notes & incident survived restart |
| `3.5.2-PG-PYTEST` | Backend `pytest` against PostgreSQL 16 (`TEST_DATABASE_URL`) | Docker Python 3.13 -> Postgres 16 | `PASS` | `13 passed, 0 failed, 1 warning` (`artifacts/phase-3.5/run_20261218_210845/pytest_postgres.log`) |
| `3.5.3-MIGRATIONS` | Fresh `0001->0003->0002->0003` + Phase 2 (`0002`) data upgrade to `0003` | PostgreSQL 16 | `PASS` | Fixed `0003` `DO $$` split & symmetric `downgrade()`; Phase 2 IDs/scores preserved |
| `3.5.3-GRANTS` | Least-privilege `socmind_app` role enforcement | PostgreSQL 16 `psql` | `PASS` | `audit_log` has `INSERT, SELECT` only; `UPDATE`/`DELETE`/`TRUNCATE`/`CREATE`/`ALTER` denied |
| `3.5.4-WORKERS-SSE` | Dual workers (`worker=2`), race dedup, out-of-order/lateness, closed-alert policy, 2 SSE tabs, `Last-Event-ID` + `resync`, logout revoke, `demo.json` | Docker Compose + Caddy HTTPS (`:8443`) + PG16 | `PASS` | Scoped watermark per source (`realtime.py`); zero dup alerts, `409` stale lock, SSE replay/resync verified |
| `3.5.5-COLLECT` | Continuous `linux_auth` file forwarder (`append`, disable/retry, rotate, truncate), secret stripping, key rotation | Caddy HTTPS (`:8443`) -> `live` pipeline | `PASS` | Exercised `linux_auth`, `app_auth`, `web_access`, `firewall`, `ingest_api`; fake secret absent from DB/exports |
| `3.5.6-GEOIP` | Real `DBIP-Country-Lite` `.mmdb` + private/loopback/link-local/doc/reserved/IPv6/malformed + `(0.0,0.0)` + missing fallback | Local + Compose HTTPS (`8443`) | `PASS` | Zero coordinates never invented; zero-coord preserved; map counts match alerts query |
| `3.5.7-COPILOT` | 20-question accuracy/privacy/abstention eval + read-only tools + rate limit (`429`) + provider fallback doubles | Deterministic + mock failure servers | `PASS` | `20/20` passed (`eval_m356_m357.py`); `Ollama` local LLM remains `BLOCKED` (not installed / model unapproved) |
| `3.5.7-ML` | Scikit-learn Random Forest vs rules-only + SHA-256 tamper/missing fallback + held-out reconciliation | Verified artifact `socmind-random_forest-v1` | `PASS` | Held-out P@10 `0.5333 -> 0.6500`; works independently when `AI_ENABLED=false` |
| `3.5.8-EXP-A` | 100k+ scale load (`100,000` live events, `141,143` stored) + 100-sample read latency (`< 500 ms` P95) + 250-row cursor pagination | Compose PG16 + HTTPS (`:8443`) | `PASS` | Load `372.89 EPS` (`0` failed); read P95 after SQL/GROUPING SETS opt: `48.08–347.00 ms` across all 6 routes; `250` unique paginated rows |
| `3.5.8-EXP-B` | 5-min (`300.08 s`) sustained sequential 10-event forwarder + 5 concurrent readers + 2 SSE tabs + DB reconciliation | Compose PG16 + HTTPS (`:8443`) | `PASS (Contended)` | `10,840/10,840` reconciled (`0` drops); `28.86 EPS` sequential forwarder contended with 5 readers; `17,320` SSE matches P50 `326.87 ms` / P95 `667.47 ms`; bounded RAM |
| `3.5.8-LEASE` | Worker lease reclaim (`attempts=1 -> 2`) & live `docker kill worker-2` crash resilience | Compose `worker=2` + PG16 | `PASS` | Lease reclaimed (`[100,85,55,45]`); live batch after kill finished `1` alert (`risk=75`) with zero duplicates |
| `3.5.9-LINT-TS-BUILD` | `npm run lint` (`eslint@9.39.1`), `npm run typecheck`, `npm run build` (`next build`) | Windows Node `v24.22.1` | `PASS` | `0` ESLint warnings/errors, `0` TS errors, `20/20` Next.js routes built (`12.2 s`) |
| `3.5.9-E2E` | Modular Playwright (`auth_rbac`, `triage_workflow`, `realtime_map_copilot`, `responsive_sw_a11y`), 9 widths, SW isolation, a11y, SPKI TLS | Chromium -> Caddy HTTPS (`:8443`) | `PASS` | `4/4 passed` (`52.8 s`); `0` console/page/5xx errors; 14 screenshots captured |
| `3.5.10-BACKUP` | `pg_dump -Fc` -> `pg_restore` into `socmind_p35_restore` + count parity + `socmind_app` role audit denial | PG16 `psql` (`7.72 MB` dump) | `PASS` | Exact match (`152,189` events, `5,048` alerts, `69,774` links, `5` incidents, `8` notes, `129` audit); `audit_log` UPDATE denied |
| `3.5.11-FINAL-PY` | Post-final-edit backend `pytest` on SQLite and PostgreSQL 16 + Alembic `0001..0004` | Windows SQLite + Docker PG16 | `PASS` | SQLite: `13 passed, 1 AnyIO warning` (`17.95 s`); PG16: `13 passed, 1 warning` (`29.65 s`) |

## Overall Phase 3.5 Status: `PARTIAL`

- **Production Readiness / Local University Demo:** **READY** (`Demo Mode` & `Live Mode` isolated, deterministic `demo.csv`/`demo.json` parity `[100,85,55,45]`, PostgreSQL 16 + Caddy HTTPS + least-privilege grants, DB-IP Country Lite `.mmdb`, grounded Copilot, backup/restore verified).
- **Why `PARTIAL`:** `ollama` local LLM inference remains **`BLOCKED`** (not installed and downloading/installing Ollama + model was unapproved by user), so real local LLM inference could not be executed; Copilot operates in verified deterministic mode with provider failure doubles verified.
- **Phase 4 Recommendation:** Install Ollama + pull a small quantized model on GPU/higher-RAM hardware if LLM prose synthesis is desired, add multi-worker Uvicorn/Gunicorn for higher concurrent read+ingest loads, and evaluate City-level GeoIP if city precision is needed beyond CC-BY 4.0 Country Lite.

