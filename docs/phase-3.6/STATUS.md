# SOCMind AI Phase 3.6 — Final Status & Evidence Matrix

**Run ID:** `run_20261219_054957` · **Date:** 2026-12-19 · **Isolated Stack:** `socmind_p36_20261219` (`https://localhost:8444/`)

---

## 1. Four Independent Readiness Decisions

| Decision | Verdict | Evidence Basis |
| :--- | :--- | :--- |
| **1. University Demo** | **READY WITH LIMITATIONS** | `socmind_p36_20261219` healthy on `https://localhost:8444/`, `demo.csv` imported (`43` events, `4` alerts, `[100, 85, 55, 45]`), `/investigation` & `/benchmarks` built into production Next.js container, `34/34` deterministic Copilot eval, SQLite + PG16 `13/13` pytest, `eslint` & `tsc` clean. **Limitations:** untrusted local Caddy root CA warning in browser; live automated Playwright E2E/screenshots skipped due to `0.23 GB` free `C:` disk; Copilot runs verified rules mode (no LLM). |
| **2. Real Local Inference (Ollama)** | **BLOCKED** | Ollama not installed on Windows or WSL2; user explicitly approved skipping installation and model download to protect host disk/RAM (`1.5–1.8 GiB` WSL2 RAM, no CUDA GPU, `0.23 GB` free `C:` disk). Zero real model turns attempted. |
| **3. Sustained Performance (`110+ EPS`)** | **UNVERIFIED** | Partial `50,000`-row isolated reads passed `<500 ms` P95 (`51.61–203.52 ms` P95, `0.0%` errors across 600 requests). Full `100k` load halted safely at `50,000` rows (`1.40 GB` free `C:`). Paced `110 EPS`, `1 vs 2` API workers, browser-DOM latency, and 30-min soak are **NOT RUN**. Phase 3.5 remains `28.86 EPS` sequential contended. |
| **4. Phase 3.6 Overall** | **PARTIAL** | Engineering hardening, isolated HTTPS preview, scripts, UI pages, 34-case deterministic eval, PG16 verification, and 50k read probe completed cleanly. Full release blocked by **Ollama (`BLOCKED`)**, **sustained 110 EPS (`UNVERIFIED`)**, and **Phase 3.6 live Playwright screenshots (`NOT RUN`, disk-limited)**. |

---

## 2. Gate-by-Gate Verification Matrix

| Gate | Status | Actual Result |
| :--- | :--- | :--- |
| Preserve Phase 3.5 (`8443`), volumes, and unrelated port `3001` | **PASS** | `socmind_p35_20261218` healthy on `https://localhost:8443/`; zero volumes deleted; no `docker system prune` |
| Isolated Phase 3.6 HTTPS stack (`8444` / `8081`) | **PASS** | `6` containers running (`db`, `api`, `worker-1`, `worker-2`, `web`, `gateway`), `migrate` exited `0`; cookie `__Host-socmind-p36` |
| TLS diagnosis (exact cause + fingerprints) | **PASS** | Untrusted local Caddy CA (`Verify return code: 0 (ok)` via WSL2 OpenSSL; SHA-256 recorded in `LOCAL_PREVIEW.md`) |
| Repeatable PowerShell scripts (`p36_preflight`, `p36_preview`, `p36_verify`) | **PASS** | Tested with spaces in path; fixed `p36_preview.ps1` to preserve `--scale worker=2` and `p36_preflight.ps1` WSL probe quoting |
| Backend SQLite `pytest -v` (post-`os.getpid()` edit) | **PASS** | `13 passed, 1 warning (AnyIO BlockingPortal) in 18.08s` |
| PostgreSQL 16 `pytest -v` + Alembic + RBAC + `pg_dump`/`pg_restore` | **PASS** | `13 passed, 1 warning in 23.93s`; rev `0004_live_correlation_index`; `socmind_app` denied `UPDATE`/`DELETE` on `audit_log`; pre-load restore parity matched (`users=2,events=0,alerts=0,incidents=0,sources=1`) |
| `demo.csv` regression parity on `socmind_p36` | **PASS** | `43` demo events, `4` alerts, exact risks **`[100, 85, 55, 45]`** |
| Evidence-first Copilot deterministic & double eval (`eval_copilot_32.py`) | **PASS** | `34 / 34 PASS` (`0` failures); real Ollama turns: `0` (`BLOCKED`) |
| Frontend ESLint + TypeScript (`tsc --noEmit`) + Docker `next build` | **PASS** | `0` ESLint errors/warnings, `0` TS errors, Docker production `web` image built and running |
| Local GeoIP MMDB integration | **PASS** | `DBIP-Country-Lite` (`8,412,283` bytes, built `2026-12-01T02:37:53+00:00`) loaded read-only in `api` & `worker` |
| Read latency @ `50,000` live rows (`6 × 100` samples) | **PASS** | `0.0%` errors; P95 range `51.61–203.52 ms` (all `<500 ms`) |
| Full `100,000`-event Phase 3.6 load (`exp_a_100k`) | **ABORTED** | Safety stop at `50,000` events (`C:` dropped to `1.40 GB` free) |
| Paced `110 EPS`, `1 vs 2` API workers, `exp_e_mixed`, 30-min soak | **NOT RUN** | Skipped per user instruction (`0.23 GB` free `C:` disk; `pagefile.sys` `14.26 GB`) |
| Phase 3.6 Playwright E2E + desktop/mobile screenshots (`phase36_investigation.spec.ts`) | **NOT RUN** | Spec written, linted, and typechecked; execution skipped per user instruction to avoid Chromium memory/pagefile writes on `0.23 GB` free `C:` |
| GitHub push / public deploy / Phase 4 | **NOT DONE** | Explicitly prohibited by user |

---

## 3. Files Created or Modified in Phase 3.6

- **Backend:** `apps/service/socmind_service/{config.py,db.py,routes.py,main.py,copilot.py,routes_phase3.py}`, `docker-compose.yml`
- **Frontend:** `apps/web/src/lib/{types.ts,api.ts}`, `apps/web/src/components/features/copilot-panel.tsx`, `apps/web/src/components/layout/app-shell.tsx`, `apps/web/src/app/monitoring/page.tsx`, new `apps/web/src/app/{investigation,benchmarks}/page.tsx`
- **E2E & Scripts:** `apps/web/e2e/realtime_map_copilot.spec.ts` (label update), new `apps/web/e2e/phase36_investigation.spec.ts`, new `scripts/p36_{preflight,preview,verify}.ps1`
- **Docs & Evidence:** `docs/phase-3.6/{STATUS,LOCAL_PREVIEW,COPILOT,PERFORMANCE,VIVA}.md`, `artifacts/phase-3.6/run_20261219_054957/{manifest.json,summary.json,exp_a_50k_reads.json,copilot_eval_34.json,pg_verify_p36.log,...}`

---

## 4. Recommended Next Steps (Once Host Disk Is Freed)

1. Reclaim `C:` disk space safely (outside this agent run — e.g., target `>= 10–15 GB` free so `pagefile.sys` stops constraining WSL2/Docker).
2. Run the prepared Playwright suite (`apps/web/e2e/phase36_investigation.spec.ts` + 4 existing specs) and `measure_browser_latency.mjs` against `https://localhost:8444` using `get_spki.sh`.
3. Run `bench_p36.py` `exp_b` & paced `110 EPS` `exp_c` (`API_WORKERS=1` vs `2` via `switch_api_workers.sh`), plus add composite index `(data_mode, outcome, occurred_at DESC)` on `events`.
4. Only after disk (`>=10 GB` free) and RAM allow, explicitly install Ollama and evaluate a small quantized local model against the real-inference gate.
