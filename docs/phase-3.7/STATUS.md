# SOCMind AI Phase 3.7 — Status & Handover Report

**Run ID:** `run_20261219_071102` · **Date:** 2026-12-19 · **Host Mode:** **`CONSTRAINED`** (`C:` free `0.13–1.81 GB` < `2.0 GB` safety guard, `0.19 GB` at finish)

---

## 1. Separate Readiness Decisions

| Decision | Outcome | Notes |
| :--- | :--- | :--- |
| **Sign-in & HTTPS** | **PARTIAL** | TLS chain verified on preserved P3.6 gateway (`https://localhost:8444/`, OpenSSL `Verify return code: 0 (ok)`). Normal browser trust **`BLOCKED`** (requires explicit approval). Backend cookie isolation, generic `401`, `429 Retry-After`, and owner-operated local recovery CLI all **`PASS`** (`16/16` SQLite). Live separate-profile browser sign-in & personal session pending private entry. |
| **University Demo** | **READY WITH LIMITATIONS** | Preserved `socmind_p36_20261219` preview is running and healthy at `https://localhost:8444/` (use `demo.csv` batch filter for exact `43 → [100, 85, 55, 45]` walkthrough). Limitations: untrusted local Caddy CA warning, Copilot runs deterministic **`Rules explanation`**, and live browser rehearsals/screenshots are deferred. |
| **Phase 3.7 Core (22 checks)** | **PARTIAL** | **`10` PASS**, **`3` BLOCKED** (`L01`, `L04`, `U03`), **`9` NOT RUN**, **`0` FAIL** — zero access-control, data-loss, or cross-project isolation regressions. |
| **Sustained Performance (6 extended)** | **UNVERIFIED** | `0/6` extended checks (`P01–P06`) executed under Constrained Mode (`C:` free `0.19 GB`, planning target `10–15 GB`). Historical Phase 3.6 `50k` read P95s (`51.61–203.52 ms`) and Phase 3.5 `28.86 EPS` sequential result remain dated references only. |
| **Local Language Model (Ollama)** | **DEFERRED** | `34/34` deterministic & test-double Copilot evaluation cases passed; **`0` real model turns** (user chose to skip install/download). |
| **Overall Phase 3.7** | **Core: PARTIAL · Extended: UNVERIFIED · LLM: DEFERRED** | All safe code, security fixes, recovery CLI, launcher, guard tests, and handover docs are complete without risking host disk exhaustion. |

---

## 2. Changed Files by Purpose

- **Security, Cookie Isolation & Account Recovery:**
  - `apps/service/socmind_service/security.py` — removed legacy `__Host-sid`/`socmind_sid` fallback when custom `COOKIE_NAME` is configured; added `SlidingWindowLimiter.retry_after()`.
  - `apps/service/socmind_service/routes.py` & `main.py` — returned HTTP `429` with `Retry-After` header & `retry_after_seconds` JSON field (and preserved `exc.headers` in `http_exception_handler`).
  - `apps/service/socmind_service/account_recovery.py` (**new**) — owner-operated interactive local password recovery CLI (`--confirm-project`, masked `getpass`, Argon2id, role preservation, single-user session revocation, sanitized audit log).
  - `apps/service/tests/test_phase37_security_recovery.py` (**new**) — 3 focused security & recovery tests (all passed).
- **Login, Privacy & Analyst UI Polish:**
  - `apps/web/src/components/features/login-screen.tsx` — teaching-lab workspace badge, password reveal button, duplicate-submit ref lock, distinct safe messages for invalid credentials / `429` countdown / API unavailable / expired / offline.
  - `apps/web/src/lib/types.ts` & `apps/web/src/lib/api.ts` — parsed `Retry-After` header onto `ApiError.retryAfterSeconds`.
  - `apps/web/src/store/use-soc-store.ts` & `apps/web/src/components/auth-provider.tsx` — `resetPrivateState()` clears live events & Copilot context on logout/expiry; tracks expired-session notice.
  - `apps/web/src/app/page.tsx` — highest-priority open alert shortcut to `/investigation?alert=<id>` + UTC refresh timestamp (`RiskGauge risk=` prop fix verified by `tsc`).
  - `apps/web/src/app/investigation/page.tsx` — `?alert=<id>` deep-link wrapped in `<Suspense>`.
  - `apps/web/src/app/alerts/page.tsx` — filter-scoped `sessionStorage` scroll restoration.
- **One-Click Launcher, Resource Guards & Isolation Contract:**
  - `Start-SOCMind.cmd`, `infra/compose.p37.yml`, `scripts/p37_preflight.ps1`, `scripts/p37_preview.ps1`, `scripts/p37_verify.ps1`, `scripts/test_p37_guards.ps1` (**all new**; `11/11` simulated guard tests passed).
- **Documentation & Evidence:**
  - `docs/phase-3.7/{QUICK_START,TROUBLESHOOTING,ROTATION_PLAN,PERFORMANCE,DEMO_AND_VIVA,STATUS}.md`
  - `artifacts/phase-3.7/run_20261219_071102/{acceptance_checklist.csv,manifest.json,summary.json,preflight.txt,guard_tests.log,smoke_verify.log,copilot_eval_reverify.log}`

---

## 3. Smallest Next Action per Blocker

1. **Disk headroom (`L01`, `U03`, `U01–U02`, `P01–P06`):** Free `10–15 GB` on `C:` (outside this run; e.g., manually review Docker build cache `2.354 GB` reclaimable / `apps/web/.next` `409.9 MB` / unrelated personal files — never delete `pgdata` or `caddy_data` volumes).
2. **Normal browser trust (`L04`):** Approve (or decline) Current-User `certutil` trust for Caddy's local root CA in `docs/phase-3.6/LOCAL_PREVIEW.md`.
3. **Phase 3.5 credential rotation (`A03` follow-up):** Approve executing `docs/phase-3.7/ROTATION_PLAN.md` on `socmind_p35_20261218`.
4. **Local LLM (`D03` real-model gate):** Keep deferred until hardware/disk permit explicit Ollama install.
