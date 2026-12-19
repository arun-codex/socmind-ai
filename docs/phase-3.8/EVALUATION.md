# SOCMind AI Phase 3.8 — Offline Verification & Evaluation Report

## 1. Execution Summary (`run_20261219_091700`)

| Layer | Status | Result | Real Google Calls |
| :--- | :--- | :--- | ---: |
| Backend SQLite suite (original + P3.7 + P3.8) | **PASS** | `21` tests executed (see `pytest_sqlite.log`) | `0` |
| Existing Copilot deterministic & double eval | **PASS** | `34 / 34` (`eval_copilot_32.py`) | `0` |
| Phase 3.8 fixture fact oracles (`A`–`D`) | **PASS** | `4 / 4` exact (`F1`–`F4`) | `0` |
| Phase 3.8 offline matrix (`4 × 2 langs × 2 levels`) | **PASS** | `16 / 16` (`mode="local"`, `served_by="deterministic"`) | `0` |
| Phase 3.8 mock reference turns (`A1`–`D2`) | **PASS** | `8 / 8` validated + idempotent replay (mock transport) | `0` |
| Phase 3.8 negative & failure-injection checks | **PASS** | Disabled start, Live/untrusted exclusion (`0` dispatches), `8` invalid outputs rejected, `429`/`302`/`timeout` fallback (`1` attempt, zero retries) | `0` |
| Frontend ESLint + TypeScript (`tsc --noEmit`) | **PASS** | `0` errors, `0` warnings | `0` |
| **Real Gemini smoke turn (`G01–G04`)** | **BLOCKED** | Awaiting fresh privately supplied API key & approval for 1 call | **`0`** |
| **Expanded 8-turn real comparison (`E01–E02`)** | **NOT RUN** | Optional; requires explicit evaluation budget | **`0`** |

> **Honesty notice:** Zero mock responses or deterministic fallbacks are counted as real Gemini inference. Real provider acceptance remains `0 / 1` attempted until authorized with a fresh key.

---

## 2. Canonical Built-In Fixture Oracles (Verified Locally)

| Case | Source | F1 (Group Failures) | F2 (From First R1 to Success) | F3 (Rules) | F4 (Score Math) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **A** | `.10` | `5` failures, `1` account, `80 s` span | `true`, **`18 s`** | `["R1", "R3"]` | `75 + 10 = 85` |
| **B** | `.40` | `10` failures, `5` accounts, `9 s` span | `true`, **`6 s`** | `["R1", "R2", "R3"]` | `75 + 10 + 10 + 5 = 100` |
| **C** | `.30` | `5` failures, `5` accounts, `38 s` span | `false`, `null` | `["R2"]` | `55 = 55` |
| **D** | `.20` | `5` failures, `1` account, `120 s` span | `false`, `null` | `["R1"]` | `45 = 45` |

---

## 3. Side-by-Side Example (Case A, `85` Points — Local vs Mocked Gemini)

- **Local explanation (always available offline):**
  - *Observation:* `5` sign-in attempts failed across `1` account(s) in `80` seconds. A sign-in succeeded `18` seconds after the qualifying `R1` threshold.
  - *Why 85:* `75 + 10 = 85`. `R3` contributes `75`, critical `payroll` asset adds `10`. `R1` is not double-counted. Risk score is a review priority, not a probability of compromise.
  - *Uncertainty:* These login events alone cannot confirm account takeover; a legitimate password retry remains possible.
- **Validated Gemini contribution (mock transport, `en`/`beginner`):**
  - *Focus:* `success_after_failures`
  - *Check:* `verify_signin` (cites `["F2"]`)
  - *Question:* `"Was this successful sign-in expected by the account owner?"`
  - *Assessment:* `needs_review` (`confirmed` and `benign` are rejected locally)

---

## 4. Known Limitations

1. **No real Gemini live call executed yet** (`G01–G04` `BLOCKED` pending fresh key — earlier key pasted in chat must be rotated/revoked).
2. **Phase 3.8 container build, PG16 run of new tests, and Playwright E2E** are deferred in Constrained Mode (`0.38 GB` free host RAM; `4.59 GB` free `C:` disk).
3. **In-memory preview/idempotency/run-cap state** in `gemini_policy.py` is process-local (daily cap queries durable `ai_usage` table in DB). Before scaling to `API_WORKERS > 1`, move preview tokens and run counters to PostgreSQL.
4. **Regex question safety** is supplemented by strict length/format/number/certainty checks, and safe local question fallbacks remain available whenever confidence is insufficient.
