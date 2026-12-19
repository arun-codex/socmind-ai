# SOCMind AI Phase 3.6 — Performance Evidence & Honest Limits

## 1. Host & WSL2 Resource Envelope (Measured)

| Resource | Measured Value | Practical Impact |
| :--- | :--- | :--- |
| CPU | `Intel(R) Core(TM) i5-6500 @ 3.20GHz` (`4C / 4T`) | WSL2 sees **`2` vCPUs** (`nproc=2`) |
| GPU | `Intel(R) HD Graphics 530` (`1024 MB`, no CUDA) | CPU-only ML / LLM |
| Host RAM | `7.88 GB` total (`0.51–0.69 GB` free with both stacks + local dev daemons running) | Windows expanded `C:\pagefile.sys` to **`14,602 MB` (`14.26 GB`)** |
| WSL2 RAM | `2.8 GiB` total (`1.5–1.8 GiB` available) / `2.0 GiB` swap | Limits parallel API/DB/Ollama headroom |
| Disk `C:` | `146 GB` total (`3.03–4.34 GB` free pre-load → **`1.40 GB` free** at 50k rows → **`0.23 GB` free** after pagefile expansion) | Halted 100k bulk load cleanly at 50,000 rows; skipped heavy write benchmarks & Playwright writes per user decision |
| WSL2 `ext4.vhdx` | `12.27 GB` (`11 GB` used inside `/`) | Did not grow further during read-only probes |

---

## 2. Phase 3.5 Cohort Reconciliation (`10,840` vs `8,660`)

Verified directly from `artifacts/phase-3.5/run_20261218_210845/exp_b_sustained.json`:

| Cohort | Value | Explanation |
| :--- | ---: | :--- |
| Warmup accepted (`30.0 s`) | `2,180` | Excluded from `send_times` timing map |
| Sustained accepted (`300.08 s`) | `8,660` | Sequential 10-event producer (`28.86 EPS`) |
| **Total accepted & DB reconciled** | **`10,840`** | `2,180 + 8,660 = 10,840` (`0` drops) |
| SSE subscriber 1 matched | `8,660` | Exact sustained cohort match (`0` reconnects) |
| SSE subscriber 2 matched | `8,660` | Exact sustained cohort match (`0` reconnects) |
| Total SSE timing samples | `17,320` | `2 clients × 8,660 sustained events` |

> **Limitation disclosed:** Raw per-event ID lists were not archived in Phase 3.5, so Phase 3.6 instrumented `bench_p36.py` to persist separate gzipped cohort arrays (`generated`, `scheduled`, `sent`, `acked`, `committed`, `processed`, `sse_c1`, `sse_c2`) for future runs.

---

## 3. Phase 3.6 Measured Results (`run_20261219_054957`, `API_WORKERS=1`)

### A. Partial Bulk Load (Safety-Halted at `50,000` Events)
- **Target:** `100,000` live events (`100 × 1,000`) through Caddy HTTPS (`https://localhost:8444/api/v1/ingest/batch`).
- **Actual:** Stopped safely by `c_free_gb < 2.0` guard at **`50,000` accepted live events** (`255` live alerts; PostgreSQL `socmind_p36` DB size **`57.79 MB`**; `C:` dropped from `3.17 GB` to `1.40 GB` free).
- **Pre-existing Phase 3.5 100k reference (preserved):** `372.89 EPS` (`268.18 s`) in `run_20261218_210845`.

### B. 100-Sample Isolated Read Latency at `50,000` Live Rows (`exp_a_50k_reads.json`)

| Route (`GET`, HTTPS + Auth) | Samples | Errors | P50 (ms) | P95 (ms) | Max (ms) | Target (`<500 ms P95`) |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `/api/v1/overview?data_mode=live` | 100 | 0.0% | `65.13` | **`108.63`** | `179.49` | **PASS** (at 50k) |
| `/api/v1/alerts?data_mode=live&limit=50` | 100 | 0.0% | `79.13` | **`203.52`** | `296.01` | **PASS** (at 50k) |
| `/api/v1/monitoring/stats?data_mode=live&range=24h` | 100 | 0.0% | `102.16` | **`175.77`** | `199.94` | **PASS** (at 50k) |
| `/api/v1/events?data_mode=live&outcome=failure&limit=50` | 100 | 0.0% | `50.76` | **`78.06`** | `210.46` | **PASS** (at 50k) |
| `/api/v1/monitoring/events?data_mode=live&limit=100` | 100 | 0.0% | `77.52` | **`197.79`** | `301.26` | **PASS** (at 50k) |
| `/api/v1/threat-map?data_mode=live&range=24h` | 100 | 0.0% | `35.40` | **`51.61`** | `745.99` | **PASS** (at 50k) |

`X-SOCMind-Instance` confirmed single worker `p36-api:1` served all `601` requests.

### C. `EXPLAIN (ANALYZE, BUFFERS)` Findings (`50,000` Live Rows)
1. **`events_filtered`** (`WHERE data_mode='live' AND outcome='failure' ORDER BY occurred_at DESC LIMIT 50`):
   - Plan: `Seq Scan on events` (`17.274 ms`, `37,500` rows matched, `12,500` filtered) → `top-N heapsort` in RAM (`32 kB`, `23.435 ms` total, `1,647` shared hit blocks, **`0` disk reads**).
   - **Recommended next index:** composite index `(data_mode, outcome, occurred_at DESC)` before scaling past 100k+ rows.
2. **`monitoring_severity`** (`WHERE data_mode='live' AND occurred_at >= NOW() - '24 hours' GROUP BY severity`):
   - Plan: `Seq Scan on events` (`17.747 ms`, `50,000` rows) → `Hashed Aggregate` (`24 kB` peak, `26.275 ms` total, `1,644` shared hit blocks, **`0` disk reads**).

---

## 4. Phase 3.6 Gates NOT RUN / UNVERIFIED (Host Resource Limit)

Per explicit user decision (*do not stop any running servers; skip remaining heavy benchmarks/Playwright writes while `C:` has `0.23 GB` free*):

| Experiment / Gate | Status | Reason |
| :--- | :--- | :--- |
| Full `100,000`-event Phase 3.6 reload (`exp_a_100k`) | **ABORTED at 50k** | `c_free_gb < 2.0` safety stop (`1.40 GB` free) |
| `exp_b` contended sequential (`API_WORKERS=1` vs `2`) | **NOT RUN** | Requires ~20k new rows + RAM/pagefile headroom |
| `exp_c` paced `11 × 10 = 110 EPS` (`300 s`, `API_WORKERS=1` vs `2`) | **NOT RUN** | Requires `36,300` rows/run + heavy I/O on `0.23 GB` free `C:` |
| `exp_e_mixed` concurrent Copilot + intake | **NOT RUN** | Deferred to protect host disk/RAM stability |
| Browser-rendered DOM delivery latency (`>=100` samples) & 5-run cold nav | **NOT RUN** | Launching headless Chromium risks pagefile growth on `0.23 GB` free `C:` |
| 3-trial repeats & 30-minute soak | **NOT RUN** | Resource/disk constrained |

**Note on multi-worker rate limiting:** `SlidingWindowLimiter` in `apps/service/socmind_service/security.py` is currently in-memory per process. Running `API_WORKERS=2` doubles effective per-process rate limits (while sessions, CSRF, revocation, and SSE tailing remain DB-backed and safe across processes).
