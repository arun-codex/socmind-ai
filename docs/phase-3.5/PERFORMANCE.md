# SOCMind AI Phase 3.5 — Performance & Scale Validation

## 1. Test Environment & Hardware Constraints
- **Workstation:** `Intel(R) Core(TM) i5-6500 CPU @ 3.20GHz` (4 cores / 4 threads), 8 GB host RAM (`~1.2 GB` free Windows host; `2.843 GiB` allocated to WSL2 Ubuntu), `19.7 GB` free on `C:`, Intel HD Graphics 530 (no CUDA GPU).
- **Runtime Stack:** Isolated Docker Compose stack (`socmind_p35_20261218`) inside WSL2 Ubuntu (`postgres:16-alpine`, `caddy:2.8-alpine` HTTPS reverse proxy on `:8443`, single-process `uvicorn` FastAPI `api`, dual `worker` replicas, Next.js `web`).
- **Rule:** All metrics below are real measurements recorded through Caddy HTTPS (`https://localhost:8443`) against PostgreSQL 16; no synthetic extrapolations or unmeasured claims.

---

## 2. Experiment A — 100,000+ Stored Events Ingestion & Read Latency

### 2.1 Ingestion Optimization (`372.89 EPS`)
- **Unoptimized baseline (`exp_a_before_optimization.json`, ~40k rows):** `25,000` events across 25 batches of 1,000 took `180.4 s` (`138.58 EPS`). Profiling (`EXPLAIN ANALYZE`, `cost=1802.98`, `2.137 ms` per window) identified missing partial composite index `idx_events_live_window` on `(source_id, source_ip, asset_ref, occurred_at)` plus N+1 GeoIP and correlation window queries per batch.
- **Remediation:** Added migration `0004_live_correlation_index` (`idx_events_live_window`, `idx_alerts_mode_risk`) and SQL batch prefetching in `geoip.py` (`resolve_ip_locations_batch`), `routes_phase3.py` (`_ingest_records`), and `realtime.py` (`correlate_source_events`).
- **Post-optimization 100,000-event load (`exp_a_100k.json`):** `100,000` unique live events loaded across 100 batches of 1,000 in **`268.18 s`** (**`372.89 EPS`**, **`0` failed batches**; 1,000-event batch latency P50 **`2491.07 ms`**, P95 **`3574.53 ms`**).

### 2.2 Read Endpoints at `141,143` Stored Events / `4,676` Alerts (`100` Samples per Route)

| Endpoint | Before Read Opt (P50 / P95 ms) | After Read Opt (P50 / P95 / Max ms) | Errors | Target (`P95 < 500 ms`) |
|---|---:|---:|---:|---|
| `GET /api/v1/overview?data_mode=live` | `8408.79` / `9114.74` | **`108.85`** / **`231.78`** / `267.59` | `0.0%` | **PASS** (SQL `GROUP BY` minute & severity agg) |
| `GET /api/v1/alerts?data_mode=live&limit=50` | `20.39` / `33.32` | **`21.33`** / **`48.08`** / `87.23` | `0.0%` | **PASS** |
| `GET /api/v1/monitoring/stats?data_mode=live&range=6h` | `780.93` / `1138.05` | **`250.34`** / **`347.00`** / `494.11` | `0.0%` | **PASS** (PostgreSQL `GROUPING SETS`) |
| `GET /api/v1/events?data_mode=live&outcome=failure&limit=50` | `107.82` / `193.18` | **`75.35`** / **`140.40`** / `229.35` | `0.0%` | **PASS** |
| `GET /api/v1/monitoring/events?data_mode=live&limit=100` | `99.41` / `385.64` | **`120.19`** / **`202.10`** / `412.56` | `0.0%` | **PASS** |
| `GET /api/v1/threat-map?data_mode=live` | `307.78` / `547.20` | **`50.12`** / **`77.83`** / `168.69` | `0.0%` | **PASS** (SQL Geo aggregation) |

- **Keyset/Cursor Pagination Check:** 5 consecutive pages of `limit=50` on `/api/v1/events?data_mode=live` returned **`250` unique `event_ref` rows** (`0` gaps, `0` duplicates).
- **Container Footprint (`141,143` events, idle post-read):** `db-1` `170.2 MiB`, `api-1` `98.53 MiB`, `worker-1` `59.59 MiB`, `worker-2` `59.60 MiB`, `web-1` `41.21 MiB`, `gateway-1` `14.75 MiB`.

---

## 3. Experiment B — 5-Minute Sustained Load + 5 Concurrent Readers + 2 SSE Clients

Executed against the `141k+`-row PostgreSQL 16 database (`exp_b_sustained.json`):
- **Shape:** `30.0 s` warmup (`2,180` events accepted) + **`300.08 s`** sustained window sending sequential `10`-event micro-batches from one ingest client while **5 concurrent reader threads** polled API endpoints and **2 SSE client streams** received live events.
- **Ingestion & Loss Reconciliation:**
  - Sustained accepted: **`8,660`** events (`0` failed batches; **`28.86 EPS`** sustained with sequential `10`-event HTTPS roundtrips under heavy read contention).
  - Total accepted (`warmup + sustained`): **`10,840`** events; PostgreSQL `COUNT(*)` for the test `source_id`: **`10,840`** (**`0` dropped events**).
  - Sequential 10-event batch latency under contention: P50 **`332.25 ms`**, P95 **`669.84 ms`**, max `1298.20 ms`.
- **SSE Delivery & Latency (`client_send_to_sse_receipt_ms`, distinct from browser DOM render):**
  - Client 1 matched: **`8,660 / 8,660`** (`0` reconnects).
  - Client 2 matched: **`8,660 / 8,660`** (`0` reconnects).
  - Across `17,320` samples: P50 **`326.87 ms`**, P95 **`667.47 ms`**, max `1510.62 ms` (well below `< 2000 ms` target).
- **Concurrent Reader Latencies During Sustained Load (`0.0%` errors across all 5 readers):**
  - `overview`: `198` samples, P50 `818.59 ms`, P95 `1698.53 ms`
  - `alerts`: `213` samples, P50 `753.16 ms`, P95 `1504.36 ms`
  - `monitoring_stats`: `198` samples, P50 `813.44 ms`, P95 `1807.38 ms`
  - `events_filtered`: `202` samples, P50 `793.15 ms`, P95 `1812.20 ms`
  - `threat_map`: `214` samples, P50 `725.64 ms`, P95 `1530.06 ms`
- **Bounded Memory Across 5 Minutes (`start -> mid -> end`):**
  - `api-1`: `441.8 MiB` -> `119.3 MiB` -> `124.3 MiB` (no memory growth/leak)
  - `worker-1` / `worker-2`: `59.62 MiB` -> `59.64 MiB` -> `59.42 MiB`
  - `db-1`: `175.6 MiB` -> `181.1 MiB` -> `195.1 MiB`
- **Measured Bottleneck Disclosure:** When 5 continuous reader threads scan `141k+` PostgreSQL rows simultaneously with a single-worker `uvicorn` API process inside a 4-core / `2.843 GiB` WSL2 VM, sequential 10-event HTTPS batches (`28.86 EPS`) and reader P95 (`1.50–1.81 s`) become CPU/DB-contended, whereas batched ingestion (`1,000`/batch) reaches **`372.89 EPS`** and isolated reads at `141k` rows run in **`48–347 ms` P95**. Multi-worker Uvicorn/Gunicorn plus a pre-aggregated time-series/KPI table would eliminate this single-process contention for higher concurrency.
