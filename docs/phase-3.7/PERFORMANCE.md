# SOCMind AI Phase 3.7 — Resources, Storage Breakdown & Performance Status

## 1. Host & WSL2 Resource Snapshot (`2026-12-19`, UTC)

| Resource | Phase 3.7 Start (`07:11Z`) | Peak Check (`07:14Z`) | Planning Target (Heavy Work) | Mode Impact |
| :--- | ---: | ---: | ---: | :--- |
| Windows `C:` free | `1.81 GB` / `145.9 GB` | **`0.13–0.20 GB`** | `10–15 GB` free | **`CONSTRAINED`** (`< 2.0 GB` guard) |
| Host RAM free | `0.40 GB` / `7.88 GB` | `0.44–0.95 GB` | `>= 2.5 GB` free | **`CONSTRAINED`** |
| Host Commit free | `3.52 GB` / `20.87 GB` | `3.95–4.34 GB` / `21.88 GB` | — | Pagefile heavy (`13.3–14.3 GB` alloc) |
| WSL2 `ext4.vhdx` | `12.3 GB` | `12.3 GB` | — | Does **not** equal Linux `/` free (`946G`) |
| WSL2 Guest RAM | `1.4 GiB` avail / `2.8 GiB` | `1.4 GiB` avail / `2.8 GiB` | — | `2` vCPUs (`nproc=2`) |

> **Important:** Linux `df -h /` reports `946G Avail` (virtual sparse cap), which must **never** be mistaken for real Windows host free space (`0.13–1.81 GB`).

---

## 2. Read-Only Storage Candidate Breakdown (Nothing Deleted)

| Candidate | Measured Size | Owner / Purpose | Consequence if Removed (User-Controlled Only) |
| :--- | ---: | :--- | :--- |
| Docker Build Cache | `4.1 GB` (`2.354 GB` reclaimable) | Cached image build layers | Safe to prune manually outside this run; slows next rebuild only |
| `apps/web/node_modules` | `486.0 MB` | Local Windows npm deps | Requires `npm ci` to rebuild/lint/typecheck locally |
| `apps/web/.next` | `409.9 MB` | Local Next.js build cache | Safe to remove manually; regenerated on next `next build` |
| `apps/service/.venv` | `293.3 MB` | Local Python 3.13 venv | Needed for local `pytest` and recovery CLI |
| Docker Images (unused) | `3.001 GB` (`231.3 MB` reclaimable) | Base & app images | Active images keep P3.5/P3.6 running |
| Docker Volumes | `687.0 MB` (`0 B` reclaimable) | `pgdata` & `caddy_data` for P3.5 & P3.6 | **DO NOT DELETE** — holds databases & TLS CAs |
| `ml_tmp` | `12.0 MB` | Local `DBIP-Country-Lite` GeoIP MMDB | Keep for offline threat map |
| `artifacts/` | `10.7 MB` | `P3.5` (`10.5 MB`) + `P3.6` (`0.2 MB`) evidence | Keep historical evidence intact |
| `C:\pagefile.sys` | `13.3–14.3 GB` allocated | Windows virtual memory (expands under RAM pressure) | Shrinks automatically once host RAM load drops / reboot |

---

## 3. Historical Reference Metrics (Do Not Confuse with Phase 3.7 Measurements)

| Metric | Source Run | Reported Value | Notes |
| :--- | :--- | :--- | :--- |
| Bulk ingestion (100k events) | Phase 3.5 (`run_20261218_210845`) | `372.89 EPS` (`268.18 s`) | `100 × 1,000` batches over Caddy HTTPS |
| Sustained contended (sequential) | Phase 3.5 (`run_20261218_210845`) | `28.86 EPS` (`8,660` sustained + `2,180` warmup = `10,840` DB rows) | `17,320` SSE receipt samples (`667.47 ms` P95) |
| Read latency @ `50,000` rows | Phase 3.6 (`run_20261219_054957`) | `51.61–203.52 ms` P95 (`0.0%` errors, `6 × 100` samples) | `overview` `108.63`, `alerts` `203.52`, `monitoring_stats` `175.77`, `events_filtered` `78.06`, `monitoring_events` `197.79`, `threat_map` `51.61` |

---

## 4. Phase 3.7 Extended Performance Gates (`P01–P06`)

All six extended checks are honestly marked **`NOT RUN` (`UNVERIFIED`)** in Phase 3.7 due to **Constrained Mode** (`C:` free space `0.13–1.81 GB` < `2.0 GB` guard, planning target `10–15 GB`):

| ID | Check | Phase 3.7 Status | Resume Condition |
| :--- | :--- | :--- | :--- |
| `P01` | Stored data (`100k` rows + index plan comparison) | **NOT RUN** | `>= 10 GB` free `C:` + disposable benchmark DB |
| `P02` | Sustained paced `110 EPS` (`3 × 300 s` pairs) | **NOT RUN** | `>= 10 GB` free `C:` + `>= 2.5 GB` free host RAM |
| `P03` | `1 vs 2` API processes (`2` workers, shared limits) | **NOT RUN** | Same + shared/DB-backed rate-limiter decision |
| `P04` | Browser visible-update P95 (`>=100` IDs) & 5 cold loads | **NOT RUN** | `DEMO`/`EXTENDED` RAM headroom for Chromium |
| `P05` | 30-min stability soak & failure recovery | **NOT RUN** | `EXTENDED` mode headroom |
| `P06` | Mixed deterministic Copilot + sustained intake | **NOT RUN** | After `P02`/`P03` selection |
