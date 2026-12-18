# Performance Report (Measured Local Results)

## Measurement Environment & Methodology

- **Operating System**: Windows (local development workstation, single-host loopback)
- **Backend Benchmark Runner**: Python `3.13.14`, FastAPI `TestClient` against local SQLite storage (`ENVIRONMENT=test`, `AI_PROVIDER=deterministic`)
- **Frontend Production Build**: Next.js `15.5.31` (`next build` + `next start -p 3000`), tested with Playwright Chromium

> Note: PostgreSQL/Docker was not installed on the validation machine; all measurements below reflect local SQLite + FastAPI `TestClient` and local production Next.js measurements rather than multi-node PostgreSQL benchmarks.

## Measured Backend Ingestion Throughput (`perf_bench.py`)

- **Workload**: 5 consecutive batches of 100 normalized `linux_auth` events (`500` events accepted total) via `POST /api/v1/ingest/batch`
- **Total elapsed time**: `1.1993 s`
- **Sustained measured throughput**: **`416.91 events/sec`** (exceeds the initial `100 events/sec` target)
- **Per-100-event batch latency**: P50 = **`255.8 ms`**, P95 = **`288.85 ms`**
- **Duplicate Replay Idempotency Check**: Re-submitting an existing `event_ref` returned `accepted: 0`, `duplicates: 1`, `alerts_updated: 0` in `1.66 ms`

## Measured API Read Latencies (15 requests per endpoint)

| Endpoint | Min (ms) | Median P50 (ms) | P95 (ms) | Target (< 500 ms) |
|---|---:|---:|---:|---|
| `GET /api/v1/overview?data_mode=live` | `24.03` | `26.74` | `32.42` | Met |
| `GET /api/v1/alerts?data_mode=live&limit=50` | `9.88` | `12.24` | `14.06` | Met |
| `GET /api/v1/monitoring/stats?data_mode=live&range=1h` | `31.07` | `35.96` | `41.64` | Met |
| `GET /api/v1/threat-map?data_mode=live` | `16.85` | `18.56` | `19.41` | Met |
| `GET /api/v1/monitoring/events?data_mode=live&limit=100` | `14.66` | `16.17` | `18.52` | Met |

## Frontend Production Bundle Footprint (`next build`)

- Shared JS across routes: `103 kB`
- Dashboard (`/`): `6.14 kB` route (`287 kB` First Load JS)
- Live Monitoring (`/monitoring`): `5.95 kB` route (`279 kB` First Load JS)
- Threat Map (`/threat-map`, includes MapLibre GL JS): `308 kB` route (`421 kB` First Load JS)
- AI Copilot (`/copilot`): `528 B` route (`187 kB` First Load JS)
- Full 15+ route E2E walkthrough including 45 cross-width navigations completed in `21.9 s` (`23.0 s` total Playwright run).

## Remaining Untested Scale Items

- 100,000-row PostgreSQL concurrent worker benchmark and multi-client SSE load test were not executed locally due to absence of Docker/PostgreSQL on the test host.
