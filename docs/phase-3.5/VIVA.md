# SOCMind AI Phase 3.5 — University Viva & Live Demonstration Guide

## 1. Five-Minute Live Demonstration Script

### Minute 0:00 – 1:00 | Architecture & Security Posture
1. Show the running Docker Compose stack (`db` PostgreSQL 16, `api` FastAPI, `worker` x2, `web` Next.js 15, `gateway` Caddy HTTPS).
2. Open `https://localhost:8443` in Chromium and explain:
   - Session cookies use `__Host-sid` (`HttpOnly`, `Secure`, `SameSite=Strict`) behind Caddy TLS.
   - Mutating routes require a custom `X-CSRF-Token` plus `Origin` validation.
   - PostgreSQL runtime role `socmind_app` is least-privilege (`audit_log` is append-only `INSERT, SELECT`).
3. Sign in as administrator (`admin`).

### Minute 1:00 – 2:15 | Deterministic Baseline & Investigation Workflow (`Demo Mode`)
1. Point out the explicit **`Demo Mode`** badge in the top bar.
2. Navigate to **`/imports`** and **`/alerts`** showing the `demo.csv` fixture (`43` events, `9` activity groups, `4` alerts scored **`100, 85, 55, 45`**).
3. Open an alert drawer (`85`), show the rule triggers (**R1** repeated failures, **R2** multiple accounts, **R3** success after failures) plus ML priority comparison, append an immutable note, escalate to an incident, and show the **Redacted Report** omitting IPs and free-text notes.

### Minute 2:15 – 3:30 | Real-Time Log Monitoring & SSE Streaming
1. Navigate to **`/demo`** and click **Start** on the Synthetic Demo Lab Generator.
2. Switch to **`/monitoring`** to show live KPI counters, minute-bucket timelines, source/asset charts, **`SSE: Live`** indicator, Pause/Resume display toggle (without stopping backend ingestion), and bounded live log table rows.
3. Return to **`/demo`** and click **Stop**.

### Minute 3:30 – 4:15 | Live Threat Intelligence Map
1. Navigate to **`/threat-map`**.
2. Show the MapLibre GL world map, severity clusters, simulated Demo Mode location labeling, and toggle **Light / Dark** theme to demonstrate contrast consistency.
3. Explain that in **Live Mode**, private/documentation IPs (`192.0.2.x`, `10.x`, `127.0.0.1`) return `null` coordinates instead of fabricated locations, while public routable IPs use the local CC-BY 4.0 DB-IP Country Lite `.mmdb`.

### Minute 4:15 – 5:00 | Grounded AI Security Copilot & Evidence Disclosure
1. Navigate to **`/copilot`** and ask *"Explain why the 85 risk alert triggered in Demo Mode."*
2. Point out structured sections (`Executive summary`, `Observed facts`, `Risk score breakdown`, `Recommended defensive checks`), clickable alert/event references, and explicit disclosure when running in **Deterministic analysis** mode (zero hallucinated events or hidden LLM claims).

---

## 2. Ten Likely Viva Questions & Concise Answers

1. **Why use PostgreSQL 16 + `socmind_app` least-privilege grants instead of SQLite alone?**
   PostgreSQL provides `INET` / `JSONB` / `TEXT[]` native types, `GROUPING SETS` aggregations at 100k+ scale, concurrent `FOR UPDATE SKIP LOCKED` worker leases, and enforceable role grants where the application role can `INSERT`/`SELECT` on `audit_log` but cannot `UPDATE`, `DELETE`, `TRUNCATE`, or alter schema.

2. **How do you prevent duplicate alerts during continuous live ingestion?**
   Events are deduplicated per `(source_id, event_ref)` using savepoint-protected database constraints. Correlation tracks a persistent per-source watermark (`ingest_{data_mode}_{source_id}`), applies an allowed-lateness cutoff, and updates open episode alerts in-place while preserving analyst ownership/notes.

3. **What happens if late evidence arrives after an analyst has closed an alert?**
   Closed alerts (`resolved` / `false_positive`) are never reopened silently or re-scored; the late event is linked as evidence and flagged (`late_evidence_after_close`) with a notification for analyst review.

4. **Why keep `AI_ENABLED=false` (Deterministic fallback) and block external data egress by default?**
   In a SOC, sending raw customer IPs or security logs to external cloud APIs leaks sensitive telemetry. Keeping `AI_ALLOW_EXTERNAL_DATA=false` and defaulting to grounded deterministic synthesis ensures reproducible, zero-cost, hallucination-free explanations on local hardware without a GPU.

5. **How does the ML scoring pipeline avoid inventing results or crashing when disabled?**
   Rules-only scoring (`R1`/`R2`/`R3`) always runs deterministically first (`100, 85, 55, 45` on `demo.csv`). When an optional `scikit-learn` Random Forest artifact is enabled, SOCMind verifies its **SHA-256** digest before loading; any mismatch or missing file triggers automatic rules-only fallback.

6. **Why does Live Mode omit map markers for documentation or private IPs like `192.0.2.10` or `10.0.0.5`?**
   Private and RFC 5737 documentation IPs have no real-world geolocation. Fabricating coordinates in Live Mode would mislead responders, so GeoIP marks them `provider: "private_ip"` with `null` latitude/longitude while keeping synthetic map coordinates isolated to `Demo Mode`.

7. **How does SOCMind handle worker crashes mid-job?**
   Import jobs acquire time-bounded leases (`lease_token`, `lease_until`). If a worker is killed, surviving workers reclaim expired leases (`lease_until < now()`), increment `attempts`, and guard stale commits against `lease_token`.

8. **How is the UI protected against XSS when rendering AI Copilot responses?**
   Copilot responses and untrusted log strings are rendered through `marked` followed by strict `DOMPurify.sanitize(...)`, stripping `<script>` tags and inline event handlers such as `onerror`.

9. **What caused the slow `/overview` and `/monitoring/stats` endpoints at 141k rows, and how did you fix it?**
   Loading 141k ORM `Event` rows into Python caused `/overview` P95 to reach `9.11 s`. Moving minute bucketing and alert counts into SQL `GROUP BY` cut `/overview` P95 to `231.78 ms`, and consolidating four event scans in `/monitoring/stats` into one PostgreSQL `GROUPING SETS` query cut its P95 from `1.14 s` to `347.00 ms`.

10. **What are the current limitations and next step for production readiness?**
    On this 4-core / 8 GB workstation, no local Ollama LLM is installed (`ollama=MISSING`), DB-IP Country Lite provides country codes rather than city coordinates, and sustained 10-event forwarder tests contend on single-process Uvicorn under heavy concurrent reads (`28.86 EPS` vs `372.89 EPS` batched). Adding multi-worker Uvicorn/Gunicorn plus optional GPU/Ollama hardware are the logical next milestones.
