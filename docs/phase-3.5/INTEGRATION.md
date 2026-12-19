# SOCMind AI Phase 3.5 — Infrastructure, PostgreSQL & Real-Time Integration

## 1. Isolated Docker Compose Topology

- **Containers (`socmind_p35_20261218`):**
  - `db` (`postgres:16-alpine`): PostgreSQL 16 with initialization role setup (`db/init/01_roles.sh`), custom `socmind_owner` schema owner, and least-privilege `socmind_app` application role.
  - `migrate`: Runs `alembic -c /app/db/alembic.ini upgrade head` and seeds initial configuration before `api` and `worker` start.
  - `api`: FastAPI (`uvicorn socmind_service.main:app`) connected to PostgreSQL as `socmind_app`, mounting `ml_tmp` read-only (`/app/ml_tmp:ro`).
  - `worker` (scaled `worker=2`): Dual Python detection/scoring workers running `FOR UPDATE SKIP LOCKED` import leases and per-source live correlation.
  - `web`: Next.js 15 standalone server (`node:22-alpine`).
  - `gateway` (`caddy:2.8-alpine`): Internal TLS HTTPS proxy (`https://localhost:8443`, `tls internal`) with strict CSP (`worker-src 'self' blob:` for MapLibre GL JS workers).
- **Build Optimization:** `.dockerignore` reduced build context transfer from `734 MB` to `2.15 MB`.
- **Production Guard Rejection:** Confirmed `ENVIRONMENT=production` fails closed on startup if `sqlite`, `cookie_secure=false`, or insecure `http://` origins are configured.

---

## 2. Security, TLS, Cookies & Least-Privilege PostgreSQL Grants

- **Caddy HTTPS & Browser Trust:** Extracted internal root CA to `artifacts/phase-3.5/run_20261218_210845/certs/caddy-root.crt` (without altering Windows root CA trust). Verified `__Host-sid` session cookies with `HttpOnly; Secure; SameSite=Strict`, CSRF (`X-CSRF-Token`), and `Origin` header enforcement (`403` on missing/mismatch).
- **PostgreSQL `socmind_app` Grants (`psql` verified):**
  - Allowed: `SELECT` / `INSERT` / `UPDATE` on operational tables as required (`audit_log`: **`INSERT, SELECT` only**).
  - Denied (`permission denied`): `UPDATE`, `DELETE`, `TRUNCATE` on `audit_log`; `CREATE TABLE` and `ALTER TABLE` denied to `socmind_app`.

---

## 3. Migrations (`0001`–`0004`) & Backup/Restore Verification

- **Schema Revisions Verified (`upgrade head -> downgrade 0002 -> upgrade head`):**
  - `0001_initial_schema` -> `0002_audit_append_only_grants` -> `0003_phase3_realtime_map_copilot` (fixed `DO $$ ... $$` statement splitting and added symmetric `downgrade()`) -> `0004_live_correlation_index` (`idx_events_live_window`, `idx_alerts_mode_risk`).
  - Verified Phase 2 (`0002`) data upgrade to `0003` preserves alert IDs and scores (`100, 85, 55, 45`).
- **Backup & Restore (`pg_dump` / `pg_restore`, `pg_backup_restore.log`):**
  - Dumped `socmind_p35` (`152,189` events, `5,048` alerts, `69,774` `alert_events`, `5` incidents, `8` notes, `129` `audit_log` rows, Alembic revision `0004_live_correlation_index`) into custom-format `private_backup.dump` (`7,724,388` bytes in **`2.106 s`**).
  - Restored into disposable `socmind_p35_restore` in **`6.199 s`** with **exact 1:1 count parity** across all tables and preserved `socmind_app` least-privilege `audit_log` `UPDATE` denial (`ERROR: permission denied for table audit_log`).

---

## 4. Dual Workers, Continuous Correlation & Cross-Process SSE

- **Worker Crash & Lease Recovery (`worker_lease_recovery.json`):**
  - Simulated mid-lease worker crash (`state='running'`, `attempts=1`, expired `lease_until`) with workers stopped, then started `worker-2`: surviving worker reclaimed the expired lease (`state='complete'`, `attempts=2`), producing `[100, 85, 55, 45]` alerts with zero duplicates.
  - Killed `worker-2` immediately after a live batch ingest while `worker-1` stayed active: batch completed cleanly (`1` alert, `risk=75`).
- **Live Collection & Correlation (`m354_m355_summary.json`):**
  - Verified `linux_auth`, `app_auth`, `web_access`, `firewall`, and `ingest_api` adapters, continuous `linux_auth` file forwarder (`append`, disable/retry, log rotate, truncate, secret stripping), ingestion key rotation, per-source watermarks (`ingest_{data_mode}_{source_id}`), allowed-lateness out-of-order handling, closed-alert late-evidence protection (`late_evidence_after_close` flag without reopening/re-scoring), concurrent `event_ref` race deduplication, and R3 boundary rules.
  - Cross-process SSE verified across 2 concurrent tabs with `Last-Event-ID` replay, `event: resync` on expired cursor, and `event: session_closed` on session revocation.
