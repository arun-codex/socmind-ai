# Phase 3.5 Disclosed Credentials — Coordinated Rotation Plan

**Status:** **`PENDING ROTATION`** (No rotation performed in Phase 3.7; Phase 3.5 `socmind_p35_20261218` was left untouched pending explicit user approval.)

> **Security rule:** This document records **zero** passwords, hashes, connection strings, or `.env` values. Phase 3.5 credentials were never reused for Phase 3.6 (`socmind_p36_20261219`) or Phase 3.7 (`socmind_p37_lab`).

## Affected Identities (`socmind_p35_20261218` ONLY)

| Identity Type | Account / Role Scope | Dependent Services | Current Status |
| :--- | :--- | :--- | :--- |
| Staff account (Admin) | Phase 3.5 admin handle | Browser sessions in `socmind_p35_20261218` | **Pending rotation** |
| Staff account (Analyst) | Phase 3.5 analyst handle | Browser sessions in `socmind_p35_20261218` | **Pending rotation** |
| PostgreSQL owner role | `socmind_owner` (`socmind_p35_20261218-db-1`) | `migrate` one-shot container, admin backup scripts | **Pending rotation** |
| PostgreSQL app role | `socmind_app` (`socmind_p35_20261218-db-1`) | `api-1`, `worker-1`, `worker-2` | **Pending rotation** |

## Approved Coordinated Rotation Procedure (Execute Only When User Approves)

1. **Snapshot backup first (offline/private):** Run `pg_dump -Fc` inside `socmind_p35_20261218-db-1` into a gitignored private location outside shared folders.
2. **Generate 4 new high-entropy secrets** privately (no terminal echo/history, stored only in `artifacts/phase-3.5/.../private/.env.p35` with `chmod 600`).
3. **Rotate PostgreSQL roles inside `socmind_p35_20261218-db-1`** using `ALTER ROLE ... WITH PASSWORD` from an interactive `psql` prompt (never on CLI arguments).
4. **Update `.env.p35` and restart `api`, `worker` (`--scale worker=2`)** so all database pools reconnect cleanly under the new `socmind_app` password.
5. **Rotate both staff accounts** via the Phase 3.7 owner-operated CLI (`python -m socmind_service.account_recovery`), which preserves roles, revokes all old sessions, and records sanitized `audit_log` entries.
6. **Verify:** Confirm old sessions return `401`, old passwords fail, new passwords sign in with original roles, and `/api/v1/health` returns `db_ready: true`.

## Non-Rotation Impact Check
- Phase 3.6 (`socmind_p36_20261219`, `https://localhost:8444/`) uses separate generated credentials in `artifacts/phase-3.6/run_20261219_054957/private/.env.p36` and a separate cookie (`__Host-socmind-p36`).
- Phase 3.7 (`socmind_p37_lab`, `https://localhost:8445/`) is configured for its own isolated credentials and cookie (`__Host-socmind-p37`).
