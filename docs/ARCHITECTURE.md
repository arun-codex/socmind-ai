# SOCMind AI — System Architecture & Implementation Guide

## Overview

SOCMind AI is a security alert detection, risk prioritization, and incident investigation platform built as a private teaching lab. It pairs a deterministic rule engine (`R1`, `R2`, `R3`) with an optional, integrity-verified machine-learning priority adjustment (`+0..10` points).

## Repository Layout

- `apps/web/`: Next.js App Router + TypeScript + Tailwind CSS + Recharts + Motion + Lucide icons + PWA shell.
- `apps/service/`: FastAPI API + SQLAlchemy ORM + Pydantic v2 contracts + Argon2id auth + database-backed background worker (`socmind_service.worker`).
- `db/`: Alembic migrations matching `SOCMind_AI/database/schema.sql` (11 tables) and PostgreSQL least-privilege role initialization.
- `ml/`: Offline synthetic dataset generator, scikit-learn training & evaluation pipeline (`LogisticRegression` vs `RandomForestClassifier`), model card, and SHA-256 verified model artifacts.
- `tests/fixtures/`: Canonical `demo.csv`, `demo.json`, `invalid.csv`, `duplicate-id.csv`, and `expected.json`.
- `infra/`: Service Dockerfiles and Caddy same-origin HTTPS gateway configuration.

## Core Processing Flow

1. **Authentication & RBAC**: Staff sign in via `POST /api/v1/session/login` (Argon2id password verification, rate-limited at 5/min per `(handle, ip)`). An `HttpOnly`, `SameSite=Strict` session cookie is issued alongside a session-bound `X-CSRF-Token`.
2. **File Intake**: `POST /api/v1/imports` streams uploads up to 5 MiB, computes SHA-256 (returning `200` idempotently on identical bytes), validates every row (`1..10,000` events, UTC timestamps, valid IPv4/IPv6 without CIDR, known assets) before any database write (`422` with up to 20 row errors on failure), and stores the batch atomically (`202`).
3. **Worker Detection & Scoring**: The worker claims queued or lease-expired batches using `FOR UPDATE SKIP LOCKED`, partitions events by `(import_id, source_ip, asset_ref, 5-min UTC window)`, evaluates `R1`, `R2`, and `R3`, computes `rule_points` (`45/55/75 + 10 breadth + 10 critical + 5 volume`), applies optional verified ML adjustment (`+0..10`), and commits alerts + `alert_events` links atomically.
4. **Investigation & Redacted Reporting**: Analysts claim alerts (`PATCH /alerts/{id}` with optimistic `version` locking), record append-only notes, escalate into incidents (`POST /incidents` / `POST /incidents/{id}/alerts`), resolve linked alerts, close cases with a resolution, and export redacted summaries (`GET /incidents/{id}/report`) free of IPs, usernames, and notes.
