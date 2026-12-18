# API Reference (`/api/v1`)

All write endpoints for interactive UI routes require an `HttpOnly` session cookie plus matching `X-CSRF-Token` header and same-origin validation (`ALLOWED_ORIGIN`). Machine-to-machine ingestion endpoints authenticate via `X-Ingest-Key`.

## Authentication & Sessions
- `GET /api/v1/session/status` — Unauthenticated-safe `200` check (`{authenticated: bool, session}`)
- `GET /api/v1/session` — Current authenticated session (`401` if unauthenticated)
- `POST /api/v1/session/login` — Establish session cookie & CSRF token
- `POST /api/v1/session/logout` — Revoke active session
- `GET /api/v1/health` — Backend & ML status health check

## Core Operations (Phase 1 & 2, `data_mode` aware)
- `POST /api/v1/imports` — Upload UTF-8 CSV/JSON log batch (idempotent by SHA-256)
- `GET /api/v1/imports` / `GET /api/v1/imports/{id}` — List and inspect batch jobs
- `GET /api/v1/overview` — Aggregate KPIs, timeline buckets, severity breakdown
- `GET /api/v1/events` — Paginated event explorer
- `GET /api/v1/alerts`, `GET /api/v1/alerts/{id}`, `PATCH /api/v1/alerts/{id}` — List, inspect, claim, resolve (`version` optimistic lock)
- `GET /api/v1/alerts/{id}/events`, `GET/POST /api/v1/alerts/{id}/notes`
- `GET/POST /api/v1/incidents`, `GET/PATCH /api/v1/incidents/{id}`, `POST /api/v1/incidents/{id}/alerts`, `GET/POST /api/v1/incidents/{id}/notes`, `GET /api/v1/incidents/{id}/report`
- `GET/POST /api/v1/users` (Admin), `GET/POST /api/v1/assets` (Admin), `GET /api/v1/audit` (Admin), `GET /api/v1/ml/status`

## Phase 3 Endpoints (`routes_phase3.py`)
- **Sources & Ingestion**: `GET/POST /api/v1/sources`, `GET/PATCH /api/v1/sources/{id}`, `POST /api/v1/sources/{id}/rotate-key`, `POST /api/v1/sources/{id}/test`, `GET /api/v1/sources/{id}/health`, `POST /api/v1/ingest/events`, `POST /api/v1/ingest/batch`
- **Live Monitoring & SSE**: `GET /api/v1/stream/events`, `GET /api/v1/stream/alerts`, `GET /api/v1/monitoring/stats`, `GET /api/v1/monitoring/events`, `GET /api/v1/monitoring/quarantine`
- **Threat Map & GeoIP**: `GET /api/v1/threat-map`, `GET /api/v1/geoip/{ip}`
- **Demo Simulator**: `GET /api/v1/demo/status`, `POST /api/v1/demo/{start|pause|resume|stop|reset}`
- **AI Copilot**: `GET /api/v1/copilot/status`, `GET/POST /api/v1/copilot/conversations`, `GET/DELETE /api/v1/copilot/conversations/{id}`, `POST /api/v1/copilot/conversations/{id}/messages`, `POST /api/v1/copilot/conversations/{id}/stream`, `POST /api/v1/copilot/messages/{id}/feedback`
- **Notifications & Saved Filters**: `GET /api/v1/notifications`, `POST /api/v1/notifications/{id}/read`, `POST /api/v1/notifications/read-all`, `GET/PUT /api/v1/notifications/preferences`, `GET/POST /api/v1/saved-filters`, `DELETE /api/v1/saved-filters/{id}`
