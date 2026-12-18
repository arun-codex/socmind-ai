# Security Model

SOCMind AI enforces defense-in-depth across browser transport, backend authentication/RBAC, credential storage, AI interactions, and telemetry ingestion.

## Authentication & Permissions Flow

```mermaid
flowchart TD
  Req["Incoming Request (/api/v1/*)"] --> RouteType{"Route Kind?"}
  RouteType -->|"/ingest/*"| Ingest["Validate X-Ingest-Key SHA-256 Digest\n& Source Enabled State"]
  RouteType -->|"/session/status, /health"| Pub["Public Unauthenticated Check"]
  RouteType -->|Protected UI/API| Origin{"Write Method?"}
  Origin -->|Yes| CheckOrigin["Verify Origin in ALLOWED_ORIGIN\n+ Double-Submit X-CSRF-Token"]
  Origin -->|No| Sid
  CheckOrigin --> Sid["Verify HttpOnly Session Cookie\n(Not expired, User active)"]
  Sid --> Role{"RBAC Requirement?"}
  Role -->|Analyst| Staff["Permit Triage, Alerts, Incidents,\nCopilot (Owner-Scoped), Demo"]
  Role -->|Admin| Admin["Permit Sources, Credentials, Users,\nAssets, Audit Logs"]
```

## Key Security Controls

1. **Zero Hardcoded Credentials in Source**: `config.py` and `seed.py` read seed passwords strictly from environment variables (`SEED_ADMIN_PASSWORD`, `SEED_ANALYST_PASSWORD`), and `seed.py` generates random one-time passwords if invoked interactively without env credentials.
2. **Production Configuration Validator**: In `ENVIRONMENT=production`, `Settings` refuses to boot with SQLite URLs, `COOKIE_SECURE=false`, or plain `http://` `ALLOWED_ORIGIN`.
3. **Password & Token Hashing**: User passwords are hashed with Argon2; session tokens and `smk_` ingestion keys are stored exclusively as SHA-256 digests (`digest_token`).
4. **Optimistic Concurrency & Audit Trail**: Alert and incident mutations check `version` (`409 Conflict` on stale updates) and record immutable rows in `audit_log` (`0002_audit_append_only_grants.py` revokes `UPDATE`/`DELETE` on PostgreSQL runtime role).
5. **Log Sanitization**: Adapters strip `password`, `passwd`, `secret`, `token`, `cookie`, `authorization`, `api_key`, and `session_id` fields before persistence, and `RedactedReport` omits raw IPs and account aliases when exporting incident reports.
