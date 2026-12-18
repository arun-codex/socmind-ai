# Database Schema & Migrations

SOCMind AI uses SQLAlchemy 2.0 + Alembic migrations located in `db/migrations/versions/`:
1. `0001_initial_schema.py`: Core Phase 1/2 schema (`users`, `sessions`, `assets`, `imports`, `events`, `incidents`, `alerts`, `alert_events`, `notes`, `audit_log`, `model_registry`)
2. `0002_audit_append_only_grants.py`: PostgreSQL runtime grants enforcing append-only `audit_log`
3. `0003_phase3_realtime_map_copilot.py`: Phase 3 tables + nullable `import_id` extensions for live streams (`log_sources`, `ingestion_credentials`, `source_health`, `stream_checkpoints`, `failed_events_quarantine`, `geolocation_cache`, `copilot_conversations`, `copilot_messages`, `copilot_evidence`, `copilot_feedback`, `ai_usage`, `notifications`, `notification_preferences`, `saved_filters`)

## Entity Relationships

```mermaid
erDiagram
  users ||--o{ sessions : owns
  users ||--o{ alerts : claims
  users ||--o{ incidents : owns
  users ||--o{ copilot_conversations : owns
  log_sources ||--o| source_health : tracks
  log_sources ||--o{ ingestion_credentials : authenticates
  log_sources ||--o{ events : ingests
  imports ||--o{ events : batches
  assets ||--o{ events : targets
  events ||--o{ alert_events : evidences
  alerts ||--o{ alert_events : groups
  incidents ||--o{ alerts : escalates
  copilot_conversations ||--o{ copilot_messages : contains
  copilot_messages ||--o{ copilot_evidence : cites
```
