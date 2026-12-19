"""Phase 3 tables and backward-compatible extensions for monitoring, GeoIP, Copilot, and notifications.

Revision ID: 0003_phase3_realtime_map_copilot
Revises: 0002_audit_append_only_grants
Create Date: 2026-12-18
"""
from __future__ import annotations

from alembic import op
from sqlalchemy import text

from socmind_service.db import Base
from socmind_service import models  # noqa: F401

revision = "0003_phase3_realtime_map_copilot"
down_revision = "0002_audit_append_only_grants"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        ddl = """
        CREATE TABLE log_sources (
          id uuid PRIMARY KEY,
          name varchar(100) UNIQUE NOT NULL,
          source_type varchar(32) NOT NULL CHECK (source_type IN ('csv_json','ingest_api','app_auth','linux_auth','web_access','firewall','synthetic')),
          data_mode varchar(16) NOT NULL DEFAULT 'live' CHECK (data_mode IN ('demo','live')),
          enabled boolean NOT NULL DEFAULT true,
          status varchar(24) NOT NULL DEFAULT 'connecting' CHECK (status IN ('connected','connecting','disconnected','degraded','disabled','error')),
          config_json jsonb NOT NULL DEFAULT '{}'::jsonb,
          created_by uuid NOT NULL REFERENCES users,
          created_at timestamptz NOT NULL DEFAULT now(),
          updated_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE TABLE ingestion_credentials (
          id uuid PRIMARY KEY,
          source_id uuid NOT NULL REFERENCES log_sources ON DELETE CASCADE,
          key_prefix varchar(20) NOT NULL,
          secret_digest bytea NOT NULL,
          active boolean NOT NULL DEFAULT true,
          created_by uuid NOT NULL REFERENCES users,
          created_at timestamptz NOT NULL DEFAULT now(),
          revoked_at timestamptz
        );
        CREATE INDEX idx_ingest_creds_source ON ingestion_credentials(source_id, active);
        CREATE TABLE source_health (
          source_id uuid PRIMARY KEY REFERENCES log_sources ON DELETE CASCADE,
          last_event_at timestamptz,
          last_heartbeat_at timestamptz,
          events_received bigint NOT NULL DEFAULT 0,
          parsing_errors bigint NOT NULL DEFAULT 0,
          avg_latency_ms double precision NOT NULL DEFAULT 0,
          last_error varchar(300),
          updated_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE TABLE stream_checkpoints (
          stream_name varchar(64) PRIMARY KEY,
          last_event_time timestamptz,
          last_event_id uuid,
          events_processed bigint NOT NULL DEFAULT 0,
          updated_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE TABLE failed_events_quarantine (
          id uuid PRIMARY KEY,
          source_id uuid REFERENCES log_sources ON DELETE SET NULL,
          raw_excerpt varchar(1000) NOT NULL,
          error_code varchar(64) NOT NULL,
          error_message varchar(400) NOT NULL,
          data_mode varchar(16) NOT NULL DEFAULT 'live',
          created_at timestamptz NOT NULL DEFAULT now()
        );
        ALTER TABLE events ALTER COLUMN import_id DROP NOT NULL;
        ALTER TABLE events
          ADD COLUMN source_id uuid REFERENCES log_sources ON DELETE SET NULL,
          ADD COLUMN ingested_at timestamptz NOT NULL DEFAULT now(),
          ADD COLUMN dest_ip inet,
          ADD COLUMN src_port integer,
          ADD COLUMN dst_port integer,
          ADD COLUMN protocol varchar(16),
          ADD COLUMN category varchar(64) NOT NULL DEFAULT 'authentication',
          ADD COLUMN action varchar(64) NOT NULL DEFAULT 'login',
          ADD COLUMN hostname_alias varchar(128),
          ADD COLUMN severity varchar(24) NOT NULL DEFAULT 'informational',
          ADD COLUMN country_code varchar(8),
          ADD COLUMN rule_refs text[] NOT NULL DEFAULT '{}'::text[],
          ADD COLUMN metadata_json jsonb NOT NULL DEFAULT '{}'::jsonb,
          ADD COLUMN data_mode varchar(16) NOT NULL DEFAULT 'demo',
          ADD COLUMN processing_status varchar(24) NOT NULL DEFAULT 'processed';
        ALTER TABLE events ADD CONSTRAINT ck_events_origin CHECK (import_id IS NOT NULL OR source_id IS NOT NULL);
        ALTER TABLE events ADD CONSTRAINT ck_events_mode CHECK (data_mode IN ('demo','live'));
        ALTER TABLE events ADD CONSTRAINT ck_events_proc CHECK (processing_status IN ('queued','processed','error'));
        CREATE INDEX idx_events_stream ON events(data_mode, ingested_at, id);
        CREATE UNIQUE INDEX idx_events_source_ref ON events(source_id, event_ref) WHERE source_id IS NOT NULL;

        ALTER TABLE incidents ADD COLUMN data_mode varchar(16) NOT NULL DEFAULT 'demo';
        ALTER TABLE incidents ADD CONSTRAINT ck_incidents_mode CHECK (data_mode IN ('demo','live'));

        ALTER TABLE alerts ALTER COLUMN import_id DROP NOT NULL;
        ALTER TABLE alerts
          ADD COLUMN source_id uuid REFERENCES log_sources ON DELETE SET NULL,
          ADD COLUMN data_mode varchar(16) NOT NULL DEFAULT 'demo',
          ADD COLUMN country_code varchar(8),
          ADD COLUMN updated_at timestamptz NOT NULL DEFAULT now();
        ALTER TABLE alerts ADD CONSTRAINT ck_alerts_origin CHECK (import_id IS NOT NULL OR source_id IS NOT NULL);
        ALTER TABLE alerts ADD CONSTRAINT ck_alerts_mode CHECK (data_mode IN ('demo','live'));
        CREATE UNIQUE INDEX uq_alerts_live_group ON alerts(source_id, source_ip, asset_ref, window_start)
          WHERE import_id IS NULL AND source_id IS NOT NULL;

        ALTER TABLE alert_events ALTER COLUMN import_id DROP NOT NULL;
        ALTER TABLE alert_events ADD CONSTRAINT fk_ae_alert_id FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE CASCADE;
        ALTER TABLE alert_events ADD CONSTRAINT fk_ae_event_id FOREIGN KEY (event_id) REFERENCES events(id) ON DELETE CASCADE;

        CREATE TABLE geolocation_cache (
          ip_address varchar(64) PRIMARY KEY,
          is_private boolean NOT NULL DEFAULT false,
          is_simulated boolean NOT NULL DEFAULT false,
          country_code varchar(8),
          country_name varchar(100),
          city varchar(100),
          region varchar(100),
          latitude double precision,
          longitude double precision,
          provider varchar(40) NOT NULL DEFAULT 'offline',
          expires_at timestamptz NOT NULL,
          updated_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE TABLE copilot_conversations (
          id uuid PRIMARY KEY,
          user_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
          title varchar(140) NOT NULL,
          mode varchar(24) NOT NULL DEFAULT 'analyst' CHECK (mode IN ('beginner','analyst')),
          language varchar(16) NOT NULL DEFAULT 'en' CHECK (language IN ('en','hi','hinglish')),
          data_mode varchar(16) NOT NULL DEFAULT 'demo',
          context_type varchar(32),
          context_id varchar(64),
          created_at timestamptz NOT NULL DEFAULT now(),
          updated_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX idx_copilot_user_updated ON copilot_conversations(user_id, updated_at);
        CREATE TABLE copilot_messages (
          id uuid PRIMARY KEY,
          conversation_id uuid NOT NULL REFERENCES copilot_conversations ON DELETE CASCADE,
          role varchar(16) NOT NULL CHECK (role IN ('user','assistant')),
          content_markdown text NOT NULL,
          structured_json jsonb,
          provider varchar(40) NOT NULL DEFAULT 'deterministic',
          model_name varchar(100),
          latency_ms integer,
          created_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE TABLE copilot_evidence (
          id uuid PRIMARY KEY,
          message_id uuid NOT NULL REFERENCES copilot_messages ON DELETE CASCADE,
          ref_type varchar(24) NOT NULL,
          ref_id varchar(80) NOT NULL,
          label varchar(160) NOT NULL
        );
        CREATE TABLE copilot_feedback (
          id uuid PRIMARY KEY,
          message_id uuid NOT NULL REFERENCES copilot_messages ON DELETE CASCADE,
          user_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
          rating varchar(16) NOT NULL CHECK (rating IN ('helpful','unhelpful')),
          comment varchar(500),
          created_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE TABLE ai_usage (
          id uuid PRIMARY KEY,
          user_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
          provider varchar(40) NOT NULL,
          model_name varchar(100),
          prompt_chars integer NOT NULL DEFAULT 0,
          response_chars integer NOT NULL DEFAULT 0,
          latency_ms integer NOT NULL DEFAULT 0,
          fallback_used boolean NOT NULL DEFAULT false,
          created_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE TABLE notifications (
          id uuid PRIMARY KEY,
          user_id uuid REFERENCES users ON DELETE CASCADE,
          ntype varchar(64) NOT NULL,
          severity varchar(24) NOT NULL DEFAULT 'info',
          title varchar(160) NOT NULL,
          summary varchar(400) NOT NULL,
          target_type varchar(32),
          target_id varchar(80),
          data_mode varchar(16) NOT NULL DEFAULT 'demo',
          dedupe_key varchar(120),
          read boolean NOT NULL DEFAULT false,
          created_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX idx_notifications_mode_time ON notifications(data_mode, created_at);
        CREATE TABLE notification_preferences (
          user_id uuid PRIMARY KEY REFERENCES users ON DELETE CASCADE,
          min_severity varchar(24) NOT NULL DEFAULT 'medium',
          browser_push boolean NOT NULL DEFAULT false,
          sound_enabled boolean NOT NULL DEFAULT false,
          cooldown_seconds integer NOT NULL DEFAULT 60,
          updated_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE TABLE saved_filters (
          id uuid PRIMARY KEY,
          user_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
          scope varchar(32) NOT NULL,
          name varchar(80) NOT NULL,
          filter_json jsonb NOT NULL DEFAULT '{}'::jsonb,
          created_at timestamptz NOT NULL DEFAULT now()
        );
        """
        for stmt in ddl.split(";"):
            s = stmt.strip()
            if s:
                bind.execute(text(s))
        bind.execute(
            text(
                """
                DO $$
                BEGIN
                    IF EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'socmind_app') THEN
                        GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO socmind_app;
                        REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_log FROM socmind_app;
                    END IF;
                END
                $$;
                """
            )
        )
    else:
        Base.metadata.create_all(bind)


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        # Note: downgrading discards Phase 3 tables/columns and stream-only (import_id IS NULL) rows.
        cleanup_stmts = [
            "DELETE FROM alert_events WHERE import_id IS NULL",
            "ALTER TABLE alert_events DROP CONSTRAINT IF EXISTS fk_ae_alert_id",
            "ALTER TABLE alert_events DROP CONSTRAINT IF EXISTS fk_ae_event_id",
            "ALTER TABLE alert_events ALTER COLUMN import_id SET NOT NULL",
            "DELETE FROM alerts WHERE import_id IS NULL",
            "DROP INDEX IF EXISTS uq_alerts_live_group",
            "ALTER TABLE alerts DROP CONSTRAINT IF EXISTS ck_alerts_origin",
            "ALTER TABLE alerts DROP CONSTRAINT IF EXISTS ck_alerts_mode",
            "ALTER TABLE alerts DROP COLUMN IF EXISTS source_id, DROP COLUMN IF EXISTS data_mode, DROP COLUMN IF EXISTS country_code, DROP COLUMN IF EXISTS updated_at",
            "ALTER TABLE alerts ALTER COLUMN import_id SET NOT NULL",
            "ALTER TABLE incidents DROP CONSTRAINT IF EXISTS ck_incidents_mode",
            "ALTER TABLE incidents DROP COLUMN IF EXISTS data_mode",
            "DELETE FROM events WHERE import_id IS NULL",
            "DROP INDEX IF EXISTS idx_events_source_ref",
            "DROP INDEX IF EXISTS idx_events_stream",
            "ALTER TABLE events DROP CONSTRAINT IF EXISTS ck_events_origin",
            "ALTER TABLE events DROP CONSTRAINT IF EXISTS ck_events_mode",
            "ALTER TABLE events DROP CONSTRAINT IF EXISTS ck_events_proc",
            (
                "ALTER TABLE events DROP COLUMN IF EXISTS source_id, DROP COLUMN IF EXISTS ingested_at, "
                "DROP COLUMN IF EXISTS dest_ip, DROP COLUMN IF EXISTS src_port, DROP COLUMN IF EXISTS dst_port, "
                "DROP COLUMN IF EXISTS protocol, DROP COLUMN IF EXISTS category, DROP COLUMN IF EXISTS action, "
                "DROP COLUMN IF EXISTS hostname_alias, DROP COLUMN IF EXISTS severity, DROP COLUMN IF EXISTS country_code, "
                "DROP COLUMN IF EXISTS rule_refs, DROP COLUMN IF EXISTS metadata_json, DROP COLUMN IF EXISTS data_mode, "
                "DROP COLUMN IF EXISTS processing_status"
            ),
            "ALTER TABLE events ALTER COLUMN import_id SET NOT NULL",
        ]
        for s in cleanup_stmts:
            bind.execute(text(s))
        for tbl in [
            "saved_filters", "notification_preferences", "notifications",
            "ai_usage", "copilot_feedback", "copilot_evidence",
            "copilot_messages", "copilot_conversations", "geolocation_cache",
            "failed_events_quarantine", "stream_checkpoints",
            "source_health", "ingestion_credentials", "log_sources",
        ]:
            bind.execute(text(f"DROP TABLE IF EXISTS {tbl} CASCADE"))
