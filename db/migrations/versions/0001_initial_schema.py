"""Initial SOCMind AI schema matching SOCMind_AI/database/schema.sql.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-18
"""
from __future__ import annotations

from pathlib import Path
from alembic import op
from sqlalchemy import text

from socmind_service.db import Base
from socmind_service import models  # noqa: F401

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        # Execute canonical PostgreSQL DDL verbatim (omitting outer BEGIN/COMMIT since Alembic manages tx)
        ddl = """
        CREATE TABLE users (
          id uuid PRIMARY KEY,
          handle varchar(64) UNIQUE NOT NULL,
          password_hash text NOT NULL,
          role text NOT NULL CHECK (role IN ('analyst','admin')),
          active boolean NOT NULL DEFAULT true,
          created_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE TABLE sessions (
          token_digest bytea PRIMARY KEY,
          user_id uuid NOT NULL REFERENCES users,
          csrf_digest bytea NOT NULL,
          created_at timestamptz NOT NULL DEFAULT now(),
          seen_at timestamptz NOT NULL DEFAULT now(),
          expires_at timestamptz NOT NULL,
          CHECK (expires_at > created_at)
        );
        CREATE TABLE assets (
          asset_ref varchar(64) PRIMARY KEY,
          critical boolean NOT NULL DEFAULT false
        );
        CREATE TABLE imports (
          id uuid PRIMARY KEY,
          uploaded_by uuid NOT NULL REFERENCES users,
          digest char(64) UNIQUE NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
          state text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued','running','complete','failed')),
          accepted integer NOT NULL CHECK (accepted BETWEEN 1 AND 10000),
          attempts integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 3),
          lease_token uuid,
          lease_until timestamptz,
          error_code varchar(60),
          created_at timestamptz NOT NULL DEFAULT now(),
          finished_at timestamptz,
          CHECK ((state = 'running' AND lease_token IS NOT NULL AND lease_until IS NOT NULL)
              OR (state <> 'running' AND lease_token IS NULL AND lease_until IS NULL))
        );
        CREATE INDEX queue_pick ON imports (state,created_at) WHERE state IN ('queued','running');
        CREATE TABLE events (
          id uuid PRIMARY KEY,
          import_id uuid NOT NULL REFERENCES imports ON DELETE CASCADE,
          event_ref varchar(64) NOT NULL,
          occurred_at timestamptz NOT NULL,
          source_ip inet NOT NULL,
          user_ref varchar(64) NOT NULL,
          asset_ref varchar(64) NOT NULL REFERENCES assets,
          outcome text NOT NULL CHECK (outcome IN ('failure','success')),
          UNIQUE (import_id,event_ref),
          UNIQUE (import_id,id),
          CHECK (masklen(source_ip) = CASE family(source_ip) WHEN 4 THEN 32 ELSE 128 END)
        );
        CREATE INDEX event_window ON events(import_id,source_ip,asset_ref,occurred_at);
        CREATE TABLE models (
          version varchar(64) PRIMARY KEY,
          artifact_sha256 char(64) NOT NULL,
          feature_version varchar(64) NOT NULL,
          metrics jsonb NOT NULL,
          registered_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE TABLE incidents (
          id uuid PRIMARY KEY,
          title varchar(120) NOT NULL,
          owner_id uuid NOT NULL REFERENCES users,
          state text NOT NULL DEFAULT 'open' CHECK (state IN ('open','investigating','closed')),
          resolution varchar(2000),
          version integer NOT NULL DEFAULT 1 CHECK (version > 0),
          created_at timestamptz NOT NULL DEFAULT now(),
          closed_at timestamptz,
          CHECK ((state = 'closed' AND closed_at IS NOT NULL AND length(btrim(coalesce(resolution,''))) > 0)
            OR (state <> 'closed' AND closed_at IS NULL))
        );
        CREATE TABLE alerts (
          id uuid PRIMARY KEY,
          import_id uuid NOT NULL REFERENCES imports ON DELETE CASCADE,
          source_ip inet NOT NULL,
          asset_ref varchar(64) NOT NULL REFERENCES assets,
          window_start timestamptz NOT NULL,
          rule_ids text[] NOT NULL CHECK (cardinality(rule_ids) > 0),
          rule_version varchar(64) NOT NULL,
          facts jsonb NOT NULL,
          critical_snapshot boolean NOT NULL,
          rule_points integer NOT NULL CHECK (rule_points BETWEEN 0 AND 100),
          model_version varchar(64) REFERENCES models,
          model_score numeric(7,6) CHECK (model_score BETWEEN 0 AND 1),
          risk integer NOT NULL CHECK (risk BETWEEN 0 AND 100),
          severity text GENERATED ALWAYS AS (CASE WHEN risk >= 90 THEN 'critical' WHEN risk >= 70 THEN 'high'
            WHEN risk >= 40 THEN 'medium' WHEN risk >= 20 THEN 'low' ELSE 'informational' END) STORED,
          owner_id uuid REFERENCES users,
          incident_id uuid REFERENCES incidents,
          state text NOT NULL DEFAULT 'new' CHECK (state IN ('new','investigating','escalated','resolved','false_positive')),
          disposition varchar(2000),
          version integer NOT NULL DEFAULT 1 CHECK (version > 0),
          created_at timestamptz NOT NULL DEFAULT now(),
          UNIQUE(import_id,source_ip,asset_ref,window_start),
          UNIQUE(import_id,id),
          CHECK ((model_version IS NULL) = (model_score IS NULL)),
          CHECK (risk = LEAST(100,rule_points + round(10 * coalesce(model_score,0)))),
          CHECK (state = 'new' OR owner_id IS NOT NULL),
          CHECK (state <> 'escalated' OR incident_id IS NOT NULL),
          CHECK (state NOT IN ('resolved','false_positive') OR length(btrim(coalesce(disposition,''))) > 0)
        );
        CREATE INDEX alert_queue ON alerts(risk DESC,window_start DESC,id)
          WHERE state IN ('new','investigating','escalated');
        CREATE INDEX case_members ON alerts(incident_id);
        CREATE TABLE alert_events (
          import_id uuid NOT NULL,
          alert_id uuid NOT NULL,
          event_id uuid NOT NULL,
          PRIMARY KEY(alert_id,event_id),
          FOREIGN KEY (import_id,alert_id) REFERENCES alerts(import_id,id) ON DELETE CASCADE,
          FOREIGN KEY (import_id,event_id) REFERENCES events(import_id,id) ON DELETE CASCADE
        );
        CREATE TABLE notes (
          id uuid PRIMARY KEY,
          author_id uuid NOT NULL REFERENCES users,
          alert_id uuid REFERENCES alerts ON DELETE CASCADE,
          incident_id uuid REFERENCES incidents ON DELETE CASCADE,
          body varchar(2000) NOT NULL CHECK (length(btrim(body)) > 0),
          created_at timestamptz NOT NULL DEFAULT now(),
          CHECK (num_nonnulls(alert_id,incident_id) = 1)
        );
        CREATE TABLE audit_log (
          id uuid PRIMARY KEY,
          actor_id uuid REFERENCES users,
          action varchar(64) NOT NULL,
          target_type varchar(32) NOT NULL,
          target_id varchar(80) NOT NULL,
          request_id uuid NOT NULL,
          occurred_at timestamptz NOT NULL DEFAULT now(),
          outcome varchar(32) NOT NULL,
          change_summary jsonb NOT NULL DEFAULT '{}'::jsonb
        );
        CREATE INDEX audit_time ON audit_log(occurred_at DESC);
        """
        for stmt in ddl.split(";"):
            s = stmt.strip()
            if s:
                bind.execute(text(s))
    else:
        Base.metadata.create_all(bind)


def downgrade() -> None:
    for table in [
        "audit_log",
        "notes",
        "alert_events",
        "alerts",
        "incidents",
        "models",
        "events",
        "imports",
        "assets",
        "sessions",
        "users",
    ]:
        op.execute(text(f"DROP TABLE IF EXISTS {table} CASCADE") if op.get_bind().dialect.name == "postgresql" else text(f"DROP TABLE IF EXISTS {table}"))
