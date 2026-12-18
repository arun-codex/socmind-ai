"""Enforce append-only audit_log permissions for runtime app role on PostgreSQL.

Revision ID: 0002_audit_append_only_grants
Revises: 0001_initial_schema
Create Date: 2026-12-18
"""
from __future__ import annotations

from alembic import op
from sqlalchemy import text

revision = "0002_audit_append_only_grants"
down_revision = "0001_initial_schema"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        bind.execute(text("""
            DO $$
            BEGIN
                IF EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'socmind_app') THEN
                    GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO socmind_app;
                    REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_log FROM socmind_app;
                END IF;
            END
            $$;
        """))


def downgrade() -> None:
    pass
