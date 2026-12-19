"""Fix PostgreSQL users_role_check constraint to allow viewer role.

Revision ID: 0008_fix_users_role_check
Revises: 0007_infra_network_github_v4
Create Date: 2026-12-19
"""
from __future__ import annotations

from alembic import op
from sqlalchemy import text

revision = "0008_fix_users_role_check"
down_revision = "0007_infra_network_github_v4"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    rows = bind.execute(
        text(
            """
            SELECT conname
            FROM pg_constraint
            WHERE conrelid = 'public.users'::regclass
              AND contype = 'c'
              AND pg_get_constraintdef(oid) ILIKE '%role%'
            """
        )
    ).fetchall()
    for (conname,) in rows:
        safe = str(conname).replace('"', '""')
        op.execute(text(f'ALTER TABLE public.users DROP CONSTRAINT IF EXISTS "{safe}"'))
    op.execute(
        text(
            "ALTER TABLE public.users ADD CONSTRAINT ck_users_role "
            "CHECK (role IN ('viewer', 'analyst', 'admin'))"
        )
    )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return
    op.execute(text("ALTER TABLE public.users DROP CONSTRAINT IF EXISTS ck_users_role"))
    op.execute(
        text(
            "ALTER TABLE public.users ADD CONSTRAINT users_role_check "
            "CHECK (role IN ('analyst', 'admin'))"
        )
    )
