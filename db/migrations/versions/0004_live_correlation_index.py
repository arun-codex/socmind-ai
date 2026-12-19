"""Add live correlation and alert mode indexes for 100k-event query scale.

Revision ID: 0004_live_correlation_index
Revises: 0003_phase3_realtime_map_copilot
Create Date: 2026-12-19
"""
from __future__ import annotations

from alembic import op
from sqlalchemy import text

revision = "0004_live_correlation_index"
down_revision = "0003_phase3_realtime_map_copilot"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        bind.execute(
            text(
                "CREATE INDEX IF NOT EXISTS idx_events_live_window "
                "ON events(source_id, source_ip, asset_ref, occurred_at) "
                "WHERE source_id IS NOT NULL"
            )
        )
        bind.execute(
            text(
                "CREATE INDEX IF NOT EXISTS idx_alerts_mode_risk "
                "ON alerts(data_mode, risk DESC, window_start DESC)"
            )
        )
    else:
        bind.execute(
            text(
                "CREATE INDEX IF NOT EXISTS idx_events_live_window "
                "ON events(source_id, source_ip, asset_ref, occurred_at)"
            )
        )
        bind.execute(
            text(
                "CREATE INDEX IF NOT EXISTS idx_alerts_mode_risk "
                "ON alerts(data_mode, risk, window_start)"
            )
        )


def downgrade() -> None:
    bind = op.get_bind()
    bind.execute(text("DROP INDEX IF EXISTS idx_alerts_mode_risk"))
    bind.execute(text("DROP INDEX IF EXISTS idx_events_live_window"))
