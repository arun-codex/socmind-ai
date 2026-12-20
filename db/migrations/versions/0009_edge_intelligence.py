"""Dedicated edge intelligence credentials and idempotent observation episodes."""
from alembic import op
import sqlalchemy as sa
from socmind_service.db import GUID, UTCDateTime

revision = "0009_edge_intelligence"
down_revision = "0008_fix_users_role_check"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("edge_intel_sources",
        sa.Column("id", GUID(), primary_key=True),
        sa.Column("data_mode", sa.String(16), nullable=False),
        sa.Column("asset_id", GUID(), sa.ForeignKey("infra_assets.id"), nullable=False),
        sa.Column("owner_id", GUID(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("token_hash", sa.LargeBinary(), unique=True, nullable=False),
        sa.Column("active", sa.Boolean(), nullable=False),
        sa.Column("last_seen_at", UTCDateTime(), nullable=True),
        sa.Column("created_at", UTCDateTime(), nullable=False))
    op.create_table("edge_intel_episodes",
        sa.Column("source_id", GUID(), sa.ForeignKey("edge_intel_sources.id"), primary_key=True),
        sa.Column("group_key", sa.String(64), primary_key=True),
        sa.Column("opened_at", UTCDateTime(), primary_key=True),
        sa.Column("last_observed_at", UTCDateTime(), nullable=False),
        sa.Column("alert_id", GUID(), sa.ForeignKey("alerts.id"), unique=True, nullable=False))
    if op.get_bind().dialect.name == "postgresql":
        op.execute("""DO $$ BEGIN
          IF EXISTS (SELECT FROM pg_roles WHERE rolname='socmind_app') THEN
            GRANT SELECT, INSERT, UPDATE ON edge_intel_sources, edge_intel_episodes TO socmind_app;
          END IF;
        END $$""")


def downgrade():
    op.drop_table("edge_intel_episodes")
    op.drop_table("edge_intel_sources")
