"""SOCMind 6.2 GitHub Security Intelligence tables and runtime role grants."""
from alembic import op
import sqlalchemy as sa
from socmind_service.db import GUID, JSONBType, UTCDateTime

revision = "0011_github_intelligence"
down_revision = "0010_network_access_control"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "github_events",
        sa.Column("id", GUID(), primary_key=True),
        sa.Column("asset_id", GUID(), sa.ForeignKey("infra_assets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("repo_full_name", sa.String(180), nullable=False),
        sa.Column("category", sa.String(32), nullable=False),
        sa.Column("event_type", sa.String(64), nullable=False),
        sa.Column("severity", sa.String(24), nullable=False, server_default="info"),
        sa.Column("kind", sa.String(24), nullable=False, server_default="operational"),
        sa.Column("actor_login", sa.String(120), nullable=True),
        sa.Column("summary", sa.String(400), nullable=False),
        sa.Column("source_url", sa.String(400), nullable=True),
        sa.Column("metadata_json", JSONBType(), nullable=False),
        sa.Column("idempotency_key", sa.String(128), nullable=False, unique=True),
        sa.Column("data_mode", sa.String(16), nullable=False, server_default="live"),
        sa.Column("occurred_at", UTCDateTime(), nullable=False),
        sa.Column("ingested_at", UTCDateTime(), nullable=False),
        sa.CheckConstraint("severity IN ('info','low','medium','high','critical')", name="ck_gh_ev_sev"),
        sa.CheckConstraint("kind IN ('operational','security')", name="ck_gh_ev_kind"),
    )
    op.create_index("idx_gh_events_repo_time", "github_events", ["repo_full_name", "occurred_at"])

    op.create_table(
        "github_security_alerts",
        sa.Column("id", GUID(), primary_key=True),
        sa.Column("asset_id", GUID(), sa.ForeignKey("infra_assets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("repo_full_name", sa.String(180), nullable=False),
        sa.Column("alert_source", sa.String(32), nullable=False),
        sa.Column("external_number", sa.Integer(), nullable=False),
        sa.Column("severity", sa.String(24), nullable=False, server_default="medium"),
        sa.Column("state", sa.String(32), nullable=False, server_default="open"),
        sa.Column("title", sa.String(240), nullable=False),
        sa.Column("rule_or_package", sa.String(160), nullable=True),
        sa.Column("source_url", sa.String(400), nullable=True),
        sa.Column("data_mode", sa.String(16), nullable=False, server_default="live"),
        sa.Column("detected_at", UTCDateTime(), nullable=False),
        sa.Column("updated_at", UTCDateTime(), nullable=False),
        sa.UniqueConstraint("asset_id", "alert_source", "external_number", name="uq_gh_sec_alert_ext"),
        sa.CheckConstraint("alert_source IN ('dependabot','code_scanning','secret_scanning')", name="ck_gh_sec_src"),
        sa.CheckConstraint("severity IN ('info','low','medium','high','critical')", name="ck_gh_sec_sev"),
    )
    op.create_index("idx_gh_sec_repo_state", "github_security_alerts", ["repo_full_name", "state"])

    op.create_table(
        "github_sync_checkpoints",
        sa.Column("asset_id", GUID(), sa.ForeignKey("infra_assets.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("repo_full_name", sa.String(180), nullable=False),
        sa.Column("visibility", sa.String(24), nullable=True),
        sa.Column("auth_status", sa.String(24), nullable=False, server_default="unconfigured"),
        sa.Column("cursor_json", JSONBType(), nullable=False),
        sa.Column("rate_limit_remaining", sa.Integer(), nullable=True),
        sa.Column("rate_limit_reset_at", UTCDateTime(), nullable=True),
        sa.Column("last_error", sa.String(320), nullable=True),
        sa.Column("permission_matrix_json", JSONBType(), nullable=False),
        sa.Column("last_synced_at", UTCDateTime(), nullable=True),
        sa.Column("updated_at", UTCDateTime(), nullable=False),
    )

    if op.get_bind().dialect.name == "postgresql":
        op.execute("""DO $$ BEGIN
          IF EXISTS (SELECT FROM pg_roles WHERE rolname='socmind_app') THEN
            GRANT SELECT, INSERT, UPDATE, DELETE ON
              github_events,
              github_security_alerts,
              github_sync_checkpoints
            TO socmind_app;
          END IF;
        END $$""")


def downgrade():
    op.drop_table("github_sync_checkpoints")
    op.drop_table("github_security_alerts")
    op.drop_table("github_events")
