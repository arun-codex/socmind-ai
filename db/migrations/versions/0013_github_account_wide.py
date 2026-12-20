"""SOCMind 6.3 account-wide GitHub installations and per-repo control flags."""
from alembic import op
import sqlalchemy as sa
from socmind_service.db import GUID, JSONBType, UTCDateTime

revision = "0013_github_account_wide"
down_revision = "0012_github_management"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "github_installations",
        sa.Column("id", GUID(), primary_key=True),
        sa.Column("installation_id", sa.BigInteger(), unique=True, nullable=True),
        sa.Column("account_login", sa.String(120), unique=True, nullable=False),
        sa.Column("account_type", sa.String(24), nullable=False, server_default="User"),
        sa.Column("access_scope", sa.String(24), nullable=False, server_default="all"),
        sa.Column("status", sa.String(24), nullable=False, server_default="active"),
        sa.Column("last_synced_at", UTCDateTime(), nullable=True),
        sa.Column("created_at", UTCDateTime(), nullable=False),
        sa.CheckConstraint("account_type IN ('User','Organization')", name="ck_gh_inst_type"),
        sa.CheckConstraint("access_scope IN ('all','selected')", name="ck_gh_inst_scope"),
    )
    op.create_table(
        "github_repo_controls",
        sa.Column("asset_id", GUID(), sa.ForeignKey("infra_assets.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("installation_id", GUID(), sa.ForeignKey("github_installations.id", ondelete="SET NULL"), nullable=True),
        sa.Column("repo_full_name", sa.String(180), nullable=False),
        sa.Column("excluded", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("read_only", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("is_archived", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("is_fork", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("is_template", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("is_production", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("health_score", sa.Integer(), nullable=False, server_default="100"),
        sa.Column("capabilities_json", JSONBType(), nullable=False),
        sa.Column("updated_at", UTCDateTime(), nullable=False),
    )

    if op.get_bind().dialect.name == "postgresql":
        op.execute("""DO $$ BEGIN
          IF EXISTS (SELECT FROM pg_roles WHERE rolname='socmind_app') THEN
            GRANT SELECT, INSERT, UPDATE, DELETE ON github_installations, github_repo_controls TO socmind_app;
          END IF;
        END $$""")


def downgrade():
    op.drop_table("github_repo_controls")
    op.drop_table("github_installations")
