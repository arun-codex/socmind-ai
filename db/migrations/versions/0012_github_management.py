"""SOCMind 6.3 GitHub Management operations table and runtime role grants."""
from alembic import op
import sqlalchemy as sa
from socmind_service.db import GUID, JSONBType, UTCDateTime

revision = "0012_github_management"
down_revision = "0011_github_intelligence"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "github_mgmt_operations",
        sa.Column("id", GUID(), primary_key=True),
        sa.Column("repo_full_name", sa.String(180), nullable=False),
        sa.Column("action", sa.String(48), nullable=False),
        sa.Column("target_ref", sa.String(160), nullable=True),
        sa.Column("sensitive", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("requires_owner_approval", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("owner_approved", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("reversible", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("nonce", sa.String(64), nullable=False, unique=True),
        sa.Column("expires_at", UTCDateTime(), nullable=False),
        sa.Column("diff_preview", sa.String(2000), nullable=True),
        sa.Column("expected_impact", sa.String(400), nullable=False),
        sa.Column("payload_json", JSONBType(), nullable=False),
        sa.Column("previous_state_json", JSONBType(), nullable=False),
        sa.Column("status", sa.String(28), nullable=False, server_default="planned"),
        sa.Column("verification_note", sa.String(400), nullable=True),
        sa.Column("requested_by", GUID(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("created_at", UTCDateTime(), nullable=False),
        sa.Column("completed_at", UTCDateTime(), nullable=True),
        sa.CheckConstraint(
            "status IN ('planned','awaiting_approval','executed_verified','failed','cancelled','rolled_back','expired','unsupported')",
            name="ck_gh_mgmt_status",
        ),
    )
    op.create_index("idx_gh_mgmt_repo_time", "github_mgmt_operations", ["repo_full_name", "created_at"])

    if op.get_bind().dialect.name == "postgresql":
        op.execute("""DO $$ BEGIN
          IF EXISTS (SELECT FROM pg_roles WHERE rolname='socmind_app') THEN
            GRANT SELECT, INSERT, UPDATE ON github_mgmt_operations TO socmind_app;
          END IF;
        END $$""")


def downgrade():
    op.drop_table("github_mgmt_operations")
