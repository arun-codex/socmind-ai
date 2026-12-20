"""SOCMind 6.0 Network Access Control tables and runtime role grants."""
from alembic import op
import sqlalchemy as sa
from socmind_service.db import GUID, JSONBType, UTCDateTime

revision = "0010_network_access_control"
down_revision = "0009_edge_intelligence"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "network_access_capabilities",
        sa.Column("id", GUID(), primary_key=True),
        sa.Column("asset_id", GUID(), sa.ForeignKey("infra_assets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("capability_key", sa.String(48), nullable=False),
        sa.Column("status", sa.String(24), nullable=False, server_default="pending_discovery"),
        sa.Column("evidence_note", sa.String(400), nullable=True),
        sa.Column("verified_at", UTCDateTime(), nullable=True),
        sa.Column("updated_at", UTCDateTime(), nullable=False),
        sa.UniqueConstraint("asset_id", "capability_key", name="uq_nac_cap_asset_key"),
        sa.CheckConstraint(
            "status IN ('supported','unsupported','pending_discovery')",
            name="ck_nac_cap_status",
        ),
    )

    op.create_table(
        "network_device_policies",
        sa.Column("id", GUID(), primary_key=True),
        sa.Column("device_id", GUID(), sa.ForeignKey("network_devices.id", ondelete="CASCADE"), nullable=False, unique=True),
        sa.Column("asset_id", GUID(), sa.ForeignKey("infra_assets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("mac_address", sa.String(32), nullable=False),
        sa.Column("protected", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("protection_reason", sa.String(160), nullable=True),
        sa.Column("access_state", sa.String(24), nullable=False, server_default="allowed"),
        sa.Column("paused_until", UTCDateTime(), nullable=True),
        sa.Column("schedule_json", JSONBType(), nullable=True),
        sa.Column("bandwidth_limit_kbps", sa.Integer(), nullable=True),
        sa.Column("rx_bytes", sa.BigInteger(), nullable=True),
        sa.Column("tx_bytes", sa.BigInteger(), nullable=True),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("updated_by", GUID(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("updated_at", UTCDateTime(), nullable=False),
        sa.CheckConstraint(
            "access_state IN ('allowed','blocked','paused','quarantined','scheduled')",
            name="ck_nac_policy_state",
        ),
    )
    op.create_index("idx_nac_policy_asset_mac", "network_device_policies", ["asset_id", "mac_address"])

    op.create_table(
        "network_device_history",
        sa.Column("id", GUID(), primary_key=True),
        sa.Column("device_id", GUID(), sa.ForeignKey("network_devices.id", ondelete="CASCADE"), nullable=False),
        sa.Column("asset_id", GUID(), sa.ForeignKey("infra_assets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("event_type", sa.String(32), nullable=False),
        sa.Column("ip_address", sa.String(64), nullable=True),
        sa.Column("summary", sa.String(320), nullable=False),
        sa.Column("actor_id", GUID(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("recorded_at", UTCDateTime(), nullable=False),
    )
    op.create_index("idx_nac_history_device_time", "network_device_history", ["device_id", "recorded_at"])

    op.create_table(
        "network_control_commands",
        sa.Column("id", GUID(), primary_key=True),
        sa.Column("asset_id", GUID(), sa.ForeignKey("infra_assets.id", ondelete="CASCADE"), nullable=False),
        sa.Column("device_id", GUID(), sa.ForeignKey("network_devices.id", ondelete="CASCADE"), nullable=False),
        sa.Column("mac_address", sa.String(32), nullable=False),
        sa.Column("action", sa.String(32), nullable=False),
        sa.Column("payload_json", JSONBType(), nullable=False),
        sa.Column("previous_state_json", JSONBType(), nullable=False),
        sa.Column("nonce", sa.String(64), nullable=False, unique=True),
        sa.Column("expires_at", UTCDateTime(), nullable=False),
        sa.Column("status", sa.String(24), nullable=False, server_default="pending"),
        sa.Column("requested_by", GUID(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("confirmed_by_admin", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("confirmed_at", UTCDateTime(), nullable=True),
        sa.Column("leased_at", UTCDateTime(), nullable=True),
        sa.Column("completed_at", UTCDateTime(), nullable=True),
        sa.Column("verification_note", sa.String(400), nullable=True),
        sa.Column("rollback_of_id", GUID(), sa.ForeignKey("network_control_commands.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", UTCDateTime(), nullable=False),
        sa.CheckConstraint(
            "action IN ('block','unblock','pause','resume','quarantine','unquarantine','schedule','bandwidth_limit','rollback')",
            name="ck_nac_cmd_action",
        ),
        sa.CheckConstraint(
            "status IN ('pending','leased','verified','failed','expired','rolled_back','rejected','unsupported')",
            name="ck_nac_cmd_status",
        ),
    )
    op.create_index("idx_nac_cmd_asset_status", "network_control_commands", ["asset_id", "status", "created_at"])

    if op.get_bind().dialect.name == "postgresql":
        op.execute("""DO $$ BEGIN
          IF EXISTS (SELECT FROM pg_roles WHERE rolname='socmind_app') THEN
            GRANT SELECT, INSERT, UPDATE ON
              network_access_capabilities,
              network_device_policies,
              network_device_history,
              network_control_commands
            TO socmind_app;
          END IF;
        END $$""")


def downgrade():
    op.drop_table("network_control_commands")
    op.drop_table("network_device_history")
    op.drop_table("network_device_policies")
    op.drop_table("network_access_capabilities")
