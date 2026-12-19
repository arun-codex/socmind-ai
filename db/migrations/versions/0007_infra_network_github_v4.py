"""Add Phase 4.5-4.7 tables: network_devices, endpoint_security_events, github_repositories, github_webhook_deliveries.

Revision ID: 0007_infra_network_github_v4
Revises: 0006_live_infrastructure_v4
Create Date: 2026-12-19
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy import text

revision = "0007_infra_network_github_v4"
down_revision = "0006_live_infrastructure_v4"
branch_labels = None
depends_on = None


def _is_pg() -> bool:
    return op.get_bind().dialect.name == "postgresql"


def _guid_type():
    return sa.dialects.postgresql.UUID(as_uuid=True) if _is_pg() else sa.String(36)


def _json_type():
    return sa.dialects.postgresql.JSONB() if _is_pg() else sa.JSON()


def _ts_type():
    return sa.DateTime(timezone=True)


def _has_table(table_name: str) -> bool:
    return table_name in sa.inspect(op.get_bind()).get_table_names()


def upgrade() -> None:
    if not _has_table("network_devices"):
        op.create_table(
            "network_devices",
            sa.Column("id", _guid_type(), primary_key=True),
            sa.Column("asset_id", _guid_type(), sa.ForeignKey("infra_assets.id", ondelete="CASCADE"), nullable=False),
            sa.Column("mac_address", sa.String(32), nullable=False),
            sa.Column("ip_address", sa.String(64), nullable=True),
            sa.Column("hostname", sa.String(160), nullable=True),
            sa.Column("vendor", sa.String(120), nullable=True),
            sa.Column("status", sa.String(24), nullable=False, server_default="online"),
            sa.Column("is_known", sa.Boolean(), nullable=False, server_default=sa.text("false")),
            sa.Column("first_seen_at", _ts_type(), nullable=False),
            sa.Column("last_seen_at", _ts_type(), nullable=False),
            sa.Column("metadata_json", _json_type(), nullable=False, server_default=sa.text("'{}'")),
            sa.UniqueConstraint("asset_id", "mac_address", name="uq_network_devices_asset_mac"),
            sa.CheckConstraint("status IN ('online','offline','unknown')", name="ck_network_devices_status"),
        )
        op.create_index("idx_network_devices_asset_seen", "network_devices", ["asset_id", "last_seen_at"])

    if not _has_table("endpoint_security_events"):
        op.create_table(
            "endpoint_security_events",
            sa.Column("id", _guid_type(), primary_key=True),
            sa.Column("asset_id", _guid_type(), sa.ForeignKey("infra_assets.id", ondelete="CASCADE"), nullable=False),
            sa.Column("collector_id", _guid_type(), sa.ForeignKey("infra_collectors.id", ondelete="SET NULL"), nullable=True),
            sa.Column("event_type", sa.String(48), nullable=False),
            sa.Column("severity", sa.String(24), nullable=False, server_default="low"),
            sa.Column("summary", sa.String(400), nullable=False),
            sa.Column("source_ip", sa.String(64), nullable=True),
            sa.Column("username", sa.String(120), nullable=True),
            sa.Column("recorded_at", _ts_type(), nullable=False),
            sa.Column("ingested_at", _ts_type(), nullable=False),
            sa.Column("idempotency_key", sa.String(128), unique=True, nullable=False),
            sa.CheckConstraint("severity IN ('info','low','medium','high','critical')", name="ck_endpoint_sec_sev"),
        )
        op.create_index("idx_endpoint_sec_asset_time", "endpoint_security_events", ["asset_id", "recorded_at"])

    if not _has_table("github_repositories"):
        op.create_table(
            "github_repositories",
            sa.Column("id", _guid_type(), primary_key=True),
            sa.Column("asset_id", _guid_type(), sa.ForeignKey("infra_assets.id", ondelete="CASCADE"), nullable=False, unique=True),
            sa.Column("repo_full_name", sa.String(180), nullable=False, unique=True),
            sa.Column("default_branch", sa.String(80), nullable=True),
            sa.Column("last_commit_sha", sa.String(64), nullable=True),
            sa.Column("last_commit_msg", sa.String(240), nullable=True),
            sa.Column("last_commit_at", _ts_type(), nullable=True),
            sa.Column("open_prs_count", sa.Integer(), nullable=True),
            sa.Column("last_workflow_name", sa.String(160), nullable=True),
            sa.Column("last_workflow_status", sa.String(40), nullable=True),
            sa.Column("last_workflow_conclusion", sa.String(40), nullable=True),
            sa.Column("last_workflow_at", _ts_type(), nullable=True),
            sa.Column("last_deployment_env", sa.String(80), nullable=True),
            sa.Column("last_deployment_state", sa.String(40), nullable=True),
            sa.Column("security_alerts_count", sa.Integer(), nullable=True),
            sa.Column("security_alerts_available", sa.Boolean(), nullable=False, server_default=sa.text("false")),
            sa.Column("last_synced_at", _ts_type(), nullable=True),
            sa.Column("metadata_json", _json_type(), nullable=False, server_default=sa.text("'{}'")),
        )

    if not _has_table("github_webhook_deliveries"):
        op.create_table(
            "github_webhook_deliveries",
            sa.Column("delivery_id", sa.String(128), primary_key=True),
            sa.Column("event_type", sa.String(64), nullable=False),
            sa.Column("repo_full_name", sa.String(180), nullable=True),
            sa.Column("received_at", _ts_type(), nullable=False),
        )

    if _is_pg():
        bind = op.get_bind()
        if bind.execute(text("SELECT 1 FROM pg_roles WHERE rolname = 'socmind_app'")).scalar():
            for tbl in (
                "network_devices",
                "endpoint_security_events",
                "github_repositories",
                "github_webhook_deliveries",
            ):
                op.execute(text(f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {tbl} TO socmind_app"))


def downgrade() -> None:
    for tbl in (
        "github_webhook_deliveries",
        "github_repositories",
        "endpoint_security_events",
        "network_devices",
    ):
        if _has_table(tbl):
            op.drop_table(tbl)
