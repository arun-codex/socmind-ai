"""Add unified live infrastructure telemetry tables (SOCMind AI 4.0).

Revision ID: 0006_live_infrastructure_v4
Revises: 0005_user_auth_v2
Create Date: 2026-12-19
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy import text

revision = "0006_live_infrastructure_v4"
down_revision = "0005_user_auth_v2"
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
    is_pg = _is_pg()
    if not _has_table("infra_assets"):
        op.create_table(
            "infra_assets",
            sa.Column("id", _guid_type(), primary_key=True),
            sa.Column("name", sa.String(120), nullable=False),
            sa.Column("asset_type", sa.String(32), nullable=False),
            sa.Column("target", sa.String(300), nullable=False),
            sa.Column("environment", sa.String(32), nullable=False, server_default="production"),
            sa.Column("data_mode", sa.String(16), nullable=False, server_default="live"),
            sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
            sa.Column("check_interval_seconds", sa.Integer(), nullable=False, server_default="60"),
            sa.Column("status", sa.String(24), nullable=False, server_default="unknown"),
            sa.Column("last_seen_at", _ts_type(), nullable=True),
            sa.Column("metadata_json", _json_type(), nullable=False, server_default=sa.text("'{}'")),
            sa.Column("created_at", _ts_type(), nullable=False),
            sa.Column("updated_at", _ts_type(), nullable=False),
            sa.CheckConstraint(
                "asset_type IN ('website','vm','docker_host','router','endpoint','github_repo')",
                name="ck_infra_assets_type",
            ),
            sa.CheckConstraint(
                "status IN ('online','degraded','offline','unknown')",
                name="ck_infra_assets_status",
            ),
            sa.CheckConstraint("data_mode IN ('live','demo')", name="ck_infra_assets_data_mode"),
        )
        op.create_index("idx_infra_assets_type_mode", "infra_assets", ["asset_type", "data_mode"])

    if not _has_table("infra_collectors"):
        op.create_table(
            "infra_collectors",
            sa.Column("id", _guid_type(), primary_key=True),
            sa.Column("name", sa.String(120), nullable=False),
            sa.Column("collector_type", sa.String(32), nullable=False),
            sa.Column("asset_id", _guid_type(), sa.ForeignKey("infra_assets.id", ondelete="SET NULL"), nullable=True),
            sa.Column("token_hash", sa.LargeBinary(), unique=True, nullable=False),
            sa.Column("token_prefix", sa.String(16), nullable=False),
            sa.Column("version", sa.String(32), nullable=True),
            sa.Column("active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
            sa.Column("last_heartbeat_at", _ts_type(), nullable=True),
            sa.Column("last_ip", sa.String(64), nullable=True),
            sa.Column("capabilities_json", _json_type(), nullable=False, server_default=sa.text("'{}'")),
            sa.Column("created_at", _ts_type(), nullable=False),
            sa.Column("revoked_at", _ts_type(), nullable=True),
            sa.CheckConstraint(
                "collector_type IN ('vm','docker','website_probe','network','endpoint','github')",
                name="ck_infra_collectors_type",
            ),
        )
        op.create_index("idx_infra_collectors_active_hb", "infra_collectors", ["active", "last_heartbeat_at"])

    if not _has_table("infra_metrics"):
        op.create_table(
            "infra_metrics",
            sa.Column("id", _guid_type(), primary_key=True),
            sa.Column("asset_id", _guid_type(), sa.ForeignKey("infra_assets.id", ondelete="CASCADE"), nullable=False),
            sa.Column("collector_id", _guid_type(), sa.ForeignKey("infra_collectors.id", ondelete="SET NULL"), nullable=True),
            sa.Column("metric_name", sa.String(64), nullable=False),
            sa.Column("metric_value", sa.Float(), nullable=False),
            sa.Column("unit", sa.String(24), nullable=False, server_default=""),
            sa.Column("labels_json", _json_type(), nullable=False, server_default=sa.text("'{}'")),
            sa.Column("recorded_at", _ts_type(), nullable=False),
            sa.Column("ingested_at", _ts_type(), nullable=False),
            sa.Column("idempotency_key", sa.String(128), unique=True, nullable=False),
            sa.Column("data_mode", sa.String(16), nullable=False, server_default="live"),
            sa.CheckConstraint("data_mode IN ('live','demo')", name="ck_infra_metrics_data_mode"),
        )
        op.create_index("idx_infra_metrics_asset_name_time", "infra_metrics", ["asset_id", "metric_name", "recorded_at"])
        op.create_index("idx_infra_metrics_mode_time", "infra_metrics", ["data_mode", "recorded_at"])

    if not _has_table("website_checks"):
        op.create_table(
            "website_checks",
            sa.Column("id", _guid_type(), primary_key=True),
            sa.Column("asset_id", _guid_type(), sa.ForeignKey("infra_assets.id", ondelete="CASCADE"), nullable=False),
            sa.Column("checked_at", _ts_type(), nullable=False),
            sa.Column("url", sa.String(300), nullable=False),
            sa.Column("is_up", sa.Boolean(), nullable=False),
            sa.Column("status_code", sa.Integer(), nullable=True),
            sa.Column("response_time_ms", sa.Integer(), nullable=True),
            sa.Column("tls_expiry_at", _ts_type(), nullable=True),
            sa.Column("tls_days_remaining", sa.Integer(), nullable=True),
            sa.Column("error_message", sa.String(300), nullable=True),
            sa.Column("idempotency_key", sa.String(128), unique=True, nullable=False),
        )
        op.create_index("idx_website_checks_asset_time", "website_checks", ["asset_id", "checked_at"])

    if not _has_table("docker_container_snapshots"):
        op.create_table(
            "docker_container_snapshots",
            sa.Column("id", _guid_type(), primary_key=True),
            sa.Column("asset_id", _guid_type(), sa.ForeignKey("infra_assets.id", ondelete="CASCADE"), nullable=False),
            sa.Column("collector_id", _guid_type(), sa.ForeignKey("infra_collectors.id", ondelete="SET NULL"), nullable=True),
            sa.Column("container_id", sa.String(80), nullable=False),
            sa.Column("container_name", sa.String(160), nullable=False),
            sa.Column("image", sa.String(200), nullable=False, server_default=""),
            sa.Column("state", sa.String(32), nullable=False),
            sa.Column("health_status", sa.String(32), nullable=False, server_default="none"),
            sa.Column("cpu_percent", sa.Float(), nullable=True),
            sa.Column("memory_mb", sa.Float(), nullable=True),
            sa.Column("memory_limit_mb", sa.Float(), nullable=True),
            sa.Column("restart_count", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("uptime_seconds", sa.BigInteger(), nullable=True),
            sa.Column("recorded_at", _ts_type(), nullable=False),
            sa.Column("idempotency_key", sa.String(128), unique=True, nullable=False),
        )
        op.create_index(
            "idx_docker_snap_asset_name_time",
            "docker_container_snapshots",
            ["asset_id", "container_name", "recorded_at"],
        )

    if not _has_table("infra_incidents"):
        op.create_table(
            "infra_incidents",
            sa.Column("id", _guid_type(), primary_key=True),
            sa.Column("asset_id", _guid_type(), sa.ForeignKey("infra_assets.id", ondelete="CASCADE"), nullable=False),
            sa.Column("incident_type", sa.String(64), nullable=False),
            sa.Column("severity", sa.String(24), nullable=False, server_default="medium"),
            sa.Column("title", sa.String(180), nullable=False),
            sa.Column("summary", sa.String(500), nullable=False),
            sa.Column("status", sa.String(24), nullable=False, server_default="open"),
            sa.Column("opened_at", _ts_type(), nullable=False),
            sa.Column("resolved_at", _ts_type(), nullable=True),
            sa.Column("metadata_json", _json_type(), nullable=False, server_default=sa.text("'{}'")),
            sa.CheckConstraint("status IN ('open','resolved')", name="ck_infra_incidents_status"),
            sa.CheckConstraint("severity IN ('low','medium','high','critical')", name="ck_infra_incidents_severity"),
        )
        op.create_index("idx_infra_incidents_asset_status", "infra_incidents", ["asset_id", "status"])

    if is_pg:
        bind = op.get_bind()
        role_exists = bind.execute(text("SELECT 1 FROM pg_roles WHERE rolname = 'socmind_app'")).scalar()
        if role_exists:
            for tbl in (
                "infra_assets",
                "infra_collectors",
                "infra_metrics",
                "website_checks",
                "docker_container_snapshots",
                "infra_incidents",
            ):
                op.execute(text(f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {tbl} TO socmind_app"))


def downgrade() -> None:
    for tbl in (
        "infra_incidents",
        "docker_container_snapshots",
        "website_checks",
        "infra_metrics",
        "infra_collectors",
        "infra_assets",
    ):
        if _has_table(tbl):
            op.drop_table(tbl)
