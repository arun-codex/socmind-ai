"""Extend users and sessions for Auth v2, add verification/reset/MFA tables.

Revision ID: 0005_user_auth_v2
Revises: 0004_live_correlation_index
Create Date: 2026-12-19
"""
from __future__ import annotations

import uuid

import sqlalchemy as sa
from alembic import op
from sqlalchemy import text

revision = "0005_user_auth_v2"
down_revision = "0004_live_correlation_index"
branch_labels = None
depends_on = None


def _is_pg() -> bool:
    return op.get_bind().dialect.name == "postgresql"


def _guid_type():
    return sa.dialects.postgresql.UUID(as_uuid=True) if _is_pg() else sa.String(36)


def _ts_type():
    return sa.DateTime(timezone=True)


def _has_column(table_name: str, column_name: str) -> bool:
    insp = sa.inspect(op.get_bind())
    return any(col["name"] == column_name for col in insp.get_columns(table_name))


def _has_table(table_name: str) -> bool:
    insp = sa.inspect(op.get_bind())
    return table_name in insp.get_table_names()


def upgrade() -> None:
    bind = op.get_bind()
    is_pg = _is_pg()
    guid = _guid_type()
    ts = _ts_type()

    # 1. Extend users table safely
    user_cols = [
        ("full_name", sa.Column("full_name", sa.String(120), nullable=True)),
        ("email", sa.Column("email", sa.String(254), nullable=True)),
        ("pending_approval", sa.Column("pending_approval", sa.Boolean(), nullable=False, server_default=sa.false())),
        ("email_verified_at", sa.Column("email_verified_at", ts, nullable=True)),
        ("updated_at", sa.Column("updated_at", ts, nullable=True)),
        ("last_login_at", sa.Column("last_login_at", ts, nullable=True)),
        ("failed_login_attempts", sa.Column("failed_login_attempts", sa.Integer(), nullable=False, server_default="0")),
        ("locked_until", sa.Column("locked_until", ts, nullable=True)),
        ("totp_secret_enc", sa.Column("totp_secret_enc", sa.Text(), nullable=True)),
        ("totp_enabled_at", sa.Column("totp_enabled_at", ts, nullable=True)),
    ]
    for col_name, col in user_cols:
        if not _has_column("users", col_name):
            op.add_column("users", col)

    # Backfill updated_at for existing users
    bind.execute(text("UPDATE users SET updated_at = created_at WHERE updated_at IS NULL"))

    if is_pg:
        op.alter_column("users", "updated_at", nullable=False)
        # Expand role check constraint to allow viewer alongside analyst and admin
        bind.execute(text("ALTER TABLE users DROP CONSTRAINT IF EXISTS ck_users_role"))
        bind.execute(
            text("ALTER TABLE users ADD CONSTRAINT ck_users_role CHECK (role IN ('viewer','analyst','admin'))")
        )
        bind.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS uq_users_email ON users (email) WHERE email IS NOT NULL"))
        bind.execute(text("CREATE INDEX IF NOT EXISTS idx_users_email ON users (email)"))
    else:
        bind.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS uq_users_email ON users (email)"))

    # 2. Extend sessions table safely
    session_cols = [
        ("id", sa.Column("id", guid, nullable=True)),
        ("ip_address", sa.Column("ip_address", sa.String(64), nullable=True)),
        ("user_agent", sa.Column("user_agent", sa.String(300), nullable=True)),
        ("remember_me", sa.Column("remember_me", sa.Boolean(), nullable=False, server_default=sa.false())),
        ("revoked_at", sa.Column("revoked_at", ts, nullable=True)),
    ]
    for col_name, col in session_cols:
        if not _has_column("sessions", col_name):
            op.add_column("sessions", col)

    # Backfill UUID id for any existing session rows
    rows = bind.execute(text("SELECT token_digest FROM sessions WHERE id IS NULL")).fetchall()
    for (td,) in rows:
        sid = str(uuid.uuid4())
        bind.execute(
            text("UPDATE sessions SET id = :sid WHERE token_digest = :td"),
            {"sid": sid, "td": td},
        )

    if is_pg:
        op.alter_column("sessions", "id", nullable=False)
        bind.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS uq_sessions_id ON sessions (id)"))
        bind.execute(text("CREATE INDEX IF NOT EXISTS idx_sessions_user_active ON sessions (user_id, expires_at)"))
    else:
        bind.execute(text("CREATE UNIQUE INDEX IF NOT EXISTS uq_sessions_id ON sessions (id)"))
        bind.execute(text("CREATE INDEX IF NOT EXISTS idx_sessions_user_active ON sessions (user_id, expires_at)"))

    # 3. Password reset tokens table
    if not _has_table("password_reset_tokens"):
        op.create_table(
            "password_reset_tokens",
            sa.Column("id", guid, primary_key=True),
            sa.Column("user_id", guid, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("token_hash", sa.LargeBinary(), nullable=False, unique=True),
            sa.Column("created_at", ts, nullable=False),
            sa.Column("expires_at", ts, nullable=False),
            sa.Column("used_at", ts, nullable=True),
        )
        op.create_index("idx_pw_reset_user", "password_reset_tokens", ["user_id", "expires_at"])

    # 4. Email verification tokens table
    if not _has_table("email_verification_tokens"):
        op.create_table(
            "email_verification_tokens",
            sa.Column("id", guid, primary_key=True),
            sa.Column("user_id", guid, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("token_hash", sa.LargeBinary(), nullable=False, unique=True),
            sa.Column("created_at", ts, nullable=False),
            sa.Column("expires_at", ts, nullable=False),
            sa.Column("used_at", ts, nullable=True),
        )
        op.create_index("idx_email_verify_user", "email_verification_tokens", ["user_id", "expires_at"])

    # 5. MFA recovery codes table
    if not _has_table("mfa_recovery_codes"):
        op.create_table(
            "mfa_recovery_codes",
            sa.Column("id", guid, primary_key=True),
            sa.Column("user_id", guid, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("code_hash", sa.LargeBinary(), nullable=False),
            sa.Column("created_at", ts, nullable=False),
            sa.Column("used_at", ts, nullable=True),
        )
        op.create_index("idx_mfa_recovery_user", "mfa_recovery_codes", ["user_id"])

    # 6. PostgreSQL least-privilege grants for socmind_app (audit_log stays append-only)
    if is_pg:
        bind.execute(text("""
            DO $$
            BEGIN
                IF EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'socmind_app') THEN
                    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE password_reset_tokens, email_verification_tokens, mfa_recovery_codes TO socmind_app;
                    REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_log FROM socmind_app;
                END IF;
            END
            $$;
        """))


def downgrade() -> None:
    if _has_table("mfa_recovery_codes"):
        op.drop_table("mfa_recovery_codes")
    if _has_table("email_verification_tokens"):
        op.drop_table("email_verification_tokens")
    if _has_table("password_reset_tokens"):
        op.drop_table("password_reset_tokens")
    if _is_pg():
        op.execute(text("DROP INDEX IF EXISTS idx_sessions_user_active"))
        op.execute(text("DROP INDEX IF EXISTS uq_sessions_id"))
        op.execute(text("DROP INDEX IF EXISTS uq_users_email"))
        op.execute(text("DROP INDEX IF EXISTS idx_users_email"))
        op.execute(text("ALTER TABLE users DROP CONSTRAINT IF EXISTS ck_users_role"))
        op.execute(text("ALTER TABLE users ADD CONSTRAINT ck_users_role CHECK (role IN ('analyst','admin'))"))
    for col in ("revoked_at", "remember_me", "user_agent", "ip_address", "id"):
        if _has_column("sessions", col):
            op.drop_column("sessions", col)
    for col in (
        "totp_enabled_at",
        "totp_secret_enc",
        "locked_until",
        "failed_login_attempts",
        "last_login_at",
        "updated_at",
        "email_verified_at",
        "pending_approval",
        "email",
        "full_name",
    ):
        if _has_column("users", col):
            op.drop_column("users", col)
