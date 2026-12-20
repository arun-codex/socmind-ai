"""SQLAlchemy ORM models for SOCMind AI (Phase 1-3)."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from decimal import Decimal

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Computed,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    LargeBinary,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from socmind_service.db import (
    GUID,
    Base,
    INETType,
    JSONBType,
    TextArrayType,
    UTCDateTime,
)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    handle: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    full_name: Mapped[str | None] = mapped_column(String(120), nullable=True)
    email: Mapped[str | None] = mapped_column(String(254), unique=True, nullable=True)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    role: Mapped[str] = mapped_column(Text, nullable=False)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    pending_approval: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    email_verified_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow, onupdate=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    failed_login_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    totp_secret_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    totp_enabled_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)

    __table_args__ = (
        CheckConstraint("role IN ('viewer','analyst','admin')", name="ck_users_role"),
        Index("idx_users_email", "email"),
    )


class SessionRecord(Base):
    __tablename__ = "sessions"

    token_digest: Mapped[bytes] = mapped_column(LargeBinary, primary_key=True)
    id: Mapped[uuid.UUID] = mapped_column(GUID(), unique=True, nullable=False, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(GUID(), ForeignKey("users.id"), nullable=False)
    csrf_digest: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(300), nullable=True)
    remember_me: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    seen_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)

    user: Mapped[User] = relationship("User")

    __table_args__ = (
        CheckConstraint("expires_at > created_at", name="ck_sessions_expiry"),
        Index("idx_sessions_user_active", "user_id", "expires_at"),
    )


class PasswordResetToken(Base):
    __tablename__ = "password_reset_tokens"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(GUID(), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    token_hash: Mapped[bytes] = mapped_column(LargeBinary, unique=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)

    __table_args__ = (Index("idx_pw_reset_user", "user_id", "expires_at"),)


class EmailVerificationToken(Base):
    __tablename__ = "email_verification_tokens"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(GUID(), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    token_hash: Mapped[bytes] = mapped_column(LargeBinary, unique=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)

    __table_args__ = (Index("idx_email_verify_user", "user_id", "expires_at"),)


class MfaRecoveryCode(Base):
    __tablename__ = "mfa_recovery_codes"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(GUID(), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    code_hash: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    used_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)

    __table_args__ = (Index("idx_mfa_recovery_user", "user_id"),)


class Asset(Base):
    __tablename__ = "assets"

    asset_ref: Mapped[str] = mapped_column(String(64), primary_key=True)
    critical: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)


class LogSource(Base):
    __tablename__ = "log_sources"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(100), unique=True, nullable=False)
    source_type: Mapped[str] = mapped_column(String(32), nullable=False)
    data_mode: Mapped[str] = mapped_column(String(16), nullable=False, default="live")
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="connecting")
    config_json: Mapped[dict] = mapped_column(JSONBType(), nullable=False, default=dict)
    created_by: Mapped[uuid.UUID] = mapped_column(GUID(), ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)

    __table_args__ = (
        CheckConstraint(
            "source_type IN ('csv_json','ingest_api','app_auth','linux_auth','web_access','firewall','synthetic')",
            name="ck_log_sources_type",
        ),
        CheckConstraint("data_mode IN ('demo','live')", name="ck_log_sources_mode"),
        CheckConstraint(
            "status IN ('connected','connecting','disconnected','degraded','disabled','error')",
            name="ck_log_sources_status",
        ),
    )


class IngestionCredential(Base):
    __tablename__ = "ingestion_credentials"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    source_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("log_sources.id", ondelete="CASCADE"), nullable=False
    )
    key_prefix: Mapped[str] = mapped_column(String(20), nullable=False)
    secret_digest: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_by: Mapped[uuid.UUID] = mapped_column(GUID(), ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)

    __table_args__ = (Index("idx_ingest_creds_source", "source_id", "active"),)


class SourceHealth(Base):
    __tablename__ = "source_health"

    source_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("log_sources.id", ondelete="CASCADE"), primary_key=True
    )
    last_event_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    last_heartbeat_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    events_received: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    parsing_errors: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    avg_latency_ms: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    last_error: Mapped[str | None] = mapped_column(String(300), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


class ImportJob(Base):
    __tablename__ = "imports"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    uploaded_by: Mapped[uuid.UUID] = mapped_column(GUID(), ForeignKey("users.id"), nullable=False)
    digest: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    state: Mapped[str] = mapped_column(Text, nullable=False, default="queued")
    accepted: Mapped[int] = mapped_column(Integer, nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    lease_token: Mapped[uuid.UUID | None] = mapped_column(GUID(), nullable=True)
    lease_until: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    error_code: Mapped[str | None] = mapped_column(String(60), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)

    __table_args__ = (
        CheckConstraint("state IN ('queued','running','complete','failed')", name="ck_imports_state"),
        CheckConstraint("accepted BETWEEN 1 AND 10000", name="ck_imports_accepted"),
        CheckConstraint("attempts BETWEEN 0 AND 3", name="ck_imports_attempts"),
        CheckConstraint(
            "(state = 'running' AND lease_token IS NOT NULL AND lease_until IS NOT NULL) "
            "OR (state <> 'running' AND lease_token IS NULL AND lease_until IS NULL)",
            name="ck_imports_lease",
        ),
        Index(
            "queue_pick",
            "state",
            "created_at",
            postgresql_where=text("state IN ('queued','running')"),
        ),
    )


class Event(Base):
    __tablename__ = "events"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    import_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID(), ForeignKey("imports.id", ondelete="CASCADE"), nullable=True
    )
    source_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID(), ForeignKey("log_sources.id", ondelete="SET NULL"), nullable=True
    )
    event_ref: Mapped[str] = mapped_column(String(64), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    ingested_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    source_ip: Mapped[str] = mapped_column(INETType(), nullable=False)
    dest_ip: Mapped[str | None] = mapped_column(INETType(), nullable=True)
    src_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str | None] = mapped_column(String(16), nullable=True)
    category: Mapped[str] = mapped_column(String(64), nullable=False, default="authentication")
    action: Mapped[str] = mapped_column(String(64), nullable=False, default="login")
    user_ref: Mapped[str] = mapped_column(String(64), nullable=False)
    asset_ref: Mapped[str] = mapped_column(String(64), ForeignKey("assets.asset_ref"), nullable=False)
    hostname_alias: Mapped[str | None] = mapped_column(String(128), nullable=True)
    outcome: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False, default="informational")
    country_code: Mapped[str | None] = mapped_column(String(8), nullable=True)
    rule_refs: Mapped[list[str]] = mapped_column(TextArrayType(), nullable=False, default=list)
    metadata_json: Mapped[dict] = mapped_column(JSONBType(), nullable=False, default=dict)
    data_mode: Mapped[str] = mapped_column(String(16), nullable=False, default="demo")
    processing_status: Mapped[str] = mapped_column(String(24), nullable=False, default="processed")

    __table_args__ = (
        UniqueConstraint("import_id", "event_ref", name="uq_events_import_ref"),
        UniqueConstraint("import_id", "id", name="uq_events_import_id"),
        CheckConstraint("import_id IS NOT NULL OR source_id IS NOT NULL", name="ck_events_origin"),
        CheckConstraint("outcome IN ('failure','success')", name="ck_events_outcome"),
        CheckConstraint("data_mode IN ('demo','live')", name="ck_events_mode"),
        CheckConstraint("processing_status IN ('queued','processed','error')", name="ck_events_proc"),
        Index("event_window", "import_id", "source_ip", "asset_ref", "occurred_at"),
        Index("idx_events_stream", "data_mode", "ingested_at", "id"),
        Index("idx_events_source_ref", "source_id", "event_ref"),
        Index(
            "idx_events_live_window",
            "source_id",
            "source_ip",
            "asset_ref",
            "occurred_at",
            postgresql_where=text("source_id IS NOT NULL"),
        ),
    )


class StreamCheckpoint(Base):
    __tablename__ = "stream_checkpoints"

    stream_name: Mapped[str] = mapped_column(String(64), primary_key=True)
    last_event_time: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    last_event_id: Mapped[uuid.UUID | None] = mapped_column(GUID(), nullable=True)
    events_processed: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


class FailedEventQuarantine(Base):
    __tablename__ = "failed_events_quarantine"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    source_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID(), ForeignKey("log_sources.id", ondelete="SET NULL"), nullable=True
    )
    raw_excerpt: Mapped[str] = mapped_column(String(1000), nullable=False)
    error_code: Mapped[str] = mapped_column(String(64), nullable=False)
    error_message: Mapped[str] = mapped_column(String(400), nullable=False)
    data_mode: Mapped[str] = mapped_column(String(16), nullable=False, default="live")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


class ModelRegistry(Base):
    __tablename__ = "models"

    version: Mapped[str] = mapped_column(String(64), primary_key=True)
    artifact_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    feature_version: Mapped[str] = mapped_column(String(64), nullable=False)
    metrics: Mapped[dict] = mapped_column(JSONBType(), nullable=False)
    registered_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    title: Mapped[str] = mapped_column(String(120), nullable=False)
    owner_id: Mapped[uuid.UUID] = mapped_column(GUID(), ForeignKey("users.id"), nullable=False)
    state: Mapped[str] = mapped_column(Text, nullable=False, default="open")
    resolution: Mapped[str | None] = mapped_column(String(2000), nullable=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    data_mode: Mapped[str] = mapped_column(String(16), nullable=False, default="demo")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    closed_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)

    __table_args__ = (
        CheckConstraint("state IN ('open','investigating','closed')", name="ck_incidents_state"),
        CheckConstraint("data_mode IN ('demo','live')", name="ck_incidents_mode"),
        CheckConstraint("version > 0", name="ck_incidents_version"),
        CheckConstraint(
            "(state = 'closed' AND closed_at IS NOT NULL AND length(trim(coalesce(resolution,''))) > 0) "
            "OR (state <> 'closed' AND closed_at IS NULL)",
            name="ck_incidents_closure",
        ),
    )


def compute_severity(risk: int) -> str:
    if risk >= 90:
        return "critical"
    if risk >= 70:
        return "high"
    if risk >= 40:
        return "medium"
    if risk >= 20:
        return "low"
    return "informational"


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    import_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID(), ForeignKey("imports.id", ondelete="CASCADE"), nullable=True
    )
    source_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID(), ForeignKey("log_sources.id", ondelete="SET NULL"), nullable=True
    )
    source_ip: Mapped[str] = mapped_column(INETType(), nullable=False)
    asset_ref: Mapped[str] = mapped_column(String(64), ForeignKey("assets.asset_ref"), nullable=False)
    window_start: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    rule_ids: Mapped[list[str]] = mapped_column(TextArrayType(), nullable=False)
    rule_version: Mapped[str] = mapped_column(String(64), nullable=False)
    facts: Mapped[dict] = mapped_column(JSONBType(), nullable=False)
    critical_snapshot: Mapped[bool] = mapped_column(Boolean, nullable=False)
    rule_points: Mapped[int] = mapped_column(Integer, nullable=False)
    model_version: Mapped[str | None] = mapped_column(
        String(64), ForeignKey("models.version"), nullable=True
    )
    model_score: Mapped[Decimal | None] = mapped_column(Numeric(7, 6), nullable=True)
    risk: Mapped[int] = mapped_column(Integer, nullable=False)
    severity: Mapped[str] = mapped_column(
        Text,
        Computed(
            "CASE WHEN risk >= 90 THEN 'critical' WHEN risk >= 70 THEN 'high' "
            "WHEN risk >= 40 THEN 'medium' WHEN risk >= 20 THEN 'low' ELSE 'informational' END",
            persisted=True,
        ),
        nullable=False,
    )
    owner_id: Mapped[uuid.UUID | None] = mapped_column(GUID(), ForeignKey("users.id"), nullable=True)
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID(), ForeignKey("incidents.id"), nullable=True
    )
    state: Mapped[str] = mapped_column(Text, nullable=False, default="new")
    disposition: Mapped[str | None] = mapped_column(String(2000), nullable=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    data_mode: Mapped[str] = mapped_column(String(16), nullable=False, default="demo")
    country_code: Mapped[str | None] = mapped_column(String(8), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)

    __table_args__ = (
        UniqueConstraint("import_id", "source_ip", "asset_ref", "window_start", name="uq_alerts_group"),
        UniqueConstraint("import_id", "id", name="uq_alerts_import_id"),
        CheckConstraint("import_id IS NOT NULL OR source_id IS NOT NULL", name="ck_alerts_origin"),
        CheckConstraint("data_mode IN ('demo','live')", name="ck_alerts_mode"),
        CheckConstraint("rule_points BETWEEN 0 AND 100", name="ck_alerts_rule_points"),
        CheckConstraint("model_score BETWEEN 0 AND 1", name="ck_alerts_model_score"),
        CheckConstraint("risk BETWEEN 0 AND 100", name="ck_alerts_risk"),
        CheckConstraint("(model_version IS NULL) = (model_score IS NULL)", name="ck_alerts_model_pair"),
        CheckConstraint(
            "state IN ('new','investigating','escalated','resolved','false_positive')",
            name="ck_alerts_state",
        ),
        CheckConstraint("version > 0", name="ck_alerts_version"),
        CheckConstraint("state = 'new' OR owner_id IS NOT NULL", name="ck_alerts_owner"),
        CheckConstraint("state <> 'escalated' OR incident_id IS NOT NULL", name="ck_alerts_incident"),
        CheckConstraint(
            "state NOT IN ('resolved','false_positive') OR length(trim(coalesce(disposition,''))) > 0",
            name="ck_alerts_disposition",
        ),
        Index(
            "alert_queue",
            text("risk DESC, window_start DESC, id"),
            postgresql_where=text("state IN ('new','investigating','escalated')"),
        ),
        Index("case_members", "incident_id"),
        Index(
            "uq_alerts_live_group",
            "source_id",
            "source_ip",
            "asset_ref",
            "window_start",
            unique=True,
            postgresql_where=text("import_id IS NULL AND source_id IS NOT NULL"),
        ),
        Index("idx_alerts_mode_risk", "data_mode", "risk", "window_start"),
    )


class AlertEvent(Base):
    __tablename__ = "alert_events"

    import_id: Mapped[uuid.UUID | None] = mapped_column(GUID(), nullable=True)
    alert_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("alerts.id", ondelete="CASCADE"), primary_key=True
    )
    event_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("events.id", ondelete="CASCADE"), primary_key=True
    )

    __table_args__ = (
        ForeignKeyConstraint(
            ["import_id", "alert_id"],
            ["alerts.import_id", "alerts.id"],
            ondelete="CASCADE",
            name="fk_alert_events_alert",
        ),
        ForeignKeyConstraint(
            ["import_id", "event_id"],
            ["events.import_id", "events.id"],
            ondelete="CASCADE",
            name="fk_alert_events_event",
        ),
    )


class Note(Base):
    __tablename__ = "notes"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    author_id: Mapped[uuid.UUID] = mapped_column(GUID(), ForeignKey("users.id"), nullable=False)
    alert_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID(), ForeignKey("alerts.id", ondelete="CASCADE"), nullable=True
    )
    incident_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID(), ForeignKey("incidents.id", ondelete="CASCADE"), nullable=True
    )
    body: Mapped[str] = mapped_column(String(2000), nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)

    __table_args__ = (
        CheckConstraint("length(trim(body)) > 0", name="ck_notes_body"),
        CheckConstraint(
            "(alert_id IS NOT NULL AND incident_id IS NULL) "
            "OR (alert_id IS NULL AND incident_id IS NOT NULL)",
            name="ck_notes_single_parent",
        ),
    )


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(GUID(), ForeignKey("users.id"), nullable=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    target_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target_id: Mapped[str] = mapped_column(String(80), nullable=False)
    request_id: Mapped[uuid.UUID] = mapped_column(GUID(), nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    change_summary: Mapped[dict] = mapped_column(JSONBType(), nullable=False, default=dict)

    __table_args__ = (Index("audit_time", text("occurred_at DESC")),)


class GeolocationCache(Base):
    __tablename__ = "geolocation_cache"

    ip_address: Mapped[str] = mapped_column(String(64), primary_key=True)
    is_private: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_simulated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    country_code: Mapped[str | None] = mapped_column(String(8), nullable=True)
    country_name: Mapped[str | None] = mapped_column(String(100), nullable=True)
    city: Mapped[str | None] = mapped_column(String(100), nullable=True)
    region: Mapped[str | None] = mapped_column(String(100), nullable=True)
    latitude: Mapped[float | None] = mapped_column(Float, nullable=True)
    longitude: Mapped[float | None] = mapped_column(Float, nullable=True)
    provider: Mapped[str] = mapped_column(String(40), nullable=False, default="offline")
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


class CopilotConversation(Base):
    __tablename__ = "copilot_conversations"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(GUID(), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    title: Mapped[str] = mapped_column(String(140), nullable=False)
    mode: Mapped[str] = mapped_column(String(24), nullable=False, default="analyst")
    language: Mapped[str] = mapped_column(String(16), nullable=False, default="en")
    data_mode: Mapped[str] = mapped_column(String(16), nullable=False, default="demo")
    context_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    context_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)

    __table_args__ = (
        CheckConstraint("mode IN ('beginner','analyst')", name="ck_copilot_mode"),
        CheckConstraint("language IN ('en','hi','hinglish')", name="ck_copilot_lang"),
        Index("idx_copilot_user_updated", "user_id", "updated_at"),
    )


class CopilotMessage(Base):
    __tablename__ = "copilot_messages"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    conversation_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("copilot_conversations.id", ondelete="CASCADE"), nullable=False
    )
    role: Mapped[str] = mapped_column(String(16), nullable=False)
    content_markdown: Mapped[str] = mapped_column(Text, nullable=False)
    structured_json: Mapped[dict | None] = mapped_column(JSONBType(), nullable=True)
    provider: Mapped[str] = mapped_column(String(40), nullable=False, default="deterministic")
    model_name: Mapped[str | None] = mapped_column(String(100), nullable=True)
    latency_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)

    __table_args__ = (CheckConstraint("role IN ('user','assistant')", name="ck_copilot_msg_role"),)


class CopilotEvidence(Base):
    __tablename__ = "copilot_evidence"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    message_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("copilot_messages.id", ondelete="CASCADE"), nullable=False
    )
    ref_type: Mapped[str] = mapped_column(String(24), nullable=False)
    ref_id: Mapped[str] = mapped_column(String(80), nullable=False)
    label: Mapped[str] = mapped_column(String(160), nullable=False)


class CopilotFeedback(Base):
    __tablename__ = "copilot_feedback"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    message_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("copilot_messages.id", ondelete="CASCADE"), nullable=False
    )
    user_id: Mapped[uuid.UUID] = mapped_column(GUID(), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    rating: Mapped[str] = mapped_column(String(16), nullable=False)
    comment: Mapped[str | None] = mapped_column(String(500), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)

    __table_args__ = (CheckConstraint("rating IN ('helpful','unhelpful')", name="ck_copilot_rating"),)


class AIUsage(Base):
    __tablename__ = "ai_usage"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(GUID(), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    provider: Mapped[str] = mapped_column(String(40), nullable=False)
    model_name: Mapped[str | None] = mapped_column(String(100), nullable=True)
    prompt_chars: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    response_chars: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    latency_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    fallback_used: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


class Notification(Base):
    __tablename__ = "notifications"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID | None] = mapped_column(GUID(), ForeignKey("users.id", ondelete="CASCADE"), nullable=True)
    ntype: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False, default="info")
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    summary: Mapped[str] = mapped_column(String(400), nullable=False)
    target_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    target_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    data_mode: Mapped[str] = mapped_column(String(16), nullable=False, default="demo")
    dedupe_key: Mapped[str | None] = mapped_column(String(120), nullable=True)
    read: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)

    __table_args__ = (Index("idx_notifications_mode_time", "data_mode", "created_at"),)


class NotificationPreference(Base):
    __tablename__ = "notification_preferences"

    user_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    min_severity: Mapped[str] = mapped_column(String(24), nullable=False, default="medium")
    browser_push: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    sound_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    cooldown_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=60)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


class SavedFilter(Base):
    __tablename__ = "saved_filters"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(GUID(), ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    scope: Mapped[str] = mapped_column(String(32), nullable=False)
    name: Mapped[str] = mapped_column(String(80), nullable=False)
    filter_json: Mapped[dict] = mapped_column(JSONBType(), nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


# ---------------------------------------------------------------------------
# Phase 4.0+: Unified Live Infrastructure Telemetry (strictly separate from
# authentication security events and verified-demo Gemini fixtures)
# ---------------------------------------------------------------------------


class InfraAsset(Base):
    __tablename__ = "infra_assets"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    asset_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target: Mapped[str] = mapped_column(String(300), nullable=False)
    environment: Mapped[str] = mapped_column(String(32), nullable=False, default="production")
    data_mode: Mapped[str] = mapped_column(String(16), nullable=False, default="live")
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    check_interval_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=60)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="unknown")
    last_seen_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    metadata_json: Mapped[dict] = mapped_column(JSONBType(), nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow, onupdate=utcnow)

    __table_args__ = (
        CheckConstraint(
            "asset_type IN ('website','vm','docker_host','router','endpoint','github_repo')",
            name="ck_infra_assets_type",
        ),
        CheckConstraint(
            "status IN ('online','degraded','offline','unknown')",
            name="ck_infra_assets_status",
        ),
        CheckConstraint("data_mode IN ('live','demo')", name="ck_infra_assets_data_mode"),
        Index("idx_infra_assets_type_mode", "asset_type", "data_mode"),
    )


class InfraCollector(Base):
    __tablename__ = "infra_collectors"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    collector_type: Mapped[str] = mapped_column(String(32), nullable=False)
    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID(), ForeignKey("infra_assets.id", ondelete="SET NULL"), nullable=True
    )
    token_hash: Mapped[bytes] = mapped_column(LargeBinary, unique=True, nullable=False)
    token_prefix: Mapped[str] = mapped_column(String(16), nullable=False)
    version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    last_heartbeat_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    last_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    capabilities_json: Mapped[dict] = mapped_column(JSONBType(), nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)

    __table_args__ = (
        CheckConstraint(
            "collector_type IN ('vm','docker','website_probe','network','endpoint','github')",
            name="ck_infra_collectors_type",
        ),
        Index("idx_infra_collectors_active_hb", "active", "last_heartbeat_at"),
    )


class InfraMetric(Base):
    __tablename__ = "infra_metrics"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    asset_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("infra_assets.id", ondelete="CASCADE"), nullable=False
    )
    collector_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID(), ForeignKey("infra_collectors.id", ondelete="SET NULL"), nullable=True
    )
    metric_name: Mapped[str] = mapped_column(String(64), nullable=False)
    metric_value: Mapped[float] = mapped_column(Float, nullable=False)
    unit: Mapped[str] = mapped_column(String(24), nullable=False, default="")
    labels_json: Mapped[dict] = mapped_column(JSONBType(), nullable=False, default=dict)
    recorded_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    ingested_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    idempotency_key: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    data_mode: Mapped[str] = mapped_column(String(16), nullable=False, default="live")

    __table_args__ = (
        CheckConstraint("data_mode IN ('live','demo')", name="ck_infra_metrics_data_mode"),
        Index("idx_infra_metrics_asset_name_time", "asset_id", "metric_name", "recorded_at"),
        Index("idx_infra_metrics_mode_time", "data_mode", "recorded_at"),
    )


class WebsiteCheck(Base):
    __tablename__ = "website_checks"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    asset_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("infra_assets.id", ondelete="CASCADE"), nullable=False
    )
    checked_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    url: Mapped[str] = mapped_column(String(300), nullable=False)
    is_up: Mapped[bool] = mapped_column(Boolean, nullable=False)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    response_time_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    tls_expiry_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    tls_days_remaining: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error_message: Mapped[str | None] = mapped_column(String(300), nullable=True)
    idempotency_key: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)

    __table_args__ = (Index("idx_website_checks_asset_time", "asset_id", "checked_at"),)


class DockerContainerSnapshot(Base):
    __tablename__ = "docker_container_snapshots"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    asset_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("infra_assets.id", ondelete="CASCADE"), nullable=False
    )
    collector_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID(), ForeignKey("infra_collectors.id", ondelete="SET NULL"), nullable=True
    )
    container_id: Mapped[str] = mapped_column(String(80), nullable=False)
    container_name: Mapped[str] = mapped_column(String(160), nullable=False)
    image: Mapped[str] = mapped_column(String(200), nullable=False, default="")
    state: Mapped[str] = mapped_column(String(32), nullable=False)
    health_status: Mapped[str] = mapped_column(String(32), nullable=False, default="none")
    cpu_percent: Mapped[float | None] = mapped_column(Float, nullable=True)
    memory_mb: Mapped[float | None] = mapped_column(Float, nullable=True)
    memory_limit_mb: Mapped[float | None] = mapped_column(Float, nullable=True)
    restart_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    uptime_seconds: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)

    __table_args__ = (
        Index("idx_docker_snap_asset_name_time", "asset_id", "container_name", "recorded_at"),
    )


class InfraIncident(Base):
    __tablename__ = "infra_incidents"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    asset_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("infra_assets.id", ondelete="CASCADE"), nullable=False
    )
    incident_type: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False, default="medium")
    title: Mapped[str] = mapped_column(String(180), nullable=False)
    summary: Mapped[str] = mapped_column(String(500), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="open")
    opened_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    resolved_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    metadata_json: Mapped[dict] = mapped_column(JSONBType(), nullable=False, default=dict)

    __table_args__ = (
        CheckConstraint("status IN ('open','resolved')", name="ck_infra_incidents_status"),
        CheckConstraint("severity IN ('low','medium','high','critical')", name="ck_infra_incidents_severity"),
        Index("idx_infra_incidents_asset_status", "asset_id", "status"),
    )


class NetworkDevice(Base):
    __tablename__ = "network_devices"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    asset_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("infra_assets.id", ondelete="CASCADE"), nullable=False
    )
    mac_address: Mapped[str] = mapped_column(String(32), nullable=False)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    hostname: Mapped[str | None] = mapped_column(String(160), nullable=True)
    vendor: Mapped[str | None] = mapped_column(String(120), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="online")
    is_known: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    first_seen_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    metadata_json: Mapped[dict] = mapped_column(JSONBType(), nullable=False, default=dict)

    __table_args__ = (
        UniqueConstraint("asset_id", "mac_address", name="uq_network_devices_asset_mac"),
        CheckConstraint("status IN ('online','offline','unknown')", name="ck_network_devices_status"),
        Index("idx_network_devices_asset_seen", "asset_id", "last_seen_at"),
    )


class EndpointSecurityEvent(Base):
    __tablename__ = "endpoint_security_events"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    asset_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("infra_assets.id", ondelete="CASCADE"), nullable=False
    )
    collector_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID(), ForeignKey("infra_collectors.id", ondelete="SET NULL"), nullable=True
    )
    event_type: Mapped[str] = mapped_column(String(48), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False, default="low")
    summary: Mapped[str] = mapped_column(String(400), nullable=False)
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    username: Mapped[str | None] = mapped_column(String(120), nullable=True)
    recorded_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    ingested_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    idempotency_key: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)

    __table_args__ = (
        CheckConstraint("severity IN ('info','low','medium','high','critical')", name="ck_endpoint_sec_sev"),
        Index("idx_endpoint_sec_asset_time", "asset_id", "recorded_at"),
    )


class GitHubRepositoryState(Base):
    __tablename__ = "github_repositories"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    asset_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("infra_assets.id", ondelete="CASCADE"), nullable=False, unique=True
    )
    repo_full_name: Mapped[str] = mapped_column(String(180), nullable=False, unique=True)
    default_branch: Mapped[str | None] = mapped_column(String(80), nullable=True)
    last_commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_commit_msg: Mapped[str | None] = mapped_column(String(240), nullable=True)
    last_commit_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    open_prs_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_workflow_name: Mapped[str | None] = mapped_column(String(160), nullable=True)
    last_workflow_status: Mapped[str | None] = mapped_column(String(40), nullable=True)
    last_workflow_conclusion: Mapped[str | None] = mapped_column(String(40), nullable=True)
    last_workflow_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    last_deployment_env: Mapped[str | None] = mapped_column(String(80), nullable=True)
    last_deployment_state: Mapped[str | None] = mapped_column(String(40), nullable=True)
    security_alerts_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    security_alerts_available: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    last_synced_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    metadata_json: Mapped[dict] = mapped_column(JSONBType(), nullable=False, default=dict)


class GitHubWebhookDelivery(Base):
    __tablename__ = "github_webhook_deliveries"

    delivery_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    repo_full_name: Mapped[str | None] = mapped_column(String(180), nullable=True)
    received_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


class EdgeIntelSource(Base):
    """Dedicated edge token cannot authenticate other collector or log endpoints."""
    __tablename__ = "edge_intel_sources"
    data_mode: Mapped[str] = mapped_column(String(16), nullable=False)
    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    asset_id: Mapped[uuid.UUID] = mapped_column(GUID(), ForeignKey("infra_assets.id"), nullable=False)
    owner_id: Mapped[uuid.UUID] = mapped_column(GUID(), ForeignKey("users.id"), nullable=False)
    token_hash: Mapped[bytes] = mapped_column(LargeBinary, unique=True, nullable=False)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


class EdgeIntelEpisode(Base):
    __tablename__ = "edge_intel_episodes"
    source_id: Mapped[uuid.UUID] = mapped_column(GUID(), ForeignKey("edge_intel_sources.id"), primary_key=True)
    group_key: Mapped[str] = mapped_column(String(64), primary_key=True)
    opened_at: Mapped[datetime] = mapped_column(UTCDateTime(), primary_key=True)
    last_observed_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    alert_id: Mapped[uuid.UUID] = mapped_column(GUID(), ForeignKey("alerts.id"), unique=True, nullable=False)


class NetworkAccessCapability(Base):
    """Verified native access-control capability registry per router asset."""
    __tablename__ = "network_access_capabilities"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    asset_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("infra_assets.id", ondelete="CASCADE"), nullable=False
    )
    capability_key: Mapped[str] = mapped_column(String(48), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending_discovery")
    evidence_note: Mapped[str | None] = mapped_column(String(400), nullable=True)
    verified_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)

    __table_args__ = (
        UniqueConstraint("asset_id", "capability_key", name="uq_nac_cap_asset_key"),
        CheckConstraint(
            "status IN ('supported','unsupported','pending_discovery')",
            name="ck_nac_cap_status",
        ),
    )


class NetworkDevicePolicy(Base):
    """Access-control state & protection flags per observed network device."""
    __tablename__ = "network_device_policies"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    device_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("network_devices.id", ondelete="CASCADE"), nullable=False, unique=True
    )
    asset_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("infra_assets.id", ondelete="CASCADE"), nullable=False
    )
    mac_address: Mapped[str] = mapped_column(String(32), nullable=False)
    protected: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    protection_reason: Mapped[str | None] = mapped_column(String(160), nullable=True)
    access_state: Mapped[str] = mapped_column(String(24), nullable=False, default="allowed")
    paused_until: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    schedule_json: Mapped[dict | None] = mapped_column(JSONBType(), nullable=True)
    bandwidth_limit_kbps: Mapped[int | None] = mapped_column(Integer, nullable=True)
    rx_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    tx_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    updated_by: Mapped[uuid.UUID | None] = mapped_column(
        GUID(), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)

    __table_args__ = (
        CheckConstraint(
            "access_state IN ('allowed','blocked','paused','quarantined','scheduled')",
            name="ck_nac_policy_state",
        ),
        Index("idx_nac_policy_asset_mac", "asset_id", "mac_address"),
    )


class NetworkDeviceHistory(Base):
    """Audit-grade connection and access-control history per device."""
    __tablename__ = "network_device_history"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    device_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("network_devices.id", ondelete="CASCADE"), nullable=False
    )
    asset_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("infra_assets.id", ondelete="CASCADE"), nullable=False
    )
    event_type: Mapped[str] = mapped_column(String(32), nullable=False)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    summary: Mapped[str] = mapped_column(String(320), nullable=False)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID(), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    recorded_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)

    __table_args__ = (
        Index("idx_nac_history_device_time", "device_id", "recorded_at"),
    )


class NetworkControlCommand(Base):
    """Authenticated outbound command channel queue with expiry and replay nonce."""
    __tablename__ = "network_control_commands"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    asset_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("infra_assets.id", ondelete="CASCADE"), nullable=False
    )
    device_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("network_devices.id", ondelete="CASCADE"), nullable=False
    )
    mac_address: Mapped[str] = mapped_column(String(32), nullable=False)
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    payload_json: Mapped[dict] = mapped_column(JSONBType(), nullable=False, default=dict)
    previous_state_json: Mapped[dict] = mapped_column(JSONBType(), nullable=False, default=dict)
    nonce: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending")
    requested_by: Mapped[uuid.UUID] = mapped_column(GUID(), ForeignKey("users.id"), nullable=False)
    confirmed_by_admin: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    confirmed_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    leased_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    verification_note: Mapped[str | None] = mapped_column(String(400), nullable=True)
    rollback_of_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID(), ForeignKey("network_control_commands.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)

    __table_args__ = (
        CheckConstraint(
            "action IN ('block','unblock','pause','resume','quarantine','unquarantine','schedule','bandwidth_limit','rollback')",
            name="ck_nac_cmd_action",
        ),
        CheckConstraint(
            "status IN ('pending','leased','verified','failed','expired','rolled_back','rejected','unsupported')",
            name="ck_nac_cmd_status",
        ),
        Index("idx_nac_cmd_asset_status", "asset_id", "status", "created_at"),
    )


class GitHubEvent(Base):
    """Sanitized GitHub repository event log (no source code, secrets, or raw logs)."""
    __tablename__ = "github_events"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    asset_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("infra_assets.id", ondelete="CASCADE"), nullable=False
    )
    repo_full_name: Mapped[str] = mapped_column(String(180), nullable=False)
    category: Mapped[str] = mapped_column(String(32), nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False, default="info")
    kind: Mapped[str] = mapped_column(String(24), nullable=False, default="operational")
    actor_login: Mapped[str | None] = mapped_column(String(120), nullable=True)
    summary: Mapped[str] = mapped_column(String(400), nullable=False)
    source_url: Mapped[str | None] = mapped_column(String(400), nullable=True)
    metadata_json: Mapped[dict] = mapped_column(JSONBType(), nullable=False, default=dict)
    idempotency_key: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    data_mode: Mapped[str] = mapped_column(String(16), nullable=False, default="live")
    occurred_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    ingested_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)

    __table_args__ = (
        CheckConstraint("severity IN ('info','low','medium','high','critical')", name="ck_gh_ev_sev"),
        CheckConstraint("kind IN ('operational','security')", name="ck_gh_ev_kind"),
        Index("idx_gh_events_repo_time", "repo_full_name", "occurred_at"),
    )


class GitHubSecurityAlert(Base):
    """Normalized Dependabot, Code Scanning, and Secret Scanning metadata (no secret values)."""
    __tablename__ = "github_security_alerts"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    asset_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("infra_assets.id", ondelete="CASCADE"), nullable=False
    )
    repo_full_name: Mapped[str] = mapped_column(String(180), nullable=False)
    alert_source: Mapped[str] = mapped_column(String(32), nullable=False)
    external_number: Mapped[int] = mapped_column(Integer, nullable=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False, default="medium")
    state: Mapped[str] = mapped_column(String(32), nullable=False, default="open")
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    rule_or_package: Mapped[str | None] = mapped_column(String(160), nullable=True)
    source_url: Mapped[str | None] = mapped_column(String(400), nullable=True)
    data_mode: Mapped[str] = mapped_column(String(16), nullable=False, default="live")
    detected_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)

    __table_args__ = (
        UniqueConstraint("asset_id", "alert_source", "external_number", name="uq_gh_sec_alert_ext"),
        CheckConstraint("alert_source IN ('dependabot','code_scanning','secret_scanning')", name="ck_gh_sec_src"),
        CheckConstraint("severity IN ('info','low','medium','high','critical')", name="ck_gh_sec_sev"),
        Index("idx_gh_sec_repo_state", "repo_full_name", "state"),
    )


class GitHubSyncCheckpoint(Base):
    """Per-repository polling cursor, auth health, and GitHub API rate-limit status."""
    __tablename__ = "github_sync_checkpoints"

    asset_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("infra_assets.id", ondelete="CASCADE"), primary_key=True
    )
    repo_full_name: Mapped[str] = mapped_column(String(180), nullable=False)
    visibility: Mapped[str | None] = mapped_column(String(24), nullable=True)
    auth_status: Mapped[str] = mapped_column(String(24), nullable=False, default="unconfigured")
    cursor_json: Mapped[dict] = mapped_column(JSONBType(), nullable=False, default=dict)
    rate_limit_remaining: Mapped[int | None] = mapped_column(Integer, nullable=True)
    rate_limit_reset_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    last_error: Mapped[str | None] = mapped_column(String(320), nullable=True)
    permission_matrix_json: Mapped[dict] = mapped_column(JSONBType(), nullable=False, default=dict)
    last_synced_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


class GitHubMgmtOperation(Base):
    """Audited GitHub management operations with review-branch defaults and replay nonces."""
    __tablename__ = "github_mgmt_operations"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    repo_full_name: Mapped[str] = mapped_column(String(180), nullable=False)
    action: Mapped[str] = mapped_column(String(48), nullable=False)
    target_ref: Mapped[str | None] = mapped_column(String(160), nullable=True)
    sensitive: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    requires_owner_approval: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    owner_approved: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    reversible: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    nonce: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    diff_preview: Mapped[str | None] = mapped_column(String(2000), nullable=True)
    expected_impact: Mapped[str] = mapped_column(String(400), nullable=False)
    payload_json: Mapped[dict] = mapped_column(JSONBType(), nullable=False, default=dict)
    previous_state_json: Mapped[dict] = mapped_column(JSONBType(), nullable=False, default=dict)
    status: Mapped[str] = mapped_column(String(28), nullable=False, default="planned")
    verification_note: Mapped[str | None] = mapped_column(String(400), nullable=True)
    requested_by: Mapped[uuid.UUID] = mapped_column(GUID(), ForeignKey("users.id"), nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    completed_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)

    __table_args__ = (
        CheckConstraint(
            "status IN ('planned','awaiting_approval','executed_verified','failed','cancelled','rolled_back','expired','unsupported')",
            name="ck_gh_mgmt_status",
        ),
        Index("idx_gh_mgmt_repo_time", "repo_full_name", "created_at"),
    )


class GitHubInstallation(Base):
    """Authorized GitHub App account or organization installation."""
    __tablename__ = "github_installations"

    id: Mapped[uuid.UUID] = mapped_column(GUID(), primary_key=True, default=uuid.uuid4)
    installation_id: Mapped[int | None] = mapped_column(BigInteger, unique=True, nullable=True)
    account_login: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    account_type: Mapped[str] = mapped_column(String(24), nullable=False, default="User")
    access_scope: Mapped[str] = mapped_column(String(24), nullable=False, default="all")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="active")
    last_synced_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)

    __table_args__ = (
        CheckConstraint("account_type IN ('User','Organization')", name="ck_gh_inst_type"),
        CheckConstraint("access_scope IN ('all','selected')", name="ck_gh_inst_scope"),
    )


class GitHubRepoControl(Base):
    """Per-repository monitoring exclusion, read-only lock, flags, and health score."""
    __tablename__ = "github_repo_controls"

    asset_id: Mapped[uuid.UUID] = mapped_column(
        GUID(), ForeignKey("infra_assets.id", ondelete="CASCADE"), primary_key=True
    )
    installation_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID(), ForeignKey("github_installations.id", ondelete="SET NULL"), nullable=True
    )
    repo_full_name: Mapped[str] = mapped_column(String(180), nullable=False)
    excluded: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    read_only: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_archived: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_fork: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_template: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_production: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    health_score: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    capabilities_json: Mapped[dict] = mapped_column(JSONBType(), nullable=False, default=dict)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
