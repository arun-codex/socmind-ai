"""Pydantic v2 request and response contracts matching api/openapi.yaml."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", from_attributes=True, protected_namespaces=())


RoleType = Literal["viewer", "analyst", "admin"]
ImportStateType = Literal["queued", "running", "complete", "failed"]
OutcomeType = Literal["failure", "success"]
SeverityType = Literal["informational", "low", "medium", "high", "critical"]
AlertStateType = Literal["new", "investigating", "escalated", "resolved", "false_positive"]
IncidentStateType = Literal["open", "investigating", "closed"]


class UserOut(StrictModel):
    id: uuid.UUID
    handle: str = Field(min_length=1, max_length=64)
    full_name: str | None = None
    email: str | None = None
    role: RoleType
    active: bool
    pending_approval: bool = False
    email_verified_at: datetime | None = None
    created_at: datetime | None = None
    last_login_at: datetime | None = None
    mfa_enabled: bool = False


class UserUpdateIn(StrictModel):
    role: RoleType
    active: bool
    full_name: str | None = Field(default=None, max_length=120)
    pending_approval: bool | None = None


class SessionOut(StrictModel):
    user: UserOut
    csrf_token: str
    expires_at: datetime


class LoginIn(StrictModel):
    handle: str = Field(min_length=1, max_length=254)
    password: str = Field(min_length=1, max_length=256)
    remember_me: bool = False
    totp_code: str | None = Field(default=None, max_length=16)


class ImportOut(StrictModel):
    id: uuid.UUID
    state: ImportStateType
    accepted: int = Field(ge=1)
    attempts: int
    error_code: str | None


class EventOut(StrictModel):
    event_ref: str = Field(min_length=1, max_length=64)
    occurred_at: datetime
    source_ip: str
    user_ref: str = Field(min_length=1, max_length=64)
    asset_ref: str = Field(min_length=1, max_length=64)
    outcome: OutcomeType


class AlertOut(StrictModel):
    id: uuid.UUID
    import_id: uuid.UUID | None = None
    source_id: uuid.UUID | None = None
    data_mode: Literal["demo", "live"] = "demo"
    country_code: str | None = None
    window_start: datetime
    source_ip: str
    asset_ref: str
    rule_ids: list[str]
    rule_version: str
    rule_points: int
    risk: int = Field(ge=0, le=100)
    severity: SeverityType
    model_version: str | None
    model_score: float | None = Field(default=None, ge=0, le=1)
    facts: dict[str, Any]
    state: AlertStateType
    owner_id: uuid.UUID | None
    incident_id: uuid.UUID | None
    version: int = Field(ge=1)
    disposition: str | None


class AlertEditIn(StrictModel):
    version: int = Field(ge=1)
    state: AlertStateType | None = None
    owner_id: uuid.UUID | None = None
    disposition: str | None = Field(default=None, min_length=1, max_length=2000)


class NoteIn(StrictModel):
    body: str = Field(min_length=1, max_length=2000)


class NoteOut(StrictModel):
    id: uuid.UUID
    author_id: uuid.UUID
    body: str = Field(min_length=1, max_length=2000)
    created_at: datetime


class CaseOut(StrictModel):
    id: uuid.UUID
    title: str = Field(min_length=1, max_length=120)
    owner_id: uuid.UUID
    state: IncidentStateType
    version: int = Field(ge=1)
    resolution: str | None
    created_at: datetime


class CaseCreateIn(StrictModel):
    title: str = Field(min_length=1, max_length=120)
    owner_id: uuid.UUID
    alert_id: uuid.UUID
    alert_version: int = Field(ge=1)


class CaseEditIn(StrictModel):
    version: int = Field(ge=1)
    state: IncidentStateType | None = None
    owner_id: uuid.UUID | None = None
    resolution: str | None = Field(default=None, min_length=1, max_length=2000)


class LinkIn(StrictModel):
    version: int = Field(ge=1)
    alert_id: uuid.UUID
    alert_version: int = Field(ge=1)


class AuditOut(StrictModel):
    id: uuid.UUID
    actor_id: uuid.UUID | None
    action: str
    target_type: str
    target_id: str
    occurred_at: datetime
    request_id: uuid.UUID
    outcome: str
    change_summary: dict[str, Any]


class MetricsOut(StrictModel):
    total_alerts: int
    open_alerts: int = 0
    open_high_critical: int
    open_critical: int = 0
    open_incidents: int
    closed_incidents: int = 0
    by_severity: dict[str, int]
    timeline: list[dict[str, Any]]
    top_open_alert: AlertOut | None = None


class ReportAlertOut(StrictModel):
    window_start: datetime
    rule_ids: list[str]
    severity: SeverityType
    risk: int
    state: AlertStateType


class ReportOut(StrictModel):
    case_ref: uuid.UUID
    generated_at: datetime
    state: IncidentStateType
    alert_count: int
    alerts: list[ReportAlertOut]


class ErrorOut(StrictModel):
    code: str
    message: str
    request_id: uuid.UUID
    rows: list[dict[str, Any]] | None = None


class PaginatedUsers(StrictModel):
    items: list[UserOut]
    next_cursor: str | None


class PaginatedImports(StrictModel):
    items: list[ImportOut]
    next_cursor: str | None


class PaginatedAlerts(StrictModel):
    items: list[AlertOut]
    next_cursor: str | None


class PaginatedEvents(StrictModel):
    items: list[EventOut]
    next_cursor: str | None


class PaginatedCases(StrictModel):
    items: list[CaseOut]
    next_cursor: str | None


class PaginatedNotes(StrictModel):
    items: list[NoteOut]
    next_cursor: str | None


class PaginatedAudit(StrictModel):
    items: list[AuditOut]
    next_cursor: str | None
