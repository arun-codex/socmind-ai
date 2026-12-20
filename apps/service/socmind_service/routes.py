"""FastAPI router implementing all 25 OpenAPI operations and companion health/ML endpoints."""

from __future__ import annotations

import base64
import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, Response, UploadFile
from sqlalchemy import and_, case, delete, func, or_, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from socmind_service.audit import record_audit
from socmind_service.config import get_settings
from socmind_service.db import get_db
from socmind_service.ml_runtime import model_runtime
from socmind_service.models import (
    Alert,
    AlertEvent,
    Asset,
    AuditLog,
    Event,
    ImportJob,
    Incident,
    Note,
    SessionRecord,
    User,
)
from socmind_service.schemas import (
    AlertEditIn,
    AlertOut,
    AuditOut,
    CaseCreateIn,
    CaseEditIn,
    CaseOut,
    EventOut,
    ImportOut,
    LinkIn,
    LoginIn,
    MetricsOut,
    NoteIn,
    NoteOut,
    PaginatedAlerts,
    PaginatedAudit,
    PaginatedCases,
    PaginatedEvents,
    PaginatedImports,
    PaginatedNotes,
    PaginatedUsers,
    ReportAlertOut,
    ReportOut,
    SessionOut,
    UserOut,
    UserUpdateIn,
)
from socmind_service.security import (
    AuthContext,
    api_error,
    check_same_origin,
    clear_session_cookie,
    create_user_session,
    derive_csrf_token,
    get_request_id,
    rate_limiter,
    require_admin,
    require_csrf,
    require_csrf_analyst,
    require_staff,
    set_session_cookie,
    verify_password,
)
from socmind_service.validation import ValidationFailure, parse_and_validate_upload

router = APIRouter(prefix="/api/v1")


def _encode_cursor(offset: int) -> str:
    payload = json.dumps({"o": offset}).encode("utf-8")
    return base64.urlsafe_b64encode(payload).decode("ascii")


def _decode_cursor(cursor: str | None, request: Request) -> int:
    if not cursor:
        return 0
    try:
        raw = base64.urlsafe_b64decode(cursor.encode("ascii"))
        obj = json.loads(raw)
        offset = int(obj["o"])
        if offset < 0:
            raise ValueError("negative offset")
        return offset
    except Exception as exc:  # noqa: BLE001
        raise api_error(400, "INVALID_CURSOR", "Malformed pagination cursor.", request) from exc


def _to_alert_out(a: Alert) -> AlertOut:
    return AlertOut(
        id=a.id,
        import_id=a.import_id,
        source_id=a.source_id,
        data_mode=a.data_mode,  # type: ignore[arg-type]
        country_code=a.country_code,
        window_start=a.window_start,
        source_ip=str(a.source_ip),
        asset_ref=a.asset_ref,
        rule_ids=list(a.rule_ids),
        rule_version=a.rule_version,
        rule_points=a.rule_points,
        risk=a.risk,
        severity=a.severity,  # type: ignore[arg-type]
        model_version=a.model_version,
        model_score=float(a.model_score) if a.model_score is not None else None,
        facts=dict(a.facts or {}),
        state=a.state,  # type: ignore[arg-type]
        owner_id=a.owner_id,
        incident_id=a.incident_id,
        version=a.version,
        disposition=a.disposition,
    )


def _client_ip(request: Request) -> str:
    if request.client and request.client.host:
        return request.client.host
    return "127.0.0.1"


@router.get("/health", tags=["system"])
def health(db: Session = Depends(get_db)) -> dict[str, Any]:
    from socmind_service.geoip import get_mmdb_info

    settings = get_settings()
    db.execute(text("SELECT 1"))
    mmdb = get_mmdb_info()
    provider_label = (
        "Rules explanation"
        if not settings.ai_enabled or settings.ai_provider == "deterministic"
        else f"{settings.ai_provider} · {settings.ai_model or 'unconfigured'}"
    )
    return {
        "status": "ok",
        "service": "socmind-ai",
        "api_instance": settings.api_instance_id,
        "db_ready": True,
        "ml": model_runtime.status(),
        "geoip": {
            "available": bool(mmdb.get("available")),
            "database_type": mmdb.get("database_type") or "none",
            "build_date_utc": mmdb.get("build_date_utc"),
        },
        "copilot": {
            "ai_enabled": settings.ai_enabled,
            "provider": settings.ai_provider if settings.ai_enabled else "deterministic",
            "provider_label": provider_label,
            "allow_external_data": settings.ai_allow_external_data,
        },
    }


@router.get("/ml/status", tags=["system"])
def ml_status(_ctx: AuthContext = Depends(require_staff)) -> dict[str, Any]:
    return model_runtime.status()


# ---------------------------------------------------------------------------
# Session & Authentication
# ---------------------------------------------------------------------------


@router.post("/session/login", response_model=SessionOut, tags=["session"])
def login(body: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)) -> SessionOut:
    """Backward-compatible alias delegating strictly to /api/v1/auth/login.

    Ensures legacy clients cannot bypass MFA, progressive lockout, email verification,
    pending-approval checks, account suspension, or dual rate limiting.
    """
    from socmind_service.routes_auth import auth_login

    return auth_login(body=body, request=request, response=response, db=db)


@router.get("/session/status", tags=["session"])
def get_session_status(request: Request, db: Session = Depends(get_db)) -> dict[str, Any]:
    """Non-erroring session probe for browser boot (avoids 401 console noise)."""
    from socmind_service.security import get_cookie_name
    cookie_name = get_cookie_name()
    raw_sid = request.cookies.get(cookie_name)
    if not raw_sid and cookie_name in ("__Host-sid", "socmind_sid"):
        raw_sid = request.cookies.get("__Host-sid") or request.cookies.get("socmind_sid")
    if not raw_sid:
        return {"authenticated": False}
    from socmind_service.security import digest_token
    rec = db.scalar(select(SessionRecord).where(SessionRecord.token_digest == digest_token(raw_sid)))
    now = datetime.now(timezone.utc)
    if rec is None or rec.expires_at <= now or rec.revoked_at is not None:
        return {"authenticated": False}
    user = db.get(User, rec.user_id)
    if user is None or not user.active or user.pending_approval:
        return {"authenticated": False}
    from socmind_service.routes_auth import to_user_out

    return {
        "authenticated": True,
        "session": SessionOut(
            user=to_user_out(user),
            csrf_token=derive_csrf_token(raw_sid),
            expires_at=rec.expires_at,
        ).model_dump(mode="json"),
    }


@router.get("/session", response_model=SessionOut, tags=["session"])
def get_session(ctx: AuthContext = Depends(require_staff)) -> SessionOut:
    from socmind_service.routes_auth import to_user_out

    return SessionOut(
        user=to_user_out(ctx.user),
        csrf_token=derive_csrf_token(ctx.raw_sid),
        expires_at=ctx.session.expires_at,
    )


@router.post("/session/logout", status_code=204, tags=["session"])
def logout(request: Request, response: Response, ctx: AuthContext = Depends(require_csrf), db: Session = Depends(get_db)) -> Response:
    rid = get_request_id(request)
    db.delete(ctx.session)
    record_audit(
        db,
        actor_id=ctx.user.id,
        action="session.logout",
        target_type="user",
        target_id=str(ctx.user.id),
        request_id=rid,
        outcome="success",
    )
    db.commit()
    clear_session_cookie(response)
    response.status_code = 204
    return response


# ---------------------------------------------------------------------------
# Users & Roles
# ---------------------------------------------------------------------------


@router.get("/users", response_model=PaginatedUsers, tags=["users"])
def list_users(
    request: Request,
    cursor: str | None = None,
    limit: int = Query(default=25, ge=1, le=100),
    include_inactive: bool = Query(default=False),
    ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> PaginatedUsers:
    offset = _decode_cursor(cursor, request)
    stmt = select(User)
    if not (include_inactive and ctx.user.role == "admin"):
        stmt = stmt.where(User.active.is_(True))
    stmt = stmt.order_by(User.created_at.asc(), User.id.asc()).offset(offset).limit(limit + 1)
    rows = db.scalars(stmt).all()
    has_more = len(rows) > limit
    items = [UserOut.model_validate(u) for u in rows[:limit]]
    return PaginatedUsers(items=items, next_cursor=_encode_cursor(offset + limit) if has_more else None)


@router.patch("/users/{id}", response_model=UserOut, tags=["users"])
def update_user(
    id: uuid.UUID,
    body: UserUpdateIn,
    request: Request,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> UserOut:
    if ctx.user.role != "admin":
        raise api_error(403, "FORBIDDEN", "Administrator privileges required.", request)
    rid = get_request_id(request)
    target = db.get(User, id)
    if target is None:
        raise api_error(404, "NOT_FOUND", "User not found.", request)

    # Protect the last active administrator
    if target.role == "admin" and target.active and (body.role != "admin" or not body.active):
        other_active_admins = db.scalar(
            select(func.count()).select_from(User).where(
                User.role == "admin",
                User.active.is_(True),
                User.id != target.id,
            )
        )
        if not other_active_admins:
            raise api_error(409, "LAST_ADMIN_PROTECTED", "Cannot demote or disable the last active administrator.", request)

    # Require reassigning active work before disabling its owner
    if target.active and not body.active:
        open_alerts = db.scalar(
            select(func.count()).select_from(Alert).where(
                Alert.owner_id == target.id,
                Alert.state.in_(["new", "investigating", "escalated"]),
            )
        )
        open_cases = db.scalar(
            select(func.count()).select_from(Incident).where(
                Incident.owner_id == target.id,
                Incident.state.in_(["open", "investigating"]),
            )
        )
        if (open_alerts or 0) > 0 or (open_cases or 0) > 0:
            raise api_error(
                409,
                "ACTIVE_WORK_ASSIGNED",
                "Reassign active alerts and open incidents before disabling this user.",
                request,
            )

    prev = {"role": target.role, "active": target.active}
    target.role = body.role
    target.active = body.active

    # Invalidate all existing sessions for the modified user
    db.execute(delete(SessionRecord).where(SessionRecord.user_id == target.id))
    record_audit(
        db,
        actor_id=ctx.user.id,
        action="user.updated",
        target_type="user",
        target_id=str(target.id),
        request_id=rid,
        outcome="success",
        change_summary={"before": prev, "after": {"role": body.role, "active": body.active}},
    )
    db.commit()
    db.refresh(target)
    return UserOut.model_validate(target)


# ---------------------------------------------------------------------------
# File Imports & Events
# ---------------------------------------------------------------------------


@router.post("/imports", response_model=ImportOut, status_code=202, tags=["imports"])
async def create_import(
    request: Request,
    response: Response,
    file: UploadFile = File(...),
    ctx: AuthContext = Depends(require_csrf_analyst),
    db: Session = Depends(get_db),
) -> ImportOut:
    settings = get_settings()
    rid = get_request_id(request)

    if not rate_limiter.check(f"import:{ctx.user.id}", settings.import_rate_limit_per_min, 60):
        raise api_error(429, "RATE_LIMITED", "Too many imports submitted. Please wait a minute.", request)

    # Stream upload in bounded chunks up to 5 MiB
    chunks: list[bytes] = []
    total_size = 0
    chunk_size = 64 * 1024
    while True:
        chunk = await file.read(chunk_size)
        if not chunk:
            break
        total_size += len(chunk)
        if total_size > settings.max_upload_bytes:
            raise api_error(413, "PAYLOAD_TOO_LARGE", "Uploaded file exceeds the 5 MiB limit.", request)
        chunks.append(chunk)

    raw_bytes = b"".join(chunks)
    digest = hashlib.sha256(raw_bytes).hexdigest()

    # Check if identical byte digest already exists
    existing = db.scalar(select(ImportJob).where(ImportJob.digest == digest))
    if existing is not None:
        response.status_code = 200
        return ImportOut.model_validate(existing)

    known_assets = set(db.scalars(select(Asset.asset_ref)).all())
    try:
        validated_events = parse_and_validate_upload(
            raw_bytes,
            filename=file.filename,
            content_type=file.content_type,
            known_assets=known_assets,
            max_rows=settings.max_upload_rows,
        )
    except ValidationFailure as exc:
        record_audit(
            db,
            actor_id=ctx.user.id,
            action="import.rejected",
            target_type="import",
            target_id=digest[:16],
            request_id=rid,
            outcome="failure",
            change_summary={"error_count": len(exc.rows)},
        )
        db.commit()
        raise api_error(422, "VALIDATION_ERROR", exc.message, request, rows=exc.rows) from exc
    finally:
        # Discard source bytes explicitly after parsing
        del raw_bytes
        del chunks

    import_id = uuid.uuid4()
    job = ImportJob(
        id=import_id,
        uploaded_by=ctx.user.id,
        digest=digest,
        state="queued",
        accepted=len(validated_events),
        attempts=0,
    )
    db.add(job)
    db.flush()

    db.add_all(
        [
            Event(
                id=uuid.uuid4(),
                import_id=import_id,
                event_ref=ev.event_ref,
                occurred_at=ev.occurred_at,
                source_ip=ev.source_ip,
                user_ref=ev.user_ref,
                asset_ref=ev.asset_ref,
                outcome=ev.outcome,
            )
            for ev in validated_events
        ]
    )
    record_audit(
        db,
        actor_id=ctx.user.id,
        action="import.created",
        target_type="import",
        target_id=str(import_id),
        request_id=rid,
        outcome="success",
        change_summary={"accepted": len(validated_events)},
    )
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        existing = db.scalar(select(ImportJob).where(ImportJob.digest == digest))
        if existing is not None:
            response.status_code = 200
            return ImportOut.model_validate(existing)
        raise

    db.refresh(job)
    response.status_code = 202
    return ImportOut.model_validate(job)


@router.get("/imports", response_model=PaginatedImports, tags=["imports"])
def list_imports(
    request: Request,
    cursor: str | None = None,
    limit: int = Query(default=25, ge=1, le=100),
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> PaginatedImports:
    offset = _decode_cursor(cursor, request)
    rows = db.scalars(
        select(ImportJob)
        .order_by(ImportJob.created_at.desc(), ImportJob.id.asc())
        .offset(offset)
        .limit(limit + 1)
    ).all()
    has_more = len(rows) > limit
    return PaginatedImports(
        items=[ImportOut.model_validate(r) for r in rows[:limit]],
        next_cursor=_encode_cursor(offset + limit) if has_more else None,
    )


@router.get("/imports/{id}", response_model=ImportOut, tags=["imports"])
def get_import(
    id: uuid.UUID,
    request: Request,
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> ImportOut:
    job = db.get(ImportJob, id)
    if job is None:
        raise api_error(404, "NOT_FOUND", "Import batch not found.", request)
    return ImportOut.model_validate(job)


@router.get("/events", response_model=PaginatedEvents, tags=["imports"])
def list_events(
    request: Request,
    import_id: uuid.UUID | None = None,
    outcome: str | None = Query(default=None, pattern="^(failure|success)$"),
    data_mode: str | None = Query(default=None, pattern="^(demo|live)$"),
    cursor: str | None = None,
    limit: int = Query(default=25, ge=1, le=100),
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> PaginatedEvents:
    offset = _decode_cursor(cursor, request)
    stmt = select(Event)
    if import_id is not None:
        stmt = stmt.where(Event.import_id == import_id)
    if outcome is not None:
        stmt = stmt.where(Event.outcome == outcome)
    if data_mode is not None:
        stmt = stmt.where(Event.data_mode == data_mode)
    rows = db.scalars(
        stmt.order_by(Event.occurred_at.asc(), Event.event_ref.asc()).offset(offset).limit(limit + 1)
    ).all()
    has_more = len(rows) > limit
    items = [
        EventOut(
            event_ref=e.event_ref,
            occurred_at=e.occurred_at,
            source_ip=str(e.source_ip),
            user_ref=e.user_ref,
            asset_ref=e.asset_ref,
            outcome=e.outcome,  # type: ignore[arg-type]
        )
        for e in rows[:limit]
    ]
    return PaginatedEvents(items=items, next_cursor=_encode_cursor(offset + limit) if has_more else None)


# ---------------------------------------------------------------------------
# Overview & Metrics
# ---------------------------------------------------------------------------


@router.get("/overview", response_model=MetricsOut, tags=["overview"])
def get_overview(
    import_id: uuid.UUID | None = None,
    data_mode: str | None = Query(default=None, pattern="^(demo|live)$"),
    from_ts: datetime | None = Query(default=None, alias="from"),
    to_ts: datetime | None = Query(default=None, alias="to"),
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> MetricsOut:
    if _ctx.user.role == "viewer" and data_mode == "live":
        raise api_error(403, "FORBIDDEN", "Viewers cannot access live security overview metrics.")
    if _ctx.user.role == "viewer":
        data_mode = "demo"
    alert_filters = []
    event_filters = []
    if import_id is not None:
        alert_filters.append(Alert.import_id == import_id)
        event_filters.append(Event.import_id == import_id)
    if data_mode is not None:
        alert_filters.append(Alert.data_mode == data_mode)
        event_filters.append(Event.data_mode == data_mode)
    if from_ts is not None:
        from_utc = from_ts.astimezone(timezone.utc)
        alert_filters.append(Alert.window_start >= from_utc)
        event_filters.append(Event.occurred_at >= from_utc)
    if to_ts is not None:
        to_utc = to_ts.astimezone(timezone.utc)
        alert_filters.append(Alert.window_start < to_utc)
        event_filters.append(Event.occurred_at < to_utc)

    alert_agg_rows = db.execute(
        select(
            Alert.severity,
            Alert.state,
            func.count(Alert.id).label("cnt"),
        )
        .where(*alert_filters)
        .group_by(Alert.severity, Alert.state)
    ).all()
    total_alerts = 0
    open_alerts = 0
    open_high_critical = 0
    open_critical = 0
    open_states = {"new", "investigating", "escalated"}
    by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    for sev, st, cnt in alert_agg_rows:
        c = int(cnt or 0)
        total_alerts += c
        by_severity[sev] = by_severity.get(sev, 0) + c
        if st in open_states:
            open_alerts += c
            if sev in ("high", "critical"):
                open_high_critical += c
            if sev == "critical":
                open_critical += c

    open_incidents = db.scalar(
        select(func.count(func.distinct(Incident.id)))
        .select_from(Incident)
        .join(Alert, Alert.incident_id == Incident.id)
        .where(*alert_filters, Incident.state.in_(["open", "investigating"]))
    ) or 0

    closed_incidents = db.scalar(
        select(func.count(func.distinct(Incident.id)))
        .select_from(Incident)
        .join(Alert, Alert.incident_id == Incident.id)
        .where(*alert_filters, Incident.state == "closed")
    ) or 0

    top_open_row = db.scalar(
        select(Alert)
        .where(*alert_filters, Alert.state.in_(list(open_states)))
        .order_by(Alert.risk.desc(), Alert.window_start.desc(), Alert.id.asc())
        .limit(1)
    )
    top_open_alert = _to_alert_out(top_open_row) if top_open_row is not None else None

    dialect_name = db.bind.dialect.name if db.bind is not None else "postgresql"
    if dialect_name == "sqlite":
        bucket_expr = func.strftime("%Y-%m-%dT%H:%M:00+00:00", Event.occurred_at)
    else:
        bucket_expr = func.date_trunc("minute", Event.occurred_at)

    timeline_rows = db.execute(
        select(
            bucket_expr.label("bucket"),
            func.sum(case((Event.outcome == "failure", 1), else_=0)).label("failure_cnt"),
            func.sum(case((Event.outcome == "success", 1), else_=0)).label("success_cnt"),
            func.count(Event.id).label("total_cnt"),
        )
        .where(*event_filters)
        .group_by(bucket_expr)
        .order_by(bucket_expr.asc())
    ).all()

    timeline: list[dict[str, Any]] = []
    for bucket, fail_cnt, succ_cnt, total_cnt in timeline_rows:
        if isinstance(bucket, datetime):
            key = bucket.astimezone(timezone.utc).replace(second=0, microsecond=0).isoformat()
        else:
            key = str(bucket)
        timeline.append(
            {
                "timestamp": key,
                "failure": int(fail_cnt or 0),
                "success": int(succ_cnt or 0),
                "total": int(total_cnt or 0),
            }
        )

    return MetricsOut(
        total_alerts=total_alerts,
        open_alerts=open_alerts,
        open_high_critical=open_high_critical,
        open_critical=open_critical,
        open_incidents=open_incidents,
        closed_incidents=closed_incidents,
        by_severity=by_severity,
        timeline=timeline,
        top_open_alert=top_open_alert,
    )


# ---------------------------------------------------------------------------
# Alerts & Evidence
# ---------------------------------------------------------------------------


@router.get("/alerts", response_model=PaginatedAlerts, tags=["alerts"])
def list_alerts(
    request: Request,
    import_id: uuid.UUID | None = None,
    data_mode: str | None = Query(default=None, pattern="^(demo|live)$"),
    from_ts: datetime | None = Query(default=None, alias="from"),
    to_ts: datetime | None = Query(default=None, alias="to"),
    state: str | None = Query(
        default=None,
        pattern="^(new|investigating|escalated|resolved|false_positive)(,(new|investigating|escalated|resolved|false_positive))*$",
    ),
    severity: str | None = Query(
        default=None,
        pattern="^(informational|low|medium|high|critical)(,(informational|low|medium|high|critical))*$",
    ),
    owner_id: uuid.UUID | None = None,
    rule_id: str | None = None,
    cursor: str | None = None,
    limit: int = Query(default=25, ge=1, le=100),
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> PaginatedAlerts:
    if _ctx.user.role == "viewer" and data_mode == "live":
        raise api_error(403, "FORBIDDEN", "Viewers cannot access live alerts.")
    if _ctx.user.role == "viewer":
        data_mode = "demo"
    offset = _decode_cursor(cursor, request)
    filters = []
    if import_id is not None:
        filters.append(Alert.import_id == import_id)
    if data_mode is not None:
        filters.append(Alert.data_mode == data_mode)
    if from_ts is not None:
        filters.append(Alert.window_start >= from_ts.astimezone(timezone.utc))
    if to_ts is not None:
        filters.append(Alert.window_start < to_ts.astimezone(timezone.utc))
    if state is not None:
        states = [s for s in state.split(",") if s]
        filters.append(Alert.state == states[0] if len(states) == 1 else Alert.state.in_(states))
    if severity is not None:
        severities = [s for s in severity.split(",") if s]
        filters.append(Alert.severity == severities[0] if len(severities) == 1 else Alert.severity.in_(severities))
    if owner_id is not None:
        filters.append(Alert.owner_id == owner_id)
    if rule_id is not None:
        if db.bind and db.bind.dialect.name == "postgresql":
            filters.append(text(":rule_id = ANY(rule_ids)").bindparams(rule_id=rule_id))
        else:
            filters.append(Alert.rule_ids.like(f'%"{rule_id}"%'))

    rows = db.scalars(
        select(Alert)
        .where(*filters)
        .order_by(Alert.risk.desc(), Alert.window_start.desc(), Alert.id.asc())
        .offset(offset)
        .limit(limit + 1)
    ).all()
    has_more = len(rows) > limit
    return PaginatedAlerts(
        items=[_to_alert_out(a) for a in rows[:limit]],
        next_cursor=_encode_cursor(offset + limit) if has_more else None,
    )


@router.get("/alerts/{id}", response_model=AlertOut, tags=["alerts"])
def get_alert(
    id: uuid.UUID,
    request: Request,
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> AlertOut:
    alert = db.get(Alert, id)
    if alert is None:
        raise api_error(404, "NOT_FOUND", "Alert not found.", request)
    if _ctx.user.role == "viewer" and alert.data_mode == "live":
        raise api_error(403, "FORBIDDEN", "Viewers cannot access live evidence.", request)
    return _to_alert_out(alert)


@router.patch("/alerts/{id}", response_model=AlertOut, tags=["alerts"])
def patch_alert(
    id: uuid.UUID,
    body: AlertEditIn,
    request: Request,
    ctx: AuthContext = Depends(require_csrf_analyst),
    db: Session = Depends(get_db),
) -> AlertOut:
    rid = get_request_id(request)
    alert = db.scalar(select(Alert).where(Alert.id == id).with_for_update())
    if alert is None:
        raise api_error(404, "NOT_FOUND", "Alert not found.", request)

    if alert.version != body.version:
        raise api_error(409, "STALE_VERSION", "Alert was modified by another request. Reload before editing.", request)

    if alert.state in ("resolved", "false_positive"):
        raise api_error(409, "TERMINAL_STATE", "Terminal alerts cannot be modified.", request)

    # Ownership check: if owned, only owner or administrator can modify
    if alert.owner_id is not None and alert.owner_id != ctx.user.id and ctx.user.role != "admin":
        raise api_error(403, "NOT_OWNER", "Only the assigned owner or an administrator can modify this alert.", request)

    # Non-admin cannot assign a new alert directly to someone else unless claiming or admin
    new_owner_id = body.owner_id if body.owner_id is not None else alert.owner_id
    if body.owner_id is not None:
        if ctx.user.role != "admin" and body.owner_id != ctx.user.id:
            raise api_error(403, "FORBIDDEN_REASSIGN", "Only an administrator can assign alerts to other users.", request)
        assignee = db.get(User, body.owner_id)
        if assignee is None or not assignee.active:
            raise api_error(422, "INVALID_OWNER", "Target owner must be an active staff member.", request)

    target_state = body.state or alert.state
    if target_state == "escalated":
        raise api_error(422, "USE_INCIDENT_LINK", "Escalate an alert by creating or linking an incident.", request)
    if target_state == "new" and alert.state != "new":
        raise api_error(409, "INVALID_TRANSITION", "Cannot revert an active alert back to 'new'.", request)

    if alert.state == "new" and target_state == "investigating":
        if new_owner_id is None:
            new_owner_id = ctx.user.id
    elif alert.state == "new" and target_state in ("resolved", "false_positive"):
        raise api_error(409, "CLAIM_REQUIRED", "Claim the alert before resolving or marking false positive.", request)

    if target_state in ("resolved", "false_positive"):
        disp = (body.disposition or "").strip()
        if not disp:
            raise api_error(422, "DISPOSITION_REQUIRED", "A disposition explanation is required to close an alert.", request)
        alert.disposition = disp

    prev = {"state": alert.state, "owner_id": str(alert.owner_id) if alert.owner_id else None}
    alert.state = target_state
    alert.owner_id = new_owner_id
    alert.version += 1

    record_audit(
        db,
        actor_id=ctx.user.id,
        action="alert.updated",
        target_type="alert",
        target_id=str(alert.id),
        request_id=rid,
        outcome="success",
        change_summary={
            "before": prev,
            "after": {"state": alert.state, "owner_id": str(alert.owner_id) if alert.owner_id else None},
            "version": alert.version,
        },
    )
    db.commit()
    db.refresh(alert)
    return _to_alert_out(alert)


@router.get("/alerts/{id}/events", response_model=PaginatedEvents, tags=["alerts"])
def list_alert_events(
    id: uuid.UUID,
    request: Request,
    cursor: str | None = None,
    limit: int = Query(default=25, ge=1, le=100),
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> PaginatedEvents:
    alert = db.get(Alert, id)
    if alert is None:
        raise api_error(404, "NOT_FOUND", "Alert not found.", request)
    if _ctx.user.role == "viewer" and alert.data_mode == "live":
        raise api_error(403, "FORBIDDEN", "Viewers cannot access live evidence.", request)
    offset = _decode_cursor(cursor, request)
    rows = db.scalars(
        select(Event)
        .join(AlertEvent, and_(AlertEvent.event_id == Event.id, AlertEvent.import_id == Event.import_id))
        .where(AlertEvent.alert_id == id)
        .order_by(Event.occurred_at.asc(), Event.event_ref.asc())
        .offset(offset)
        .limit(limit + 1)
    ).all()
    has_more = len(rows) > limit
    items = [
        EventOut(
            event_ref=e.event_ref,
            occurred_at=e.occurred_at,
            source_ip=str(e.source_ip),
            user_ref=e.user_ref,
            asset_ref=e.asset_ref,
            outcome=e.outcome,  # type: ignore[arg-type]
        )
        for e in rows[:limit]
    ]
    return PaginatedEvents(items=items, next_cursor=_encode_cursor(offset + limit) if has_more else None)


# ---------------------------------------------------------------------------
# Notes (append-only)
# ---------------------------------------------------------------------------


@router.get("/alerts/{id}/notes", response_model=PaginatedNotes, tags=["alerts"])
def list_alert_notes(
    id: uuid.UUID,
    request: Request,
    cursor: str | None = None,
    limit: int = Query(default=25, ge=1, le=100),
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> PaginatedNotes:
    alert = db.get(Alert, id)
    if alert is None:
        raise api_error(404, "NOT_FOUND", "Alert not found.", request)
    if _ctx.user.role == "viewer" and alert.data_mode == "live":
        raise api_error(403, "FORBIDDEN", "Viewers cannot access live evidence.", request)
    offset = _decode_cursor(cursor, request)
    rows = db.scalars(
        select(Note)
        .where(Note.alert_id == id)
        .order_by(Note.created_at.desc(), Note.id.asc())
        .offset(offset)
        .limit(limit + 1)
    ).all()
    has_more = len(rows) > limit
    return PaginatedNotes(
        items=[NoteOut.model_validate(n) for n in rows[:limit]],
        next_cursor=_encode_cursor(offset + limit) if has_more else None,
    )


@router.post("/alerts/{id}/notes", response_model=NoteOut, status_code=201, tags=["alerts"])
def create_alert_note(
    id: uuid.UUID,
    body: NoteIn,
    request: Request,
    ctx: AuthContext = Depends(require_csrf_analyst),
    db: Session = Depends(get_db),
) -> NoteOut:
    rid = get_request_id(request)
    alert = db.get(Alert, id)
    if alert is None:
        raise api_error(404, "NOT_FOUND", "Alert not found.", request)
    if alert.state in ("resolved", "false_positive"):
        raise api_error(409, "TERMINAL_STATE", "Cannot add notes to a terminal alert.", request)
    if alert.state == "new":
        raise api_error(409, "CLAIM_REQUIRED", "Claim the alert before adding investigation notes.", request)
    if alert.owner_id != ctx.user.id and ctx.user.role != "admin":
        raise api_error(403, "NOT_OWNER", "Only the alert owner or an administrator can add notes.", request)

    cleaned = body.body.strip()
    if not cleaned:
        raise api_error(422, "EMPTY_NOTE", "Note body cannot be empty.", request)

    note = Note(id=uuid.uuid4(), author_id=ctx.user.id, alert_id=alert.id, body=cleaned)
    db.add(note)
    record_audit(
        db,
        actor_id=ctx.user.id,
        action="alert.note_added",
        target_type="alert",
        target_id=str(alert.id),
        request_id=rid,
        outcome="success",
        change_summary={"note_id": str(note.id)},
    )
    db.commit()
    db.refresh(note)
    return NoteOut.model_validate(note)


@router.get("/incidents/{id}/notes", response_model=PaginatedNotes, tags=["incidents"])
def list_incident_notes(
    id: uuid.UUID,
    request: Request,
    cursor: str | None = None,
    limit: int = Query(default=25, ge=1, le=100),
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> PaginatedNotes:
    inc = db.get(Incident, id)
    if inc is None:
        raise api_error(404, "NOT_FOUND", "Incident not found.", request)
    if _ctx.user.role == "viewer" and inc.data_mode == "live":
        raise api_error(403, "FORBIDDEN", "Viewers cannot access live evidence.", request)
    offset = _decode_cursor(cursor, request)
    rows = db.scalars(
        select(Note)
        .where(Note.incident_id == id)
        .order_by(Note.created_at.desc(), Note.id.asc())
        .offset(offset)
        .limit(limit + 1)
    ).all()
    has_more = len(rows) > limit
    return PaginatedNotes(
        items=[NoteOut.model_validate(n) for n in rows[:limit]],
        next_cursor=_encode_cursor(offset + limit) if has_more else None,
    )


@router.post("/incidents/{id}/notes", response_model=NoteOut, status_code=201, tags=["incidents"])
def create_incident_note(
    id: uuid.UUID,
    body: NoteIn,
    request: Request,
    ctx: AuthContext = Depends(require_csrf_analyst),
    db: Session = Depends(get_db),
) -> NoteOut:
    rid = get_request_id(request)
    inc = db.get(Incident, id)
    if inc is None:
        raise api_error(404, "NOT_FOUND", "Incident not found.", request)
    if inc.state == "closed":
        raise api_error(409, "CASE_CLOSED", "Cannot add notes to a closed incident.", request)
    if inc.owner_id != ctx.user.id and ctx.user.role != "admin":
        raise api_error(403, "NOT_OWNER", "Only the case owner or an administrator can add notes.", request)

    cleaned = body.body.strip()
    if not cleaned:
        raise api_error(422, "EMPTY_NOTE", "Note body cannot be empty.", request)

    note = Note(id=uuid.uuid4(), author_id=ctx.user.id, incident_id=inc.id, body=cleaned)
    db.add(note)
    record_audit(
        db,
        actor_id=ctx.user.id,
        action="incident.note_added",
        target_type="incident",
        target_id=str(inc.id),
        request_id=rid,
        outcome="success",
        change_summary={"note_id": str(note.id)},
    )
    db.commit()
    db.refresh(note)
    return NoteOut.model_validate(note)


# ---------------------------------------------------------------------------
# Incidents & Redacted Reports
# ---------------------------------------------------------------------------


@router.get("/incidents", response_model=PaginatedCases, tags=["incidents"])
def list_incidents(
    request: Request,
    state: str | None = Query(default=None, pattern="^(open|investigating|closed)$"),
    data_mode: str | None = Query(default=None, pattern="^(demo|live)$"),
    owner_id: uuid.UUID | None = None,
    cursor: str | None = None,
    limit: int = Query(default=25, ge=1, le=100),
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> PaginatedCases:
    if _ctx.user.role == "viewer":
        if data_mode == "live":
            raise api_error(403, "FORBIDDEN", "Viewers cannot access live incidents.")
        data_mode = "demo"
    offset = _decode_cursor(cursor, request)
    filters = []
    if state is not None:
        filters.append(Incident.state == state)
    if data_mode is not None:
        filters.append(Incident.data_mode == data_mode)
    if owner_id is not None:
        filters.append(Incident.owner_id == owner_id)
    rows = db.scalars(
        select(Incident)
        .where(*filters)
        .order_by(Incident.created_at.desc(), Incident.id.asc())
        .offset(offset)
        .limit(limit + 1)
    ).all()
    has_more = len(rows) > limit
    return PaginatedCases(
        items=[CaseOut.model_validate(i) for i in rows[:limit]],
        next_cursor=_encode_cursor(offset + limit) if has_more else None,
    )


@router.post("/incidents", response_model=CaseOut, status_code=201, tags=["incidents"])
def create_incident(
    body: CaseCreateIn,
    request: Request,
    ctx: AuthContext = Depends(require_csrf_analyst),
    db: Session = Depends(get_db),
) -> CaseOut:
    rid = get_request_id(request)
    title = body.title.strip()
    if not title:
        raise api_error(422, "INVALID_TITLE", "Incident title is required.", request)

    owner = db.get(User, body.owner_id)
    if owner is None or not owner.active:
        raise api_error(422, "INVALID_OWNER", "Incident owner must be an active staff member.", request)
    if ctx.user.role != "admin" and body.owner_id != ctx.user.id:
        raise api_error(403, "FORBIDDEN_ASSIGN", "Analysts can create cases owned by themselves.", request)

    alert = db.scalar(select(Alert).where(Alert.id == body.alert_id).with_for_update())
    if alert is None:
        raise api_error(404, "NOT_FOUND", "Alert not found.", request)
    if alert.version != body.alert_version:
        raise api_error(409, "STALE_VERSION", "Alert version changed. Reload and retry.", request)
    if alert.state != "investigating" or alert.incident_id is not None:
        raise api_error(409, "INVALID_ALERT_STATE", "Only an unlinked investigating alert can start an incident.", request)
    if alert.owner_id != ctx.user.id and ctx.user.role != "admin":
        raise api_error(403, "NOT_OWNER", "Only the alert owner or an administrator can escalate this alert.", request)

    inc = Incident(
        id=uuid.uuid4(),
        title=title,
        owner_id=body.owner_id,
        state="open",
        data_mode=alert.data_mode,
        version=1,
    )
    db.add(inc)
    db.flush()

    alert.incident_id = inc.id
    alert.state = "escalated"
    alert.version += 1

    record_audit(
        db,
        actor_id=ctx.user.id,
        action="incident.created",
        target_type="incident",
        target_id=str(inc.id),
        request_id=rid,
        outcome="success",
        change_summary={"alert_id": str(alert.id), "owner_id": str(body.owner_id)},
    )
    db.commit()
    db.refresh(inc)
    return CaseOut.model_validate(inc)


@router.get("/incidents/{id}", response_model=CaseOut, tags=["incidents"])
def get_incident(
    id: uuid.UUID,
    request: Request,
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> CaseOut:
    inc = db.get(Incident, id)
    if inc is None:
        raise api_error(404, "NOT_FOUND", "Incident not found.", request)
    if _ctx.user.role == "viewer" and inc.data_mode == "live":
        raise api_error(403, "FORBIDDEN", "Viewers cannot access live evidence.", request)
    return CaseOut.model_validate(inc)


@router.patch("/incidents/{id}", response_model=CaseOut, tags=["incidents"])
def patch_incident(
    id: uuid.UUID,
    body: CaseEditIn,
    request: Request,
    ctx: AuthContext = Depends(require_csrf_analyst),
    db: Session = Depends(get_db),
) -> CaseOut:
    rid = get_request_id(request)
    inc = db.scalar(select(Incident).where(Incident.id == id).with_for_update())
    if inc is None:
        raise api_error(404, "NOT_FOUND", "Incident not found.", request)
    if inc.version != body.version:
        raise api_error(409, "STALE_VERSION", "Incident was modified concurrently. Reload before editing.", request)
    if inc.state == "closed":
        raise api_error(409, "CASE_CLOSED", "Closed incidents cannot be modified.", request)
    if inc.owner_id != ctx.user.id and ctx.user.role != "admin":
        raise api_error(403, "NOT_OWNER", "Only the case owner or an administrator can modify this incident.", request)

    if body.owner_id is not None and body.owner_id != inc.owner_id:
        if ctx.user.role != "admin":
            raise api_error(403, "FORBIDDEN_REASSIGN", "Only an administrator can reassign an incident.", request)
        new_owner = db.get(User, body.owner_id)
        if new_owner is None or not new_owner.active:
            raise api_error(422, "INVALID_OWNER", "Target owner must be an active staff member.", request)
        inc.owner_id = body.owner_id

    target_state = body.state or inc.state
    if target_state == "closed":
        resolution = (body.resolution or "").strip()
        if not resolution:
            raise api_error(422, "RESOLUTION_REQUIRED", "A resolution summary is required before closing an incident.", request)
        active_linked = db.scalar(
            select(func.count()).select_from(Alert).where(
                Alert.incident_id == inc.id,
                ~Alert.state.in_(["resolved", "false_positive"]),
            )
        )
        if (active_linked or 0) > 0:
            raise api_error(
                409,
                "ACTIVE_ALERTS_REMAIN",
                "Resolve or mark false positive on every linked alert before closing the incident.",
                request,
            )
        inc.resolution = resolution
        inc.closed_at = datetime.now(timezone.utc)

    prev_state = inc.state
    inc.state = target_state
    inc.version += 1

    record_audit(
        db,
        actor_id=ctx.user.id,
        action="incident.closed" if target_state == "closed" else "incident.updated",
        target_type="incident",
        target_id=str(inc.id),
        request_id=rid,
        outcome="success",
        change_summary={"before_state": prev_state, "after_state": inc.state, "version": inc.version},
    )
    db.commit()
    db.refresh(inc)
    return CaseOut.model_validate(inc)


@router.post("/incidents/{id}/alerts", response_model=CaseOut, tags=["incidents"])
def link_alert_to_incident(
    id: uuid.UUID,
    body: LinkIn,
    request: Request,
    ctx: AuthContext = Depends(require_csrf_analyst),
    db: Session = Depends(get_db),
) -> CaseOut:
    rid = get_request_id(request)
    inc = db.scalar(select(Incident).where(Incident.id == id).with_for_update())
    if inc is None:
        raise api_error(404, "NOT_FOUND", "Incident not found.", request)
    if inc.version != body.version:
        raise api_error(409, "STALE_VERSION", "Incident version mismatch. Reload before linking.", request)
    if inc.state == "closed":
        raise api_error(409, "CASE_CLOSED", "Cannot attach alerts to a closed incident.", request)
    if inc.owner_id != ctx.user.id and ctx.user.role != "admin":
        raise api_error(403, "NOT_OWNER", "Only the case owner or an administrator can link alerts.", request)

    alert = db.scalar(select(Alert).where(Alert.id == body.alert_id).with_for_update())
    if alert is None:
        raise api_error(404, "NOT_FOUND", "Alert not found.", request)
    if alert.version != body.alert_version:
        raise api_error(409, "STALE_VERSION", "Alert version mismatch. Reload before linking.", request)
    if alert.incident_id is not None:
        raise api_error(409, "ALREADY_LINKED", "Alert is already linked to an incident.", request)
    if alert.state != "investigating":
        raise api_error(409, "INVALID_ALERT_STATE", "Only investigating alerts can be linked to an incident.", request)
    if alert.owner_id != ctx.user.id and ctx.user.role != "admin":
        raise api_error(403, "NOT_OWNER", "Only the alert owner or an administrator can escalate this alert.", request)

    alert.incident_id = inc.id
    alert.state = "escalated"
    alert.version += 1
    inc.version += 1

    record_audit(
        db,
        actor_id=ctx.user.id,
        action="incident.alert_linked",
        target_type="incident",
        target_id=str(inc.id),
        request_id=rid,
        outcome="success",
        change_summary={"alert_id": str(alert.id)},
    )
    db.commit()
    db.refresh(inc)
    return CaseOut.model_validate(inc)


@router.get("/incidents/{id}/alerts", response_model=PaginatedAlerts, tags=["incidents"])
def list_incident_alerts(
    id: uuid.UUID,
    request: Request,
    cursor: str | None = None,
    limit: int = Query(default=25, ge=1, le=100),
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> PaginatedAlerts:
    inc = db.get(Incident, id)
    if inc is None:
        raise api_error(404, "NOT_FOUND", "Incident not found.", request)
    if _ctx.user.role == "viewer" and inc.data_mode == "live":
        raise api_error(403, "FORBIDDEN", "Viewers cannot access live evidence.", request)
    offset = _decode_cursor(cursor, request)
    rows = db.scalars(
        select(Alert)
        .where(Alert.incident_id == id)
        .order_by(Alert.risk.desc(), Alert.window_start.desc(), Alert.id.asc())
        .offset(offset)
        .limit(limit + 1)
    ).all()
    has_more = len(rows) > limit
    return PaginatedAlerts(
        items=[_to_alert_out(a) for a in rows[:limit]],
        next_cursor=_encode_cursor(offset + limit) if has_more else None,
    )


@router.get("/incidents/{id}/report", response_model=ReportOut, tags=["incidents"])
def get_incident_report(
    id: uuid.UUID,
    request: Request,
    ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> ReportOut:
    rid = get_request_id(request)
    inc = db.get(Incident, id)
    if inc is None:
        raise api_error(404, "NOT_FOUND", "Incident not found.", request)
    if ctx.user.role == "viewer" and inc.data_mode == "live":
        raise api_error(403, "FORBIDDEN", "Viewers cannot access live evidence.", request)

    linked = db.scalars(
        select(Alert)
        .where(Alert.incident_id == inc.id)
        .order_by(Alert.risk.desc(), Alert.window_start.desc(), Alert.id.asc())
    ).all()

    report = ReportOut(
        case_ref=inc.id,
        generated_at=datetime.now(timezone.utc),
        state=inc.state,  # type: ignore[arg-type]
        alert_count=len(linked),
        alerts=[
            ReportAlertOut(
                window_start=a.window_start,
                rule_ids=list(a.rule_ids),
                severity=a.severity,  # type: ignore[arg-type]
                risk=a.risk,
                state=a.state,  # type: ignore[arg-type]
            )
            for a in linked
        ],
    )
    record_audit(
        db,
        actor_id=ctx.user.id,
        action="incident.report_exported",
        target_type="incident",
        target_id=str(inc.id),
        request_id=rid,
        outcome="success",
        change_summary={"alert_count": len(linked)},
    )
    db.commit()
    return report


# ---------------------------------------------------------------------------
# Audit Trail (Admin only)
# ---------------------------------------------------------------------------


@router.get("/audit", response_model=PaginatedAudit, tags=["audit"])
def list_audit_log(
    request: Request,
    cursor: str | None = None,
    limit: int = Query(default=25, ge=1, le=100),
    _ctx: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
) -> PaginatedAudit:
    offset = _decode_cursor(cursor, request)
    rows = db.scalars(
        select(AuditLog)
        .order_by(AuditLog.occurred_at.desc(), AuditLog.id.asc())
        .offset(offset)
        .limit(limit + 1)
    ).all()
    has_more = len(rows) > limit
    return PaginatedAudit(
        items=[AuditOut.model_validate(r) for r in rows[:limit]],
        next_cursor=_encode_cursor(offset + limit) if has_more else None,
    )
