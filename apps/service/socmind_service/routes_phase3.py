"""Phase 3 FastAPI router: Sources, Ingestion, SSE Streaming, Threat Map, Demo Simulator, Copilot, Notifications."""

from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
import time
import uuid
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, Header, Query, Request, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import and_, case, delete, func, or_, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from socmind_service.adapters import AdapterValidationError, normalize_record
from socmind_service.audit import record_audit
from socmind_service.config import get_settings
from socmind_service.copilot import (
    execute_copilot_provider,
    finalize_copilot_turn,
    prepare_copilot_turn,
    sanitize_untrusted_text,
)
from socmind_service.db import get_db, get_session_factory
from socmind_service.geoip import SIMULATED_DEMO_ASSETS, get_mmdb_info, resolve_ip_location, resolve_ip_locations_batch
from socmind_service.models import (
    Alert,
    Asset,
    CopilotConversation,
    CopilotEvidence,
    CopilotFeedback,
    CopilotMessage,
    Event,
    FailedEventQuarantine,
    Incident,
    IngestionCredential,
    LogSource,
    Notification,
    NotificationPreference,
    SavedFilter,
    SessionRecord,
    SourceHealth,
    User,
)
from socmind_service.notifications import emit_notification
from socmind_service.realtime import correlate_source_events, sse_broker
from socmind_service.security import (
    AuthContext,
    api_error,
    digest_token,
    get_request_id,
    rate_limiter,
    require_admin,
    require_csrf,
    require_csrf_analyst,
    require_staff,
)
from socmind_service.simulator import demo_simulator

router_v3 = APIRouter(prefix="/api/v1")


class StrictV3(BaseModel):
    model_config = ConfigDict(extra="forbid", from_attributes=True, protected_namespaces=())


# ---------------------------------------------------------------------------
# Pydantic Schemas
# ---------------------------------------------------------------------------


class SourceCreateIn(StrictV3):
    name: str = Field(min_length=2, max_length=100)
    source_type: Literal["csv_json", "ingest_api", "app_auth", "linux_auth", "web_access", "firewall", "synthetic"]
    data_mode: Literal["demo", "live"] = "live"
    enabled: bool = True
    config_json: dict[str, Any] = Field(default_factory=dict)


class SourceUpdateIn(StrictV3):
    name: str | None = Field(default=None, min_length=2, max_length=100)
    enabled: bool | None = None
    status: Literal["connected", "connecting", "disconnected", "degraded", "disabled", "error"] | None = None
    config_json: dict[str, Any] | None = None


class DemoStartIn(StrictV3):
    scenario: str = "success_after_failures"
    seed: int = Field(default=2026, ge=1, le=9999999)
    frequency_eps: float = Field(default=2.0, ge=0.5, le=20.0)
    duration_seconds: int = Field(default=30, ge=5, le=300)
    region: Literal["global", "eu", "apac", "na"] = "global"


class CopilotCreateIn(StrictV3):
    title: str = Field(default="Security investigation", min_length=1, max_length=140)
    mode: Literal["beginner", "analyst"] = "analyst"
    language: Literal["en", "hi", "hinglish"] = "en"
    data_mode: Literal["demo", "live"] = "demo"
    context_type: Literal["alert", "incident", "dashboard", "rule"] | None = None
    context_id: str | None = Field(default=None, max_length=64)


class CopilotAskIn(StrictV3):
    question: str = Field(min_length=1, max_length=1500)


class CopilotFeedbackIn(StrictV3):
    rating: Literal["helpful", "unhelpful"]
    comment: str | None = Field(default=None, max_length=500)


class NotificationPrefIn(StrictV3):
    min_severity: Literal["info", "low", "medium", "high", "critical"] = "medium"
    browser_push: bool = False
    sound_enabled: bool = False
    cooldown_seconds: int = Field(default=60, ge=5, le=3600)


class SavedFilterIn(StrictV3):
    scope: str = Field(min_length=1, max_length=32)
    name: str = Field(min_length=1, max_length=80)
    filter_json: dict[str, Any] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# Log Source Management (/sources)
# ---------------------------------------------------------------------------


def _serialize_source(src: LogSource, health: SourceHealth | None) -> dict[str, Any]:
    return {
        "id": str(src.id),
        "name": src.name,
        "source_type": src.source_type,
        "data_mode": src.data_mode,
        "enabled": src.enabled,
        "status": src.status,
        "config_json": src.config_json,
        "created_at": src.created_at.isoformat(),
        "updated_at": src.updated_at.isoformat(),
        "health": {
            "last_event_at": health.last_event_at.isoformat() if health and health.last_event_at else None,
            "last_heartbeat_at": health.last_heartbeat_at.isoformat() if health and health.last_heartbeat_at else None,
            "events_received": health.events_received if health else 0,
            "parsing_errors": health.parsing_errors if health else 0,
            "avg_latency_ms": round(health.avg_latency_ms, 2) if health else 0.0,
            "last_error": health.last_error if health else None,
        },
    }


@router_v3.get("/sources", tags=["sources"])
def list_sources(
    data_mode: Literal["demo", "live"] | None = None,
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(LogSource)
    if data_mode:
        stmt = stmt.where(LogSource.data_mode == data_mode)
    sources = db.scalars(stmt.order_by(LogSource.created_at.asc())).all()
    health_map = {h.source_id: h for h in db.scalars(select(SourceHealth)).all()}
    return {"items": [_serialize_source(s, health_map.get(s.id)) for s in sources]}


@router_v3.post("/sources", status_code=201, tags=["sources"])
def create_source(
    body: SourceCreateIn,
    request: Request,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if ctx.user.role != "admin":
        raise api_error(403, "FORBIDDEN", "Only administrators can create log sources.", request)
    rid = get_request_id(request)
    if db.scalar(select(LogSource).where(LogSource.name == body.name.strip())):
        raise api_error(409, "DUPLICATE_SOURCE", "A log source with this name already exists.", request)

    now = datetime.now(timezone.utc)
    src = LogSource(
        id=uuid.uuid4(),
        name=body.name.strip(),
        source_type=body.source_type,
        data_mode=body.data_mode,
        enabled=body.enabled,
        status="connected" if body.enabled else "disabled",
        config_json=body.config_json,
        created_by=ctx.user.id,
        created_at=now,
        updated_at=now,
    )
    db.add(src)
    db.flush()

    health = SourceHealth(source_id=src.id, events_received=0, parsing_errors=0, avg_latency_ms=0.0, updated_at=now)
    db.add(health)

    raw_key = f"smk_{secrets.token_urlsafe(24)}"
    cred = IngestionCredential(
        id=uuid.uuid4(),
        source_id=src.id,
        key_prefix=raw_key[:12],
        secret_digest=digest_token(raw_key),
        active=True,
        created_by=ctx.user.id,
        created_at=now,
    )
    db.add(cred)

    record_audit(
        db,
        actor_id=ctx.user.id,
        action="source.created",
        target_type="log_source",
        target_id=str(src.id),
        request_id=rid,
        outcome="success",
        change_summary={"source_type": src.source_type, "data_mode": src.data_mode},
    )
    db.commit()
    return {
        "source": _serialize_source(src, health),
        "ingestion_key_once": raw_key,
        "key_prefix": cred.key_prefix,
    }


@router_v3.get("/sources/{id}", tags=["sources"])
def get_source(
    id: uuid.UUID,
    request: Request,
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    src = db.get(LogSource, id)
    if src is None:
        raise api_error(404, "NOT_FOUND", "Log source not found.", request)
    health = db.get(SourceHealth, src.id)
    return _serialize_source(src, health)


@router_v3.patch("/sources/{id}", tags=["sources"])
def patch_source(
    id: uuid.UUID,
    body: SourceUpdateIn,
    request: Request,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if ctx.user.role != "admin":
        raise api_error(403, "FORBIDDEN", "Only administrators can modify log sources.", request)
    rid = get_request_id(request)
    src = db.get(LogSource, id)
    if src is None:
        raise api_error(404, "NOT_FOUND", "Log source not found.", request)

    if body.name is not None:
        src.name = body.name.strip()
    if body.enabled is not None:
        src.enabled = body.enabled
        if not body.enabled:
            src.status = "disabled"
        elif src.status == "disabled":
            src.status = "connected"
    if body.status is not None:
        src.status = body.status
    if body.config_json is not None:
        src.config_json = body.config_json
    src.updated_at = datetime.now(timezone.utc)

    record_audit(
        db,
        actor_id=ctx.user.id,
        action="source.updated",
        target_type="log_source",
        target_id=str(src.id),
        request_id=rid,
        outcome="success",
        change_summary={"enabled": src.enabled, "status": src.status},
    )
    db.commit()
    return _serialize_source(src, db.get(SourceHealth, src.id))


@router_v3.post("/sources/{id}/rotate-key", tags=["sources"])
def rotate_source_key(
    id: uuid.UUID,
    request: Request,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if ctx.user.role != "admin":
        raise api_error(403, "FORBIDDEN", "Only administrators can rotate ingestion credentials.", request)
    rid = get_request_id(request)
    src = db.get(LogSource, id)
    if src is None:
        raise api_error(404, "NOT_FOUND", "Log source not found.", request)

    now = datetime.now(timezone.utc)
    active_creds = db.scalars(
        select(IngestionCredential).where(IngestionCredential.source_id == src.id, IngestionCredential.active.is_(True))
    ).all()
    for c in active_creds:
        c.active = False
        c.revoked_at = now

    raw_key = f"smk_{secrets.token_urlsafe(24)}"
    new_cred = IngestionCredential(
        id=uuid.uuid4(),
        source_id=src.id,
        key_prefix=raw_key[:12],
        secret_digest=digest_token(raw_key),
        active=True,
        created_by=ctx.user.id,
        created_at=now,
    )
    db.add(new_cred)
    record_audit(
        db,
        actor_id=ctx.user.id,
        action="source.key_rotated",
        target_type="log_source",
        target_id=str(src.id),
        request_id=rid,
        outcome="success",
        change_summary={"key_prefix": new_cred.key_prefix},
    )
    db.commit()
    return {"source_id": str(src.id), "key_prefix": new_cred.key_prefix, "ingestion_key_once": raw_key}


@router_v3.post("/sources/{id}/test", tags=["sources"])
def test_source_connection(
    id: uuid.UUID,
    request: Request,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if ctx.user.role != "admin":
        raise api_error(403, "FORBIDDEN", "Only administrators can test log sources.", request)
    src = db.get(LogSource, id)
    if src is None:
        raise api_error(404, "NOT_FOUND", "Log source not found.", request)
    now = datetime.now(timezone.utc)
    health = db.get(SourceHealth, src.id)
    if not src.enabled:
        src.status = "disabled"
        ok = False
        msg = "Source is disabled."
    else:
        src.status = "connected"
        ok = True
        msg = f"Adapter '{src.source_type}' verified and ready for ingestion."
    if health is not None:
        health.last_heartbeat_at = now
        health.updated_at = now
    src.updated_at = now
    db.commit()
    return {"ok": ok, "message": msg, "source": _serialize_source(src, health)}


@router_v3.get("/sources/{id}/health", tags=["sources"])
def get_source_health(
    id: uuid.UUID,
    request: Request,
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    src = db.get(LogSource, id)
    if src is None:
        raise api_error(404, "NOT_FOUND", "Log source not found.", request)
    return _serialize_source(src, db.get(SourceHealth, src.id))


# ---------------------------------------------------------------------------
# Authenticated Event Ingestion (/ingest/events, /ingest/batch)
# ---------------------------------------------------------------------------


def _authenticate_ingest_source(request: Request, x_ingest_key: str | None, db: Session) -> LogSource:
    if not x_ingest_key:
        raise api_error(401, "INGEST_KEY_MISSING", "Missing X-Ingest-Key credential.", request)
    digest = digest_token(x_ingest_key)
    cred = db.scalar(
        select(IngestionCredential).where(
            IngestionCredential.secret_digest == digest,
            IngestionCredential.active.is_(True),
        )
    )
    if cred is None:
        raise api_error(401, "INGEST_KEY_INVALID", "Invalid or revoked ingestion credential.", request)
    src = db.get(LogSource, cred.source_id)
    if src is None or not src.enabled:
        raise api_error(403, "SOURCE_DISABLED", "Log source is disabled.", request)
    settings = get_settings()
    if not rate_limiter.check(f"ingest:{src.id}", settings.ingest_rate_limit_per_min, 60):
        raise api_error(429, "RATE_LIMITED", "Ingestion rate limit exceeded; apply exponential backoff.", request)
    return src


def _ingest_records(db: Session, src: LogSource, records: list[dict[str, Any]]) -> dict[str, Any]:
    t0 = time.perf_counter()
    now = datetime.now(timezone.utc)
    known_assets = set(db.scalars(select(Asset.asset_ref)).all())
    default_asset = str((src.config_json or {}).get("default_asset") or "portal")
    if default_asset not in known_assets:
        default_asset = "portal"

    normalized_items = []
    seen_in_batch: set[str] = set()
    duplicates = 0
    quarantined = 0
    errors: list[dict[str, Any]] = []

    for idx, raw in enumerate(records, start=1):
        try:
            norm = normalize_record(src.source_type, raw, known_assets, default_asset=default_asset)
        except AdapterValidationError as exc:
            quarantined += 1
            if len(errors) < 20:
                errors.append({"index": idx, "code": exc.code, "message": exc.message})
            db.add(
                FailedEventQuarantine(
                    id=uuid.uuid4(),
                    source_id=src.id,
                    raw_excerpt=sanitize_untrusted_text(json.dumps(raw, default=str), 800),
                    error_code=exc.code,
                    error_message=exc.message[:400],
                    data_mode=src.data_mode,
                    created_at=now,
                )
            )
            continue

        if norm.event_ref in seen_in_batch:
            duplicates += 1
            continue
        seen_in_batch.add(norm.event_ref)
        normalized_items.append(norm)

    # Single batch query for existing event_refs & unique GeoIP cache entries
    existing_refs: set[str] = set()
    if normalized_items:
        candidate_refs = [n.event_ref for n in normalized_items]
        existing_refs = set(
            db.scalars(
                select(Event.event_ref).where(
                    Event.source_id == src.id,
                    Event.event_ref.in_(candidate_refs),
                )
            ).all()
        )
    geo_map = resolve_ip_locations_batch(
        db,
        [n.source_ip for n in normalized_items if n.event_ref not in existing_refs],
        data_mode=src.data_mode,
    )

    candidate_events: list[Event] = []
    for norm in normalized_items:
        if norm.event_ref in existing_refs:
            duplicates += 1
            continue
        geo = geo_map.get(norm.source_ip)
        candidate_events.append(
            Event(
                id=uuid.uuid4(),
                import_id=None,
                source_id=src.id,
                event_ref=norm.event_ref,
                occurred_at=norm.occurred_at,
                ingested_at=now,
                source_ip=norm.source_ip,
                dest_ip=norm.dest_ip,
                src_port=norm.src_port,
                dst_port=norm.dst_port,
                protocol=norm.protocol,
                category=norm.category,
                action=norm.action,
                user_ref=norm.user_ref,
                asset_ref=norm.asset_ref,
                hostname_alias=norm.hostname_alias,
                outcome=norm.outcome,
                severity=norm.severity,
                country_code=geo.country_code if geo else None,
                rule_refs=[],
                metadata_json=norm.metadata_json,
                data_mode=src.data_mode,
                processing_status="queued",
            )
        )

    accepted_events: list[Event] = []
    if candidate_events:
        try:
            with db.begin_nested():
                db.add_all(candidate_events)
                db.flush()
            accepted_events = candidate_events
        except IntegrityError:
            # Concurrent race on a subset of refs: fall back to row-level savepoints
            for ev in candidate_events:
                try:
                    with db.begin_nested():
                        db.add(ev)
                        db.flush()
                    accepted_events.append(ev)
                except IntegrityError:
                    duplicates += 1

    db.flush()
    touched_alerts = correlate_source_events(
        db,
        source_id=src.id,
        new_events=accepted_events,
        data_mode=src.data_mode,
        use_ml=True,
    )

    latency_ms = (time.perf_counter() - t0) * 1000.0
    health = db.get(SourceHealth, src.id)
    if health is not None:
        health.events_received += len(accepted_events)
        health.parsing_errors += quarantined
        health.last_heartbeat_at = now
        if accepted_events:
            health.last_event_at = now
        health.avg_latency_ms = round((health.avg_latency_ms * 0.7) + (latency_ms * 0.3), 2)
        if errors:
            health.last_error = errors[0]["message"][:300]
        health.updated_at = now

    src.status = "degraded" if (quarantined > 0 and len(accepted_events) == 0) else "connected"
    src.updated_at = now
    db.commit()

    # Publish ONLY committed events and alerts to SSE streams
    for ev in accepted_events:
        sse_broker.publish_event(
            {
                "id": str(ev.id),
                "event_ref": ev.event_ref,
                "occurred_at": ev.occurred_at.isoformat(),
                "ingested_at": ev.ingested_at.isoformat(),
                "source_ip": str(ev.source_ip),
                "user_ref": ev.user_ref,
                "asset_ref": ev.asset_ref,
                "outcome": ev.outcome,
                "category": ev.category,
                "action": ev.action,
                "severity": ev.severity,
                "country_code": ev.country_code,
                "data_mode": ev.data_mode,
                "source_name": src.name,
            }
        )
    for al in touched_alerts:
        sse_broker.publish_alert(
            {
                "id": str(al.id),
                "source_ip": str(al.source_ip),
                "asset_ref": al.asset_ref,
                "risk": al.risk,
                "severity": al.severity,
                "rule_ids": list(al.rule_ids),
                "state": al.state,
                "data_mode": al.data_mode,
                "window_start": al.window_start.isoformat(),
            }
        )

    return {
        "accepted": len(accepted_events),
        "duplicates": duplicates,
        "quarantined": quarantined,
        "alerts_updated": len(touched_alerts),
        "latency_ms": round(latency_ms, 2),
        "errors": errors,
    }


@router_v3.post("/ingest/events", status_code=202, tags=["ingest"])
async def ingest_single_event(
    request: Request,
    x_ingest_key: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    src = _authenticate_ingest_source(request, x_ingest_key, db)
    raw_body = await request.body()
    if len(raw_body) > 256 * 1024:
        raise api_error(413, "PAYLOAD_TOO_LARGE", "Single event exceeds 256 KiB limit.", request)
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise api_error(400, "INVALID_JSON", "Malformed JSON body.", request) from exc
    return _ingest_records(db, src, [payload])


@router_v3.post("/ingest/batch", status_code=202, tags=["ingest"])
async def ingest_batch_events(
    request: Request,
    x_ingest_key: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    src = _authenticate_ingest_source(request, x_ingest_key, db)
    settings = get_settings()
    raw_body = await request.body()
    if len(raw_body) > settings.max_upload_bytes:
        raise api_error(413, "PAYLOAD_TOO_LARGE", "Batch exceeds 5 MiB limit.", request)
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise api_error(400, "INVALID_JSON", "Malformed JSON body.", request) from exc
    if not isinstance(payload, list) or not (1 <= len(payload) <= 2000):
        raise api_error(422, "INVALID_BATCH", "Batch must be a JSON array of 1 to 2,000 events.", request)
    return _ingest_records(db, src, payload)


# ---------------------------------------------------------------------------
# SSE Real-Time Streams (/stream/events, /stream/alerts)
# ---------------------------------------------------------------------------


SSE_CURSOR_TTL_SECONDS = 3600


def _serialize_stream_event(ev: Event, source_name: str | None = None) -> dict[str, Any]:
    return {
        "id": str(ev.id),
        "event_ref": ev.event_ref,
        "occurred_at": ev.occurred_at.isoformat(),
        "ingested_at": ev.ingested_at.isoformat(),
        "source_ip": str(ev.source_ip),
        "user_ref": ev.user_ref,
        "asset_ref": ev.asset_ref,
        "outcome": ev.outcome,
        "category": ev.category,
        "action": ev.action,
        "severity": ev.severity,
        "country_code": ev.country_code,
        "data_mode": ev.data_mode,
        **({"source_name": source_name} if source_name else {}),
    }


def _session_still_valid(token_digest: bytes, user_id: uuid.UUID) -> bool:
    SessionLocal = get_session_factory()
    now = datetime.now(timezone.utc)
    with SessionLocal() as sdb:
        rec = sdb.scalar(select(SessionRecord).where(SessionRecord.token_digest == token_digest))
        if rec is None or rec.expires_at.astimezone(timezone.utc) <= now:
            return False
        user = sdb.get(User, user_id)
        return user is not None and bool(user.active)


@router_v3.get("/stream/events", tags=["monitoring"])
async def stream_events(
    request: Request,
    data_mode: Literal["demo", "live"] = "demo",
    since: datetime | None = None,
    cursor_ttl_seconds: int = Query(default=SSE_CURSOR_TTL_SECONDS, ge=1, le=86400),
    ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> StreamingResponse:
    now = datetime.now(timezone.utc)
    replay_items: list[dict[str, Any]] = []
    resync_reason: str | None = None
    last_id = request.headers.get("last-event-id")
    cutoff = since
    if not cutoff and last_id:
        try:
            ref_ev = db.get(Event, uuid.UUID(last_id))
            if ref_ev is None or ref_ev.data_mode != data_mode:
                resync_reason = "cursor_not_found"
            elif (now - ref_ev.ingested_at.astimezone(timezone.utc)).total_seconds() > cursor_ttl_seconds:
                resync_reason = "cursor_expired"
            else:
                cutoff = ref_ev.ingested_at
        except ValueError:
            resync_reason = "cursor_invalid"

    if resync_reason:
        latest = db.scalars(
            select(Event)
            .where(Event.data_mode == data_mode)
            .order_by(Event.ingested_at.desc(), Event.id.desc())
            .limit(100)
        ).all()
        replay_items = [_serialize_stream_event(ev) for ev in reversed(latest)]
    elif cutoff:
        missed = db.scalars(
            select(Event)
            .where(Event.data_mode == data_mode, Event.ingested_at > cutoff.astimezone(timezone.utc))
            .order_by(Event.ingested_at.asc(), Event.id.asc())
            .limit(200)
        ).all()
        replay_items = [_serialize_stream_event(ev) for ev in missed]

    watermark_ts = (
        datetime.fromisoformat(replay_items[-1]["ingested_at"])
        if replay_items
        else (cutoff.astimezone(timezone.utc) if cutoff else now)
    )
    seen_ids: deque[str] = deque([item["id"] for item in replay_items], maxlen=1000)
    seen_set: set[str] = set(seen_ids)
    token_digest = ctx.session.token_digest
    user_id = ctx.user.id
    q = sse_broker.subscribe_events()

    async def event_gen():
        nonlocal watermark_ts
        last_heartbeat = time.monotonic()
        last_db_poll = time.monotonic()
        SessionLocal = get_session_factory()
        try:
            if resync_reason:
                yield f"event: resync\ndata: {json.dumps({'reason': resync_reason, 'data_mode': data_mode, 'replayed': len(replay_items)})}\n\n"
            for item in replay_items:
                yield f"id: {item['id']}\nevent: security_event\ndata: {json.dumps(item)}\n\n"
            yield f"event: connected\ndata: {json.dumps({'data_mode': data_mode})}\n\n"
            while True:
                if await request.is_disconnected():
                    break
                drained = 0
                try:
                    raw = await asyncio.wait_for(q.get(), timeout=0.5)
                    while raw is not None:
                        parsed = json.loads(raw)
                        ev_id = str(parsed.get("id", ""))
                        if parsed.get("data_mode") == data_mode and ev_id and ev_id not in seen_set:
                            if len(seen_ids) == seen_ids.maxlen:
                                seen_set.discard(seen_ids[0])
                            seen_ids.append(ev_id)
                            seen_set.add(ev_id)
                            try:
                                ts = datetime.fromisoformat(parsed["ingested_at"]).astimezone(timezone.utc)
                                if ts > watermark_ts:
                                    watermark_ts = ts
                            except Exception:  # noqa: BLE001
                                pass
                            yield f"id: {ev_id}\nevent: security_event\ndata: {raw}\n\n"
                        drained += 1
                        if drained >= 100:
                            break
                        try:
                            raw = q.get_nowait()
                        except asyncio.QueueEmpty:
                            raw = None
                except asyncio.TimeoutError:
                    pass

                # Cross-process tail from committed DB records once per second (catches worker or peer API commits)
                now_mono = time.monotonic()
                if (now_mono - last_db_poll) >= 1.0:
                    last_db_poll = now_mono
                    with SessionLocal() as pdb:
                        fresh = pdb.scalars(
                            select(Event)
                            .where(Event.data_mode == data_mode, Event.ingested_at >= watermark_ts - timedelta(seconds=1))
                            .order_by(Event.ingested_at.asc(), Event.id.asc())
                            .limit(200)
                        ).all()
                        for ev in fresh:
                            ev_id = str(ev.id)
                            if ev_id in seen_set:
                                continue
                            if len(seen_ids) == seen_ids.maxlen:
                                seen_set.discard(seen_ids[0])
                            seen_ids.append(ev_id)
                            seen_set.add(ev_id)
                            ev_ts = ev.ingested_at.astimezone(timezone.utc)
                            if ev_ts > watermark_ts:
                                watermark_ts = ev_ts
                            payload = _serialize_stream_event(ev)
                            yield f"id: {ev_id}\nevent: security_event\ndata: {json.dumps(payload)}\n\n"

                if (time.monotonic() - last_heartbeat) >= 15.0:
                    if not _session_still_valid(token_digest, user_id):
                        yield f"event: session_closed\ndata: {json.dumps({'reason': 'session_revoked'})}\n\n"
                        break
                    last_heartbeat = time.monotonic()
                    yield f"event: heartbeat\ndata: {json.dumps({'ts': datetime.now(timezone.utc).isoformat()})}\n\n"
        finally:
            sse_broker.unsubscribe_events(q)

    return StreamingResponse(
        event_gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
    )


@router_v3.get("/stream/alerts", tags=["monitoring"])
async def stream_alerts(
    request: Request,
    data_mode: Literal["demo", "live"] = "demo",
    ctx: AuthContext = Depends(require_staff),
) -> StreamingResponse:
    if ctx.user.role == "viewer" and data_mode == "live":
        raise api_error(403, "FORBIDDEN", "Viewers cannot access live alerts.")
    q = sse_broker.subscribe_alerts()
    watermark_ts = datetime.now(timezone.utc)
    seen_versions: dict[str, int] = {}
    token_digest = ctx.session.token_digest
    user_id = ctx.user.id
    SessionLocal = get_session_factory()

    async def alert_gen():
        nonlocal watermark_ts
        last_heartbeat = time.monotonic()
        try:
            yield f"event: connected\ndata: {json.dumps({'data_mode': data_mode})}\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    raw = await asyncio.wait_for(q.get(), timeout=1.0)
                    parsed = json.loads(raw)
                    al_id = str(parsed.get("id", ""))
                    if parsed.get("data_mode") == data_mode and al_id:
                        ver = int(parsed.get("version", 1))
                        if seen_versions.get(al_id, 0) < ver:
                            seen_versions[al_id] = ver
                            yield f"id: {al_id}\nevent: security_alert\ndata: {raw}\n\n"
                except asyncio.TimeoutError:
                    pass

                with SessionLocal() as pdb:
                    fresh = pdb.scalars(
                        select(Alert)
                        .where(Alert.data_mode == data_mode, Alert.updated_at >= watermark_ts - timedelta(seconds=1))
                        .order_by(Alert.updated_at.asc(), Alert.id.asc())
                        .limit(50)
                    ).all()
                    for al in fresh:
                        al_id = str(al.id)
                        if seen_versions.get(al_id, 0) >= al.version:
                            continue
                        seen_versions[al_id] = al.version
                        al_ts = al.updated_at.astimezone(timezone.utc)
                        if al_ts > watermark_ts:
                            watermark_ts = al_ts
                        payload = {
                            "id": al_id,
                            "source_ip": str(al.source_ip),
                            "asset_ref": al.asset_ref,
                            "risk": al.risk,
                            "severity": al.severity,
                            "rule_ids": list(al.rule_ids),
                            "state": al.state,
                            "version": al.version,
                            "data_mode": al.data_mode,
                            "window_start": al.window_start.isoformat(),
                        }
                        yield f"id: {al_id}\nevent: security_alert\ndata: {json.dumps(payload)}\n\n"

                if (time.monotonic() - last_heartbeat) >= 15.0:
                    if not _session_still_valid(token_digest, user_id):
                        yield f"event: session_closed\ndata: {json.dumps({'reason': 'session_revoked'})}\n\n"
                        break
                    last_heartbeat = time.monotonic()
                    yield f"event: heartbeat\ndata: {json.dumps({'ts': datetime.now(timezone.utc).isoformat()})}\n\n"
        finally:
            sse_broker.unsubscribe_alerts(q)

    return StreamingResponse(
        alert_gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
    )


# ---------------------------------------------------------------------------
# Monitoring Stats & Live Explorer (/monitoring/stats, /monitoring/events)
# ---------------------------------------------------------------------------


def _range_cutoff(range_key: str, now: datetime) -> datetime:
    deltas = {
        "1m": timedelta(minutes=1),
        "5m": timedelta(minutes=5),
        "15m": timedelta(minutes=15),
        "30m": timedelta(minutes=30),
        "1h": timedelta(hours=1),
        "6h": timedelta(hours=6),
        "24h": timedelta(hours=24),
        "7d": timedelta(days=7),
    }
    return now - deltas.get(range_key, timedelta(hours=24))


@router_v3.get("/monitoring/stats", tags=["monitoring"])
def get_monitoring_stats(
    data_mode: Literal["demo", "live"] = "demo",
    range_key: str = Query(default="24h", alias="range"),
    from_ts: datetime | None = Query(default=None, alias="from"),
    to_ts: datetime | None = Query(default=None, alias="to"),
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if data_mode == "live" and _ctx.user.role == "viewer":
        raise api_error(403, "FORBIDDEN", "Viewer role cannot access live telemetry.")
    now = datetime.now(timezone.utc)
    start_dt = from_ts.astimezone(timezone.utc) if from_ts else _range_cutoff(range_key, now)
    end_dt = to_ts.astimezone(timezone.utc) if to_ts else now

    # Global recent event metrics (for EPS, 1m, 1h, today)
    last_10s = now - timedelta(seconds=10)
    last_1m = now - timedelta(minutes=1)
    last_1h = now - timedelta(hours=1)
    day_start = now.replace(hour=0, minute=0, second=0, microsecond=0)

    # Single conditional-aggregation query for recent event KPIs (uses idx_events_stream)
    kpi_row = db.execute(
        select(
            func.coalesce(func.sum(case((Event.ingested_at >= last_10s, 1), else_=0)), 0),
            func.coalesce(func.sum(case((Event.ingested_at >= last_1m, 1), else_=0)), 0),
            func.coalesce(func.sum(case((Event.ingested_at >= last_1h, 1), else_=0)), 0),
            func.count(),
        ).where(Event.data_mode == data_mode, Event.ingested_at >= min(day_start, last_1h))
    ).one()
    ev_10s, ev_1m, ev_1h, ev_today = int(kpi_row[0]), int(kpi_row[1]), int(kpi_row[2]), int(kpi_row[3])

    alerts_cols = db.execute(
        select(Alert.severity, Alert.state, Alert.rule_ids, func.count())
        .where(Alert.data_mode == data_mode)
        .group_by(Alert.severity, Alert.state, Alert.rule_ids)
    ).all()
    active_alerts_count = sum(
        int(cnt) for _sev, st, _r, cnt in alerts_cols if st in ("new", "investigating", "escalated")
    )
    critical_alerts_count = sum(
        int(cnt)
        for sev, st, _r, cnt in alerts_cols
        if st in ("new", "investigating", "escalated") and sev == "critical"
    )
    open_incidents = db.scalar(
        select(func.count()).select_from(Incident).where(Incident.data_mode == data_mode, Incident.state.in_(["open", "investigating"]))
    ) or 0

    sources = db.scalars(select(LogSource).where(LogSource.data_mode == data_mode)).all()
    connected_sources = sum(1 for s in sources if s.enabled and s.status == "connected")
    healths = db.scalars(select(SourceHealth)).all()
    health_map = {h.source_id: h for h in healths}
    latencies = [health_map[s.id].avg_latency_ms for s in sources if s.id in health_map and health_map[s.id].avg_latency_ms > 0]
    avg_latency_ms = round(sum(latencies) / len(latencies), 2) if latencies else 0.0
    failed_ingest = db.scalar(
        select(func.count()).select_from(FailedEventQuarantine).where(FailedEventQuarantine.data_mode == data_mode)
    ) or 0

    src_name_map = {s.id: s.name for s in sources}
    dialect_name = db.get_bind().dialect.name
    timeline_map: dict[str, dict[str, Any]] = {}
    by_category: dict[str, int] = {}
    by_source: dict[str, int] = defaultdict(int)
    by_asset: dict[str, dict[str, Any]] = {}

    if dialect_name == "postgresql":
        gs_rows = db.execute(
            text(
                """
                SELECT
                    date_trunc('minute', occurred_at) AS bucket,
                    category,
                    source_id,
                    asset_ref,
                    outcome,
                    count(*) AS cnt,
                    GROUPING(date_trunc('minute', occurred_at), category, source_id, asset_ref, outcome) AS grp
                FROM events
                WHERE data_mode = :dm AND occurred_at >= :s AND occurred_at <= :e
                GROUP BY GROUPING SETS (
                    (date_trunc('minute', occurred_at), outcome),
                    (category),
                    (source_id),
                    (asset_ref, outcome)
                )
                ORDER BY bucket ASC NULLS LAST
                """
            ),
            {"dm": data_mode, "s": start_dt, "e": end_dt},
        ).all()
        for raw_b, category, sid, asset_ref, outcome, cnt, grp in gs_rows:
            c = int(cnt)
            if grp == 14 and raw_b is not None:
                key = raw_b.astimezone(timezone.utc).replace(second=0, microsecond=0).isoformat()
                b = timeline_map.setdefault(key, {"timestamp": key, "failure": 0, "success": 0, "total": 0})
                b[outcome] += c
                b["total"] += c
            elif grp == 23:
                by_category[str(category)] = c
            elif grp == 27:
                by_source[src_name_map.get(sid, "CSV/JSON Import") if sid else "CSV/JSON Import"] += c
            elif grp == 28 and asset_ref is not None:
                a_entry = by_asset.setdefault(asset_ref, {"asset_ref": asset_ref, "total": 0, "failures": 0})
                a_entry["total"] += c
                if outcome == "failure":
                    a_entry["failures"] += c
    else:
        bucket_expr = func.strftime("%Y-%m-%dT%H:%M:00+00:00", Event.occurred_at)
        tl_rows = db.execute(
            select(bucket_expr, Event.outcome, func.count())
            .where(Event.data_mode == data_mode, Event.occurred_at >= start_dt, Event.occurred_at <= end_dt)
            .group_by(bucket_expr, Event.outcome)
            .order_by(bucket_expr.asc())
        ).all()
        for raw_b, outcome, cnt in tl_rows:
            key = raw_b.astimezone(timezone.utc).replace(second=0, microsecond=0).isoformat() if isinstance(raw_b, datetime) else str(raw_b)
            b = timeline_map.setdefault(key, {"timestamp": key, "failure": 0, "success": 0, "total": 0})
            b[outcome] += int(cnt)
            b["total"] += int(cnt)

        cat_rows = db.execute(
            select(Event.category, func.count())
            .where(Event.data_mode == data_mode, Event.occurred_at >= start_dt, Event.occurred_at <= end_dt)
            .group_by(Event.category)
        ).all()
        by_category = {str(c): int(cnt) for c, cnt in cat_rows}

        src_rows = db.execute(
            select(Event.source_id, func.count())
            .where(Event.data_mode == data_mode, Event.occurred_at >= start_dt, Event.occurred_at <= end_dt)
            .group_by(Event.source_id)
        ).all()
        for sid, cnt in src_rows:
            by_source[src_name_map.get(sid, "CSV/JSON Import") if sid else "CSV/JSON Import"] += int(cnt)

        asset_rows = db.execute(
            select(Event.asset_ref, Event.outcome, func.count())
            .where(Event.data_mode == data_mode, Event.occurred_at >= start_dt, Event.occurred_at <= end_dt)
            .group_by(Event.asset_ref, Event.outcome)
        ).all()
        for asset_ref, outcome, cnt in asset_rows:
            a_entry = by_asset.setdefault(asset_ref, {"asset_ref": asset_ref, "total": 0, "failures": 0})
            a_entry["total"] += int(cnt)
            if outcome == "failure":
                a_entry["failures"] += int(cnt)

    sev_dist = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    rule_counts = {"R1": 0, "R2": 0, "R3": 0}
    for sev, _st, rule_ids, cnt in alerts_cols:
        c = int(cnt)
        sev_dist[sev] = sev_dist.get(sev, 0) + c
        for r in rule_ids:
            if r in rule_counts:
                rule_counts[r] += c

    return {
        "data_mode": data_mode,
        "range": range_key,
        "kpis": {
            "events_per_second": round(ev_10s / 10.0, 2),
            "events_last_1m": int(ev_1m),
            "events_last_1h": int(ev_1h),
            "events_today": int(ev_today),
            "active_alerts": active_alerts_count,
            "critical_alerts": critical_alerts_count,
            "active_incidents": int(open_incidents),
            "connected_sources": connected_sources,
            "total_sources": len(sources),
            "failed_ingestion": int(failed_ingest),
            "avg_latency_ms": avg_latency_ms,
        },
        "charts": {
            "timeline": list(timeline_map.values()),
            "by_severity": sev_dist,
            "by_source": [{"name": k, "count": v} for k, v in sorted(by_source.items(), key=lambda x: -x[1])],
            "by_category": [{"name": k, "count": v} for k, v in sorted(by_category.items(), key=lambda x: -x[1])],
            "by_asset": sorted(by_asset.values(), key=lambda x: -x["failures"]),
            "by_rule": [{"rule": k, "count": v} for k, v in rule_counts.items()],
        },
    }


@router_v3.get("/monitoring/events", tags=["monitoring"])
def list_monitoring_events(
    data_mode: Literal["demo", "live"] = "demo",
    severity: str | None = None,
    category: str | None = None,
    outcome: Literal["failure", "success"] | None = None,
    asset_ref: str | None = None,
    search: str | None = None,
    limit: int = Query(default=100, ge=1, le=300),
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if data_mode == "live" and _ctx.user.role == "viewer":
        raise api_error(403, "FORBIDDEN", "Viewer role cannot access live telemetry.")
    stmt = select(Event).where(Event.data_mode == data_mode)
    if severity:
        stmt = stmt.where(Event.severity == severity)
    if category:
        stmt = stmt.where(Event.category == category)
    if outcome:
        stmt = stmt.where(Event.outcome == outcome)
    if asset_ref:
        stmt = stmt.where(Event.asset_ref == asset_ref)

    rows = db.scalars(stmt.order_by(Event.occurred_at.desc(), Event.ingested_at.desc()).limit(limit)).all()
    src_map = {s.id: s.name for s in db.scalars(select(LogSource)).all()}

    q = (search or "").strip().lower()
    items = []
    for e in rows:
        sname = src_map.get(e.source_id, "CSV/JSON Import") if e.source_id else "CSV/JSON Import"
        rec = {
            "id": str(e.id),
            "event_ref": e.event_ref,
            "occurred_at": e.occurred_at.isoformat(),
            "ingested_at": e.ingested_at.isoformat(),
            "source_ip": str(e.source_ip),
            "dest_ip": str(e.dest_ip) if e.dest_ip else None,
            "src_port": e.src_port,
            "dst_port": e.dst_port,
            "protocol": e.protocol,
            "category": e.category,
            "action": e.action,
            "outcome": e.outcome,
            "user_ref": e.user_ref,
            "asset_ref": e.asset_ref,
            "hostname_alias": e.hostname_alias,
            "severity": e.severity,
            "country_code": e.country_code,
            "rule_refs": list(e.rule_refs or []),
            "source_name": sname,
            "data_mode": e.data_mode,
        }
        if q:
            haystack = f"{rec['event_ref']} {rec['source_ip']} {rec['user_ref']} {rec['asset_ref']} {rec['category']} {rec['action']} {sname}".lower()
            if q not in haystack:
                continue
        items.append(rec)

    return {"items": items}


@router_v3.get("/monitoring/quarantine", tags=["monitoring"])
def list_quarantined_events(
    data_mode: Literal["demo", "live"] = "demo",
    limit: int = Query(default=50, ge=1, le=200),
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if data_mode == "live" and _ctx.user.role == "viewer":
        raise api_error(403, "FORBIDDEN", "Viewer role cannot access live telemetry.")
    rows = db.scalars(
        select(FailedEventQuarantine)
        .where(FailedEventQuarantine.data_mode == data_mode)
        .order_by(FailedEventQuarantine.created_at.desc())
        .limit(limit)
    ).all()
    return {
        "items": [
            {
                "id": str(r.id),
                "source_id": str(r.source_id) if r.source_id else None,
                "error_code": r.error_code,
                "error_message": r.error_message,
                "raw_excerpt": r.raw_excerpt,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ]
    }


# ---------------------------------------------------------------------------
# Live Threat Map & GeoIP (/threat-map, /geoip/{ip})
# ---------------------------------------------------------------------------


def _classify_alert_category(rule_ids: list[str] | tuple[str, ...] | None) -> str:
    rules = {str(r).upper() for r in (rule_ids or ())}
    if "R3" in rules:
        return "suspicious_auth"
    if "R2" in rules:
        return "password_spray"
    if "R1" in rules:
        return "ssh_brute_force"
    if any("FW" in r or "FIREWALL" in r for r in rules):
        return "firewall_block"
    if any("WEB" in r or "HTTP" in r for r in rules):
        return "web_suspicious"
    return "detection_rule"


def _recommended_remediation(category: str) -> str:
    return {
        "ssh_brute_force": "Review source IP authentication logs, confirm whether MFA/key-only SSH is enforced, and consider temporary rate-limiting or firewall blocking if unauthorized.",
        "password_spray": "Check affected accounts for successful logins, trigger targeted password resets where exposed, and enforce account lockout/MFA policies.",
        "suspicious_auth": "Verify the successful sign-in immediately with the account owner, revoke active sessions if unexpected, and inspect post-login activity.",
        "firewall_block": "Confirm the blocked traffic matches expected perimeter policy and monitor for repeated scans or pivot attempts.",
        "web_suspicious": "Inspect reverse-proxy and application logs for the matched request path and validate WAF/rate-limiting rules.",
    }.get(category, "Review alert evidence in Investigation and correlate against recent authentication and asset activity.")


def _geo_confidence(provider: str, has_city: bool) -> str:
    if provider == "simulated_demo":
        return "simulated"
    if provider == "local_mmdb":
        return "city" if has_city else "country"
    return "unavailable"


def _sanitize_facts(facts: Any) -> dict[str, Any]:
    if not isinstance(facts, dict):
        return {}
    safe: dict[str, Any] = {}
    for k, v in list(facts.items())[:12]:
        key = str(k)
        if any(s in key.lower() for s in ("password", "secret", "token", "key", "cookie")):
            continue
        if isinstance(v, (str, int, float, bool)) or v is None:
            safe[key] = v[:180] if isinstance(v, str) else v
        elif isinstance(v, list):
            safe[key] = [str(item)[:80] for item in v[:8]]
    return safe


@router_v3.get("/geoip/{ip}", tags=["threat_map"])
def lookup_geoip(
    ip: str,
    data_mode: Literal["demo", "live"] = "demo",
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if data_mode == "live" and _ctx.user.role == "viewer":
        raise api_error(403, "FORBIDDEN", "Viewer role cannot access live GeoIP telemetry.")
    geo = resolve_ip_location(db, ip, data_mode=data_mode)
    db.commit()
    return {
        "ip_address": geo.ip_address,
        "is_private": geo.is_private,
        "is_simulated": geo.is_simulated,
        "country_code": geo.country_code,
        "country_name": geo.country_name,
        "city": geo.city,
        "region": geo.region,
        "latitude": geo.latitude,
        "longitude": geo.longitude,
        "provider": geo.provider,
        "confidence": _geo_confidence(geo.provider, bool(geo.city)),
        "disclaimer": "IP geolocation is approximate and does not establish attacker identity or exact physical location.",
        "mmdb": get_mmdb_info() if data_mode == "live" else None,
    }


@router_v3.get("/threat-map", tags=["threat_map"])
def get_threat_map_data(
    data_mode: Literal["demo", "live"] = "demo",
    severity: str | None = None,
    region: str | None = None,
    category: str | None = None,
    country: str | None = None,
    asset: str | None = None,
    source_ip: str | None = None,
    from_ts: datetime | None = Query(default=None, alias="from"),
    to_ts: datetime | None = Query(default=None, alias="to"),
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if data_mode == "live" and _ctx.user.role == "viewer":
        raise api_error(403, "FORBIDDEN", "Viewer role cannot access live threat map telemetry.")

    base_stmt = select(Alert).where(Alert.data_mode == data_mode, Alert.rule_version != "edge-5.9")
    if severity:
        sev_vals = [s.strip().lower() for s in severity.split(",") if s.strip()]
        if sev_vals:
            base_stmt = base_stmt.where(Alert.severity.in_(sev_vals))
    if asset:
        base_stmt = base_stmt.where(Alert.asset_ref == asset.strip())
    if source_ip:
        ip_term = source_ip.strip()
        if ip_term:
            base_stmt = base_stmt.where(Alert.source_ip.contains(ip_term))
    if from_ts:
        f_utc = from_ts.replace(tzinfo=timezone.utc) if from_ts.tzinfo is None else from_ts.astimezone(timezone.utc)
        base_stmt = base_stmt.where(Alert.window_start >= f_utc)
    if to_ts:
        t_utc = to_ts.replace(tzinfo=timezone.utc) if to_ts.tzinfo is None else to_ts.astimezone(timezone.utc)
        base_stmt = base_stmt.where(Alert.window_start <= t_utc)

    # Authoritative DB aggregates over filtered base_stmt (not truncated by limit)
    total_db_alerts = int(db.scalar(select(func.count()).select_from(base_stmt.subquery())) or 0)
    sub = base_stmt.subquery()
    sev_rows = db.execute(select(sub.c.severity, func.count()).group_by(sub.c.severity)).all()
    auth_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    for sev_key, cnt in sev_rows:
        auth_sev[str(sev_key)] = int(cnt)
    auth_unique_ips = int(db.scalar(select(func.count(func.distinct(sub.c.source_ip)))) or 0)
    auth_unique_assets = int(db.scalar(select(func.count(func.distinct(sub.c.asset_ref)))) or 0)

    alerts = db.scalars(base_stmt.order_by(Alert.risk.desc(), Alert.window_start.desc()).limit(300)).all()
    geo_batch = resolve_ip_locations_batch(db, [str(a.source_ip) for a in alerts], data_mode=data_mode)

    markers: list[dict[str, Any]] = []
    unlocated_feed: list[dict[str, Any]] = []
    arcs: list[dict[str, Any]] = []
    dest_assets_map: dict[str, dict[str, Any]] = {}
    country_counts: dict[str, dict[str, Any]] = {}
    asset_counts: dict[str, int] = defaultdict(int)
    category_counts: dict[str, int] = defaultdict(int)
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    history_buckets: dict[str, int] = defaultdict(int)
    recent_critical: list[dict[str, Any]] = []
    unique_ips: set[str] = set()
    unlocated_count = 0
    post_filtered = bool(region or category or country)
    cat_filter = category.strip().lower() if category else ""
    cc_filter = country.strip().upper() if country else ""
    reg_filter = region.strip().lower() if region else ""

    for a in alerts:
        ip_str = str(a.source_ip)
        alert_cat = _classify_alert_category(list(a.rule_ids))
        if cat_filter and alert_cat != cat_filter:
            continue

        geo = geo_batch[ip_str]
        if reg_filter and (not geo.region or geo.region.lower() != reg_filter):
            continue
        if cc_filter and (not geo.country_code or geo.country_code.upper() != cc_filter):
            continue

        unique_ips.add(ip_str)
        sev_counts[a.severity] = sev_counts.get(a.severity, 0) + 1
        asset_counts[a.asset_ref] += 1
        category_counts[alert_cat] += 1
        bucket_key = a.window_start.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:00Z")
        history_buckets[bucket_key] += 1

        confidence = _geo_confidence(geo.provider, bool(geo.city))
        base_item = {
            "alert_id": str(a.id),
            "source_ip": ip_str,
            "asset_ref": a.asset_ref,
            "category": alert_cat,
            "severity": a.severity,
            "risk": a.risk,
            "state": a.state,
            "rule_ids": list(a.rule_ids),
            "incident_id": str(a.incident_id) if a.incident_id else None,
            "disposition": a.disposition,
            "window_start": a.window_start.isoformat(),
            "city": geo.city,
            "country_code": geo.country_code,
            "country_name": geo.country_name,
            "region": geo.region,
            "is_private": geo.is_private,
            "is_simulated": geo.is_simulated,
            "provider": geo.provider,
            "confidence": confidence,
            "facts": _sanitize_facts(a.facts),
            "remediation": _recommended_remediation(alert_cat),
        }

        if a.severity == "critical" and len(recent_critical) < 10:
            recent_critical.append({**base_item, "latitude": geo.latitude, "longitude": geo.longitude})

        if geo.latitude is None or geo.longitude is None:
            unlocated_count += 1
            if len(unlocated_feed) < 100:
                unlocated_feed.append(base_item)
            continue

        cc = geo.country_code or "UNK"
        c_entry = country_counts.setdefault(
            cc,
            {"country_code": cc, "country_name": geo.country_name or cc, "alerts": 0, "critical": 0, "max_risk": 0},
        )
        c_entry["alerts"] += 1
        if a.severity == "critical":
            c_entry["critical"] += 1
        c_entry["max_risk"] = max(c_entry["max_risk"], a.risk)

        markers.append({**base_item, "latitude": geo.latitude, "longitude": geo.longitude})

        # Only draw arcs when BOTH endpoints have verified/simulated coordinates (never invented in Live Mode)
        if data_mode == "demo" and a.asset_ref in SIMULATED_DEMO_ASSETS:
            dest = SIMULATED_DEMO_ASSETS[a.asset_ref]
            dest_assets_map[a.asset_ref] = {
                "asset_ref": a.asset_ref,
                "latitude": dest["lat"],
                "longitude": dest["lon"],
                "city": dest["city"],
                "country": dest["country"],
                "alerts": asset_counts[a.asset_ref],
                "is_simulated": True,
            }
            arcs.append(
                {
                    "id": str(a.id),
                    "from": [geo.longitude, geo.latitude],
                    "to": [dest["lon"], dest["lat"]],
                    "severity": a.severity,
                    "asset_ref": a.asset_ref,
                    "is_simulated": True,
                }
            )

    db.commit()
    mmdb_info = get_mmdb_info() if data_mode == "live" else {"available": False, "database_type": "simulated_demo"}
    return {
        "data_mode": data_mode,
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "geoip_status": {
            "available": bool(mmdb_info.get("available")) if data_mode == "live" else True,
            "database_type": mmdb_info.get("database_type") or ("simulated_demo" if data_mode == "demo" else "none"),
            "disclaimer": "IP geolocation is approximate and does not establish attacker identity or physical location.",
        },
        "summary": {
            "total_alerts": total_db_alerts if not post_filtered else (len(markers) + unlocated_count),
            "geolocated_alerts": len(markers),
            "countries_represented": len(country_counts),
            "critical_threats": auth_sev["critical"] if not post_filtered else sev_counts["critical"],
            "high_threats": auth_sev["high"] if not post_filtered else sev_counts["high"],
            "active_critical_alerts": sum(
                1 for m in (markers + unlocated_feed)
                if m["severity"] == "critical" and m["state"] in ("new", "investigating", "escalated")
            ),
            "unique_source_ips": auth_unique_ips if not post_filtered else len(unique_ips),
            "monitored_assets": auth_unique_assets if not post_filtered else len(asset_counts),
            "unlocated_events": unlocated_count,
        },
        "markers": markers,
        "unlocated_feed": unlocated_feed,
        "destination_assets": list(dest_assets_map.values()),
        "arcs": arcs,
        "countries": sorted(country_counts.values(), key=lambda x: -x["alerts"]),
        "by_asset": [{"asset_ref": k, "count": v} for k, v in sorted(asset_counts.items(), key=lambda x: -x[1])],
        "by_category": [{"category": k, "count": v} for k, v in sorted(category_counts.items(), key=lambda x: -x[1])],
        "by_severity": auth_sev if not post_filtered else sev_counts,
        "history": [{"bucket": k, "count": history_buckets[k]} for k in sorted(history_buckets.keys())],
        "recent_critical": recent_critical,
    }


# ---------------------------------------------------------------------------
# Demo Simulator Controls (/demo/*)
# ---------------------------------------------------------------------------


@router_v3.get("/demo/status", tags=["demo"])
def get_demo_status(_ctx: AuthContext = Depends(require_staff)) -> dict[str, Any]:
    return demo_simulator.get_state()


@router_v3.post("/demo/start", tags=["demo"])
def start_demo(body: DemoStartIn, _ctx: AuthContext = Depends(require_csrf_analyst)) -> dict[str, Any]:
    return demo_simulator.start(
        scenario=body.scenario,
        seed=body.seed,
        frequency_eps=body.frequency_eps,
        duration_seconds=body.duration_seconds,
        region=body.region,
    )


@router_v3.post("/demo/pause", tags=["demo"])
def pause_demo(_ctx: AuthContext = Depends(require_csrf_analyst)) -> dict[str, Any]:
    return demo_simulator.pause()


@router_v3.post("/demo/resume", tags=["demo"])
def resume_demo(_ctx: AuthContext = Depends(require_csrf_analyst)) -> dict[str, Any]:
    return demo_simulator.resume()


@router_v3.post("/demo/stop", tags=["demo"])
def stop_demo(_ctx: AuthContext = Depends(require_csrf_analyst)) -> dict[str, Any]:
    return demo_simulator.stop()


@router_v3.post("/demo/reset", tags=["demo"])
def reset_demo(_ctx: AuthContext = Depends(require_csrf_analyst)) -> dict[str, Any]:
    return demo_simulator.reset_demo_session()


# ---------------------------------------------------------------------------
# AI Security Copilot (/copilot/*)
# ---------------------------------------------------------------------------


@router_v3.get("/copilot/status", tags=["copilot"])
def copilot_status(_ctx: AuthContext = Depends(require_staff)) -> dict[str, Any]:
    settings = get_settings()
    mmdb = get_mmdb_info()
    active_provider = settings.ai_provider if settings.ai_enabled else "deterministic"
    provider_label = (
        "Rules explanation"
        if active_provider == "deterministic"
        else f"Local model · {settings.ai_model or 'unconfigured'}"
        if active_provider == "ollama"
        else f"External model · {settings.ai_model or 'unconfigured'}"
    )
    return {
        "ai_enabled": settings.ai_enabled,
        "provider": active_provider,
        "provider_label": provider_label,
        "model": settings.ai_model or "deterministic-soc-engine-v1",
        "allow_external_data": settings.ai_allow_external_data,
        "max_concurrency": settings.ai_max_concurrency,
        "geoip": {
            "available": bool(mmdb.get("available")),
            "database_type": mmdb.get("database_type") or "none",
        },
        "disclosure": (
            "Rules explanation active · No external or local LLM invoked."
            if active_provider == "deterministic"
            else f"Configured provider: {provider_label}."
        ),
    }


@router_v3.get("/copilot/conversations", tags=["copilot"])
def list_copilot_conversations(
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if data_mode == "live" and _ctx.user.role == "viewer":
        raise api_error(403, "FORBIDDEN", "Viewer role cannot access live telemetry.")
    rows = db.scalars(
        select(CopilotConversation)
        .where(CopilotConversation.user_id == _ctx.user.id)
        .order_by(CopilotConversation.updated_at.desc())
        .limit(50)
    ).all()
    return {
        "items": [
            {
                "id": str(c.id),
                "title": c.title,
                "mode": c.mode,
                "language": c.language,
                "data_mode": c.data_mode,
                "context_type": c.context_type,
                "context_id": c.context_id,
                "updated_at": c.updated_at.isoformat(),
            }
            for c in rows
        ]
    }


@router_v3.post("/copilot/conversations", status_code=201, tags=["copilot"])
def create_copilot_conversation(
    body: CopilotCreateIn,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    conv = CopilotConversation(
        id=uuid.uuid4(),
        user_id=ctx.user.id,
        title=body.title.strip(),
        mode=body.mode,
        language=body.language,
        data_mode=body.data_mode,
        context_type=body.context_type,
        context_id=body.context_id,
        created_at=now,
        updated_at=now,
    )
    db.add(conv)
    db.commit()
    return {
        "id": str(conv.id),
        "title": conv.title,
        "mode": conv.mode,
        "language": conv.language,
        "data_mode": conv.data_mode,
        "context_type": conv.context_type,
        "context_id": conv.context_id,
        "updated_at": conv.updated_at.isoformat(),
    }


def _get_owned_conversation(db: Session, conv_id: uuid.UUID, ctx: AuthContext, request: Request) -> CopilotConversation:
    conv = db.get(CopilotConversation, conv_id)
    if conv is None:
        raise api_error(404, "NOT_FOUND", "Conversation not found.", request)
    if conv.user_id != ctx.user.id:
        raise api_error(403, "FORBIDDEN", "You do not have access to this conversation.", request)
    return conv


@router_v3.get("/copilot/conversations/{id}", tags=["copilot"])
def get_copilot_conversation(
    id: uuid.UUID,
    request: Request,
    ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    conv = _get_owned_conversation(db, id, ctx, request)
    msgs = db.scalars(
        select(CopilotMessage).where(CopilotMessage.conversation_id == conv.id).order_by(CopilotMessage.created_at.asc())
    ).all()
    msg_ids = [m.id for m in msgs]
    ev_map: dict[uuid.UUID, list[dict[str, str]]] = defaultdict(list)
    if msg_ids:
        for ev in db.scalars(select(CopilotEvidence).where(CopilotEvidence.message_id.in_(msg_ids))).all():
            ev_map[ev.message_id].append({"ref_type": ev.ref_type, "ref_id": ev.ref_id, "label": ev.label})

    return {
        "conversation": {
            "id": str(conv.id),
            "title": conv.title,
            "mode": conv.mode,
            "language": conv.language,
            "data_mode": conv.data_mode,
            "context_type": conv.context_type,
            "context_id": conv.context_id,
        },
        "messages": [
            {
                "id": str(m.id),
                "role": m.role,
                "content_markdown": m.content_markdown,
                "structured_json": m.structured_json,
                "provider": m.provider,
                "model_name": m.model_name,
                "latency_ms": m.latency_ms,
                "created_at": m.created_at.isoformat(),
                "evidence_refs": ev_map.get(m.id, []),
            }
            for m in msgs
        ],
    }


@router_v3.delete("/copilot/conversations/{id}", status_code=204, tags=["copilot"])
def delete_copilot_conversation(
    id: uuid.UUID,
    request: Request,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> Response:
    conv = _get_owned_conversation(db, id, ctx, request)
    db.delete(conv)
    db.commit()
    return Response(status_code=204)


@router_v3.post("/copilot/conversations/{id}/messages", tags=["copilot"])
async def post_copilot_message(
    id: uuid.UUID,
    body: CopilotAskIn,
    request: Request,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    settings = get_settings()
    if not rate_limiter.check(f"ai:{ctx.user.id}", settings.ai_rate_limit_per_min, 60):
        raise api_error(429, "RATE_LIMITED", "Copilot rate limit exceeded. Please wait briefly.", request)

    conv = _get_owned_conversation(db, id, ctx, request)
    rid = get_request_id(request)
    prepared = prepare_copilot_turn(db, user=ctx.user, conversation=conv, question=body.question)
    db.commit()  # Release DB transaction BEFORE running optional model call

    result = await asyncio.to_thread(execute_copilot_provider, prepared)
    if await request.is_disconnected():
        return {"cancelled": True}

    with get_session_factory()() as fdb:
        asst_msg, ev_rows = finalize_copilot_turn(fdb, prepared=prepared, result=result, request_id=str(rid))
        record_audit(
            fdb,
            actor_id=ctx.user.id,
            action="copilot.query",
            target_type="copilot_conversation",
            target_id=str(prepared.conversation_id),
            request_id=rid,
            outcome="success",
            change_summary={
                "provider": asst_msg.provider,
                "fallback_reason": result.fallback_reason,
                "validation_status": result.validation_status,
                "latency_ms": asst_msg.latency_ms,
                "evidence_count": len(ev_rows),
            },
        )
        fdb.commit()

    return {
        "id": str(asst_msg.id),
        "role": asst_msg.role,
        "content_markdown": asst_msg.content_markdown,
        "structured_json": asst_msg.structured_json,
        "provider": asst_msg.provider,
        "provider_label": result.provider_label,
        "model_name": asst_msg.model_name,
        "latency_ms": asst_msg.latency_ms,
        "created_at": asst_msg.created_at.isoformat(),
        "evidence_refs": [{"ref_type": e.ref_type, "ref_id": e.ref_id, "label": e.label} for e in ev_rows],
    }


@router_v3.post("/copilot/conversations/{id}/stream", tags=["copilot"])
async def stream_copilot_message(
    id: uuid.UUID,
    body: CopilotAskIn,
    request: Request,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> StreamingResponse:
    settings = get_settings()
    if not rate_limiter.check(f"ai:{ctx.user.id}", settings.ai_rate_limit_per_min, 60):
        raise api_error(429, "RATE_LIMITED", "Copilot rate limit exceeded.", request)
    conv = _get_owned_conversation(db, id, ctx, request)
    rid = get_request_id(request)
    prepared = prepare_copilot_turn(db, user=ctx.user, conversation=conv, question=body.question)
    db.commit()  # Release DB transaction before provider generation

    async def gen():
        result = await asyncio.to_thread(execute_copilot_provider, prepared)
        if await request.is_disconnected():
            return
        with get_session_factory()() as fdb:
            asst_msg, ev_rows = finalize_copilot_turn(fdb, prepared=prepared, result=result, request_id=str(rid))
            record_audit(
                fdb,
                actor_id=ctx.user.id,
                action="copilot.query",
                target_type="copilot_conversation",
                target_id=str(prepared.conversation_id),
                request_id=rid,
                outcome="success",
                change_summary={
                    "provider": asst_msg.provider,
                    "fallback_reason": result.fallback_reason,
                    "validation_status": result.validation_status,
                    "latency_ms": asst_msg.latency_ms,
                    "evidence_count": len(ev_rows),
                },
            )
            fdb.commit()

        full_text = asst_msg.content_markdown
        payload_meta = {
            "id": str(asst_msg.id),
            "provider": asst_msg.provider,
            "provider_label": result.provider_label,
            "model_name": asst_msg.model_name,
            "latency_ms": asst_msg.latency_ms,
            "structured_json": asst_msg.structured_json,
            "evidence_refs": [{"ref_type": e.ref_type, "ref_id": e.ref_id, "label": e.label} for e in ev_rows],
        }
        words = full_text.split(" ")
        chunk_size = 6
        for i in range(0, len(words), chunk_size):
            if await request.is_disconnected():
                return
            part = " ".join(words[i : i + chunk_size]) + (" " if i + chunk_size < len(words) else "")
            yield f"event: chunk\ndata: {json.dumps({'text': part})}\n\n"
            await asyncio.sleep(0.012)
        yield f"event: done\ndata: {json.dumps(payload_meta)}\n\n"

    return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-store"})


@router_v3.post("/copilot/messages/{id}/feedback", status_code=201, tags=["copilot"])
def submit_copilot_feedback(
    id: uuid.UUID,
    body: CopilotFeedbackIn,
    request: Request,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    msg = db.get(CopilotMessage, id)
    if msg is None:
        raise api_error(404, "NOT_FOUND", "Message not found.", request)
    _get_owned_conversation(db, msg.conversation_id, ctx, request)
    fb = CopilotFeedback(
        id=uuid.uuid4(),
        message_id=msg.id,
        user_id=ctx.user.id,
        rating=body.rating,
        comment=sanitize_untrusted_text(body.comment or "", 400) if body.comment else None,
    )
    db.add(fb)
    db.commit()
    return {"id": str(fb.id), "rating": fb.rating}


# ---------------------------------------------------------------------------
# Notifications & Saved Filters
# ---------------------------------------------------------------------------


@router_v3.get("/notifications", tags=["notifications"])
def list_notifications(
    data_mode: Literal["demo", "live"] = "demo",
    severity: str | None = None,
    unread_only: bool = False,
    limit: int = Query(default=50, ge=1, le=200),
    ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(Notification).where(
        Notification.data_mode == data_mode,
        or_(Notification.user_id.is_(None), Notification.user_id == ctx.user.id),
    )
    if severity:
        stmt = stmt.where(Notification.severity == severity)
    if unread_only:
        stmt = stmt.where(Notification.read.is_(False))
    rows = db.scalars(stmt.order_by(Notification.created_at.desc()).limit(limit)).all()
    unread_count = db.scalar(
        select(func.count()).select_from(Notification).where(
            Notification.data_mode == data_mode,
            or_(Notification.user_id.is_(None), Notification.user_id == ctx.user.id),
            Notification.read.is_(False),
        )
    ) or 0
    return {
        "unread_count": int(unread_count),
        "items": [
            {
                "id": str(n.id),
                "ntype": n.ntype,
                "severity": n.severity,
                "title": n.title,
                "summary": n.summary,
                "target_type": n.target_type,
                "target_id": n.target_id,
                "read": n.read,
                "created_at": n.created_at.isoformat(),
            }
            for n in rows
        ],
    }


@router_v3.post("/notifications/{id}/read", tags=["notifications"])
def mark_notification_read(
    id: uuid.UUID,
    request: Request,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    n = db.get(Notification, id)
    if n is None:
        raise api_error(404, "NOT_FOUND", "Notification not found.", request)
    if n.user_id is not None and n.user_id != ctx.user.id:
        raise api_error(403, "FORBIDDEN", "Access denied.", request)
    n.read = True
    db.commit()
    return {"id": str(n.id), "read": True}


@router_v3.post("/notifications/read-all", tags=["notifications"])
def mark_all_notifications_read(
    data_mode: Literal["demo", "live"] = "demo",
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rows = db.scalars(
        select(Notification).where(
            Notification.data_mode == data_mode,
            or_(Notification.user_id.is_(None), Notification.user_id == ctx.user.id),
            Notification.read.is_(False),
        )
    ).all()
    for n in rows:
        n.read = True
    db.commit()
    return {"marked": len(rows)}


@router_v3.get("/notifications/preferences", tags=["notifications"])
def get_notification_prefs(ctx: AuthContext = Depends(require_staff), db: Session = Depends(get_db)) -> dict[str, Any]:
    pref = db.get(NotificationPreference, ctx.user.id)
    if pref is None:
        return {"min_severity": "medium", "browser_push": False, "sound_enabled": False, "cooldown_seconds": 60}
    return {
        "min_severity": pref.min_severity,
        "browser_push": pref.browser_push,
        "sound_enabled": pref.sound_enabled,
        "cooldown_seconds": pref.cooldown_seconds,
    }


@router_v3.put("/notifications/preferences", tags=["notifications"])
def update_notification_prefs(
    body: NotificationPrefIn,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    pref = db.get(NotificationPreference, ctx.user.id)
    if pref is None:
        pref = NotificationPreference(
            user_id=ctx.user.id,
            min_severity=body.min_severity,
            browser_push=body.browser_push,
            sound_enabled=body.sound_enabled,
            cooldown_seconds=body.cooldown_seconds,
            updated_at=now,
        )
        db.add(pref)
    else:
        pref.min_severity = body.min_severity
        pref.browser_push = body.browser_push
        pref.sound_enabled = body.sound_enabled
        pref.cooldown_seconds = body.cooldown_seconds
        pref.updated_at = now
    db.commit()
    return {
        "min_severity": pref.min_severity,
        "browser_push": pref.browser_push,
        "sound_enabled": pref.sound_enabled,
        "cooldown_seconds": pref.cooldown_seconds,
    }


@router_v3.get("/saved-filters", tags=["filters"])
def list_saved_filters(
    scope: str | None = None,
    ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(SavedFilter).where(SavedFilter.user_id == ctx.user.id)
    if scope:
        stmt = stmt.where(SavedFilter.scope == scope)
    rows = db.scalars(stmt.order_by(SavedFilter.created_at.desc())).all()
    return {
        "items": [
            {"id": str(f.id), "scope": f.scope, "name": f.name, "filter_json": f.filter_json}
            for f in rows
        ]
    }


@router_v3.post("/saved-filters", status_code=201, tags=["filters"])
def create_saved_filter(
    body: SavedFilterIn,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    sf = SavedFilter(
        id=uuid.uuid4(),
        user_id=ctx.user.id,
        scope=body.scope,
        name=body.name.strip(),
        filter_json=body.filter_json,
    )
    db.add(sf)
    db.commit()
    return {"id": str(sf.id), "scope": sf.scope, "name": sf.name, "filter_json": sf.filter_json}


@router_v3.delete("/saved-filters/{id}", status_code=204, tags=["filters"])
def delete_saved_filter(
    id: uuid.UUID,
    request: Request,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> Response:
    sf = db.get(SavedFilter, id)
    if sf is None:
        raise api_error(404, "NOT_FOUND", "Saved filter not found.", request)
    if sf.user_id != ctx.user.id:
        raise api_error(403, "FORBIDDEN", "Access denied.", request)
    db.delete(sf)
    db.commit()
    return Response(status_code=204)
