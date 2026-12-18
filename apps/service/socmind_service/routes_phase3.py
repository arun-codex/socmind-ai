"""Phase 3 FastAPI router: Sources, Ingestion, SSE Streaming, Threat Map, Demo Simulator, Copilot, Notifications."""

from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
import time
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, Header, Query, Request, Response
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import and_, delete, func, or_, select
from sqlalchemy.orm import Session

from socmind_service.adapters import AdapterValidationError, normalize_record
from socmind_service.audit import record_audit
from socmind_service.config import get_settings
from socmind_service.copilot import run_copilot_turn, sanitize_untrusted_text
from socmind_service.db import get_db
from socmind_service.geoip import SIMULATED_DEMO_ASSETS, resolve_ip_location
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
    SourceHealth,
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

    accepted_events: list[Event] = []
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

        # Duplicate prevention per source (intra-batch + persisted)
        if norm.event_ref in seen_in_batch:
            duplicates += 1
            continue
        exists = db.scalar(
            select(Event.id).where(Event.source_id == src.id, Event.event_ref == norm.event_ref)
        )
        if exists is not None:
            duplicates += 1
            continue
        seen_in_batch.add(norm.event_ref)

        geo = resolve_ip_location(db, norm.source_ip, data_mode=src.data_mode)
        ev = Event(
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
            country_code=geo.country_code,
            rule_refs=[],
            metadata_json=norm.metadata_json,
            data_mode=src.data_mode,
            processing_status="queued",
        )
        db.add(ev)
        accepted_events.append(ev)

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


@router_v3.get("/stream/events", tags=["monitoring"])
async def stream_events(
    request: Request,
    data_mode: Literal["demo", "live"] = "demo",
    since: datetime | None = None,
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> StreamingResponse:
    # Replay missed events if 'since' or 'Last-Event-ID' cursor was supplied
    replay_items: list[dict[str, Any]] = []
    last_id = request.headers.get("last-event-id")
    cutoff = since
    if not cutoff and last_id:
        try:
            ref_ev = db.get(Event, uuid.UUID(last_id))
            if ref_ev is not None:
                cutoff = ref_ev.ingested_at
        except ValueError:
            pass
    if cutoff:
        missed = db.scalars(
            select(Event)
            .where(Event.data_mode == data_mode, Event.ingested_at > cutoff.astimezone(timezone.utc))
            .order_by(Event.ingested_at.asc())
            .limit(100)
        ).all()
        for ev in missed:
            replay_items.append(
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
                }
            )

    q = sse_broker.subscribe_events()

    async def event_gen():
        try:
            for item in replay_items:
                yield f"id: {item['id']}\nevent: security_event\ndata: {json.dumps(item)}\n\n"
            yield f"event: connected\ndata: {json.dumps({'data_mode': data_mode})}\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    raw = await asyncio.wait_for(q.get(), timeout=15.0)
                    parsed = json.loads(raw)
                    if parsed.get("data_mode") == data_mode:
                        yield f"id: {parsed['id']}\nevent: security_event\ndata: {raw}\n\n"
                except asyncio.TimeoutError:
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
    _ctx: AuthContext = Depends(require_staff),
) -> StreamingResponse:
    q = sse_broker.subscribe_alerts()

    async def alert_gen():
        try:
            yield f"event: connected\ndata: {json.dumps({'data_mode': data_mode})}\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    raw = await asyncio.wait_for(q.get(), timeout=15.0)
                    parsed = json.loads(raw)
                    if parsed.get("data_mode") == data_mode:
                        yield f"id: {parsed['id']}\nevent: security_alert\ndata: {raw}\n\n"
                except asyncio.TimeoutError:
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
    now = datetime.now(timezone.utc)
    start_dt = from_ts.astimezone(timezone.utc) if from_ts else _range_cutoff(range_key, now)
    end_dt = to_ts.astimezone(timezone.utc) if to_ts else now

    # Global recent event metrics (for EPS, 1m, 1h, today)
    last_10s = now - timedelta(seconds=10)
    last_1m = now - timedelta(minutes=1)
    last_1h = now - timedelta(hours=1)
    day_start = now.replace(hour=0, minute=0, second=0, microsecond=0)

    ev_10s = db.scalar(select(func.count()).select_from(Event).where(Event.data_mode == data_mode, Event.ingested_at >= last_10s)) or 0
    ev_1m = db.scalar(select(func.count()).select_from(Event).where(Event.data_mode == data_mode, Event.ingested_at >= last_1m)) or 0
    ev_1h = db.scalar(select(func.count()).select_from(Event).where(Event.data_mode == data_mode, Event.ingested_at >= last_1h)) or 0
    ev_today = db.scalar(select(func.count()).select_from(Event).where(Event.data_mode == data_mode, Event.ingested_at >= day_start)) or 0

    alerts_all = db.scalars(select(Alert).where(Alert.data_mode == data_mode)).all()
    active_alerts = [a for a in alerts_all if a.state in ("new", "investigating", "escalated")]
    critical_alerts = [a for a in active_alerts if a.severity == "critical"]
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

    # Events in selected range (bounded to 5000 for chart aggregation)
    range_events = db.scalars(
        select(Event)
        .where(Event.data_mode == data_mode, Event.occurred_at >= start_dt, Event.occurred_at <= end_dt)
        .order_by(Event.occurred_at.asc())
        .limit(5000)
    ).all()

    timeline_map: dict[str, dict[str, Any]] = {}
    by_category: dict[str, int] = defaultdict(int)
    by_asset: dict[str, dict[str, Any]] = {}
    by_source: dict[str, int] = defaultdict(int)
    src_name_map = {s.id: s.name for s in sources}

    for ev in range_events:
        bucket = ev.occurred_at.astimezone(timezone.utc).replace(second=0, microsecond=0).isoformat()
        b = timeline_map.setdefault(bucket, {"timestamp": bucket, "failure": 0, "success": 0, "total": 0})
        b[ev.outcome] += 1
        b["total"] += 1
        by_category[ev.category] += 1
        sname = src_name_map.get(ev.source_id, "CSV/JSON Import") if ev.source_id else "CSV/JSON Import"
        by_source[sname] += 1
        a_entry = by_asset.setdefault(ev.asset_ref, {"asset_ref": ev.asset_ref, "total": 0, "failures": 0})
        a_entry["total"] += 1
        if ev.outcome == "failure":
            a_entry["failures"] += 1

    sev_dist = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    rule_counts = {"R1": 0, "R2": 0, "R3": 0}
    for a in alerts_all:
        sev_dist[a.severity] = sev_dist.get(a.severity, 0) + 1
        for r in a.rule_ids:
            if r in rule_counts:
                rule_counts[r] += 1

    return {
        "data_mode": data_mode,
        "range": range_key,
        "kpis": {
            "events_per_second": round(ev_10s / 10.0, 2),
            "events_last_1m": int(ev_1m),
            "events_last_1h": int(ev_1h),
            "events_today": int(ev_today),
            "active_alerts": len(active_alerts),
            "critical_alerts": len(critical_alerts),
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


@router_v3.get("/geoip/{ip}", tags=["threat_map"])
def lookup_geoip(
    ip: str,
    data_mode: Literal["demo", "live"] = "demo",
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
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
    }


@router_v3.get("/threat-map", tags=["threat_map"])
def get_threat_map_data(
    data_mode: Literal["demo", "live"] = "demo",
    severity: str | None = None,
    region: str | None = None,
    from_ts: datetime | None = Query(default=None, alias="from"),
    to_ts: datetime | None = Query(default=None, alias="to"),
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(Alert).where(Alert.data_mode == data_mode)
    if severity:
        stmt = stmt.where(Alert.severity == severity)
    if from_ts:
        stmt = stmt.where(Alert.window_start >= from_ts.astimezone(timezone.utc))
    if to_ts:
        stmt = stmt.where(Alert.window_start <= to_ts.astimezone(timezone.utc))

    alerts = db.scalars(stmt.order_by(Alert.risk.desc(), Alert.window_start.desc()).limit(300)).all()

    markers: list[dict[str, Any]] = []
    arcs: list[dict[str, Any]] = []
    country_counts: dict[str, dict[str, Any]] = {}
    asset_counts: dict[str, int] = defaultdict(int)
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
    unique_ips: set[str] = set()
    unlocated_count = 0

    for a in alerts:
        ip_str = str(a.source_ip)
        unique_ips.add(ip_str)
        sev_counts[a.severity] = sev_counts.get(a.severity, 0) + 1
        asset_counts[a.asset_ref] += 1

        geo = resolve_ip_location(db, ip_str, data_mode=data_mode)
        if region and geo.region and geo.region.lower() != region.lower():
            continue
        if region and not geo.region:
            continue

        if geo.latitude is None or geo.longitude is None:
            unlocated_count += 1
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

        marker = {
            "alert_id": str(a.id),
            "source_ip": ip_str,
            "asset_ref": a.asset_ref,
            "severity": a.severity,
            "risk": a.risk,
            "state": a.state,
            "rule_ids": list(a.rule_ids),
            "window_start": a.window_start.isoformat(),
            "latitude": geo.latitude,
            "longitude": geo.longitude,
            "city": geo.city,
            "country_code": geo.country_code,
            "country_name": geo.country_name,
            "region": geo.region,
            "is_simulated": geo.is_simulated,
            "provider": geo.provider,
        }
        markers.append(marker)

        # Only draw connection arcs when BOTH endpoints have valid coordinates (Demo Mode only unless asset coords configured)
        if data_mode == "demo" and a.asset_ref in SIMULATED_DEMO_ASSETS:
            dest = SIMULATED_DEMO_ASSETS[a.asset_ref]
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
    return {
        "data_mode": data_mode,
        "summary": {
            "geolocated_alerts": len(markers),
            "countries_represented": len(country_counts),
            "active_critical_alerts": sum(1 for m in markers if m["severity"] == "critical" and m["state"] in ("new", "investigating", "escalated")),
            "unique_source_ips": len(unique_ips),
            "unlocated_events": unlocated_count,
        },
        "markers": markers,
        "arcs": arcs,
        "countries": sorted(country_counts.values(), key=lambda x: -x["alerts"]),
        "by_asset": [{"asset_ref": k, "count": v} for k, v in sorted(asset_counts.items(), key=lambda x: -x[1])],
        "by_severity": sev_counts,
    }


# ---------------------------------------------------------------------------
# Demo Simulator Controls (/demo/*)
# ---------------------------------------------------------------------------


@router_v3.get("/demo/status", tags=["demo"])
def get_demo_status(_ctx: AuthContext = Depends(require_staff)) -> dict[str, Any]:
    return demo_simulator.get_state()


@router_v3.post("/demo/start", tags=["demo"])
def start_demo(body: DemoStartIn, _ctx: AuthContext = Depends(require_csrf)) -> dict[str, Any]:
    return demo_simulator.start(
        scenario=body.scenario,
        seed=body.seed,
        frequency_eps=body.frequency_eps,
        duration_seconds=body.duration_seconds,
        region=body.region,
    )


@router_v3.post("/demo/pause", tags=["demo"])
def pause_demo(_ctx: AuthContext = Depends(require_csrf)) -> dict[str, Any]:
    return demo_simulator.pause()


@router_v3.post("/demo/resume", tags=["demo"])
def resume_demo(_ctx: AuthContext = Depends(require_csrf)) -> dict[str, Any]:
    return demo_simulator.resume()


@router_v3.post("/demo/stop", tags=["demo"])
def stop_demo(_ctx: AuthContext = Depends(require_csrf)) -> dict[str, Any]:
    return demo_simulator.stop()


@router_v3.post("/demo/reset", tags=["demo"])
def reset_demo(_ctx: AuthContext = Depends(require_csrf)) -> dict[str, Any]:
    return demo_simulator.reset_demo_session()


# ---------------------------------------------------------------------------
# AI Security Copilot (/copilot/*)
# ---------------------------------------------------------------------------


@router_v3.get("/copilot/status", tags=["copilot"])
def copilot_status(_ctx: AuthContext = Depends(require_staff)) -> dict[str, Any]:
    settings = get_settings()
    return {
        "ai_enabled": settings.ai_enabled,
        "provider": settings.ai_provider if settings.ai_enabled else "deterministic",
        "model": settings.ai_model or "deterministic-soc-engine-v1",
        "allow_external_data": settings.ai_allow_external_data,
        "disclosure": (
            "Deterministic rules-based analysis active (no external LLM calls)."
            if not settings.ai_enabled or settings.ai_provider == "deterministic"
            else f"Configured provider: {settings.ai_provider} ({settings.ai_model or 'default'})."
        ),
    }


@router_v3.get("/copilot/conversations", tags=["copilot"])
def list_copilot_conversations(
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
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
def post_copilot_message(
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
    asst_msg, ev_rows = run_copilot_turn(db, user=ctx.user, conversation=conv, question=body.question)
    record_audit(
        db,
        actor_id=ctx.user.id,
        action="copilot.query",
        target_type="copilot_conversation",
        target_id=str(conv.id),
        request_id=rid,
        outcome="success",
        change_summary={"provider": asst_msg.provider, "latency_ms": asst_msg.latency_ms},
    )
    db.commit()
    return {
        "id": str(asst_msg.id),
        "role": asst_msg.role,
        "content_markdown": asst_msg.content_markdown,
        "structured_json": asst_msg.structured_json,
        "provider": asst_msg.provider,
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
    asst_msg, ev_rows = run_copilot_turn(db, user=ctx.user, conversation=conv, question=body.question)
    db.commit()

    full_text = asst_msg.content_markdown
    payload_meta = {
        "id": str(asst_msg.id),
        "provider": asst_msg.provider,
        "model_name": asst_msg.model_name,
        "latency_ms": asst_msg.latency_ms,
        "structured_json": asst_msg.structured_json,
        "evidence_refs": [{"ref_type": e.ref_type, "ref_id": e.ref_id, "label": e.label} for e in ev_rows],
    }

    async def gen():
        words = full_text.split(" ")
        chunk_size = 6
        for i in range(0, len(words), chunk_size):
            if await request.is_disconnected():
                break
            part = " ".join(words[i : i + chunk_size]) + (" " if i + chunk_size < len(words) else "")
            yield f"event: chunk\ndata: {json.dumps({'text': part})}\n\n"
            await asyncio.sleep(0.015)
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
