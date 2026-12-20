"""SOCMind AI 4.0 — Unified Live Infrastructure Monitoring API routes."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import secrets
import socket
import ssl
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Literal
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from socmind_service.audit import record_audit
from socmind_service.db import get_db
from socmind_service.models import (
    DockerContainerSnapshot,
    InfraAsset,
    InfraCollector,
    InfraIncident,
    InfraMetric,
    User,
    WebsiteCheck,
)
from socmind_service.realtime import sse_broker
from socmind_service.security import (
    AuthContext,
    get_request_id,
    require_admin,
    require_analyst,
    require_csrf,
    require_staff,
)

router_infra = APIRouter(prefix="/api/v1/infra", tags=["infrastructure"])

AssetType = Literal["website", "vm", "docker_host", "router", "endpoint", "github_repo"]
CollectorType = Literal["vm", "docker", "website_probe", "network", "endpoint", "github"]
DataMode = Literal["live", "demo"]

_MAX_FUTURE_SKEW = timedelta(hours=1)
_MAX_PAST_AGE = timedelta(days=7)
_STALE_COLLECTOR_AFTER = timedelta(minutes=5)


def _check_infra_mode(ctx: AuthContext, mode: DataMode | None) -> None:
    # Unfiltered reads can include live assets.
    if mode != "demo" and ctx.user.role == "viewer":
        raise HTTPException(
            status_code=403,
            detail={"code": "FORBIDDEN", "message": "Live infrastructure requires analyst access."},
        )


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _token_digest(token: str) -> bytes:
    return hashlib.sha256(token.encode("utf-8")).digest()


def _validate_timestamp(ts: datetime) -> datetime:
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    else:
        ts = ts.astimezone(timezone.utc)
    now = _utcnow()
    if ts > now + _MAX_FUTURE_SKEW:
        raise HTTPException(
            status_code=422,
            detail={"code": "INVALID_TIMESTAMP", "message": "Metric timestamp is too far in the future."},
        )
    if ts < now - _MAX_PAST_AGE:
        raise HTTPException(
            status_code=422,
            detail={"code": "STALE_TIMESTAMP", "message": "Metric timestamp exceeds 7-day ingestion window."},
        )
    return ts


def _is_safe_public_url(raw_url: str) -> tuple[bool, str]:
    parsed = urlparse(raw_url.strip())
    if parsed.scheme not in ("http", "https"):
        return False, "Only http:// and https:// URLs are allowed."
    host = parsed.hostname
    if not host:
        return False, "URL must include a hostname."
    if host.lower() in ("localhost", "localhost.localdomain"):
        return False, "Loopback hosts are blocked."
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        return False, f"DNS resolution failed: {exc}"
    if not infos:
        return False, "DNS resolution returned no addresses."
    for info in infos:
        ip_str = info[4][0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            return False, "Invalid resolved IP address."
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            return False, "Private, loopback, or reserved IP targets are blocked."
    return True, ""


def _inspect_tls_expiry(hostname: str, port: int = 443) -> tuple[datetime | None, int | None]:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=5.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                if not cert or "notAfter" not in cert:
                    return None, None
                expires = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days = int((expires - _utcnow()).total_seconds() // 86400)
                return expires, days
    except Exception:
        return None, None


def _require_collector(
    x_collector_token: str | None = Header(default=None, alias="X-Collector-Token"),
    db: Session = Depends(get_db),
) -> InfraCollector:
    if not x_collector_token or not x_collector_token.startswith("smc_"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "COLLECTOR_AUTH_REQUIRED", "message": "Valid X-Collector-Token header required."},
        )
    digest = _token_digest(x_collector_token)
    collector = db.scalar(
        select(InfraCollector).where(
            InfraCollector.token_hash == digest,
            InfraCollector.active.is_(True),
            InfraCollector.revoked_at.is_(None),
        )
    )
    if collector is None or not secrets.compare_digest(collector.token_hash, digest):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "COLLECTOR_INVALID", "message": "Collector token is invalid or revoked."},
        )
    return collector


def _open_or_keep_incident(
    db: Session,
    *,
    asset_id: uuid.UUID,
    incident_type: str,
    severity: str,
    title: str,
    summary: str,
    metadata: dict[str, Any] | None = None,
) -> InfraIncident:
    existing = db.scalar(
        select(InfraIncident).where(
            InfraIncident.asset_id == asset_id,
            InfraIncident.incident_type == incident_type,
            InfraIncident.status == "open",
        )
    )
    if existing is not None:
        existing.summary = summary
        existing.severity = severity
        if metadata:
            existing.metadata_json = metadata
        return existing
    inc = InfraIncident(
        asset_id=asset_id,
        incident_type=incident_type,
        severity=severity,
        title=title,
        summary=summary,
        status="open",
        opened_at=_utcnow(),
        metadata_json=metadata or {},
    )
    db.add(inc)
    return inc


def _resolve_open_incidents(db: Session, *, asset_id: uuid.UUID, incident_type: str) -> int:
    rows = db.scalars(
        select(InfraIncident).where(
            InfraIncident.asset_id == asset_id,
            InfraIncident.incident_type == incident_type,
            InfraIncident.status == "open",
        )
    ).all()
    now = _utcnow()
    for inc in rows:
        inc.status = "resolved"
        inc.resolved_at = now
    return len(rows)


def _asset_to_dict(a: InfraAsset) -> dict[str, Any]:
    return {
        "id": str(a.id),
        "name": a.name,
        "asset_type": a.asset_type,
        "target": a.target,
        "environment": a.environment,
        "data_mode": a.data_mode,
        "enabled": a.enabled,
        "check_interval_seconds": a.check_interval_seconds,
        "status": a.status,
        "last_seen_at": a.last_seen_at.isoformat() if a.last_seen_at else None,
        "metadata_json": a.metadata_json or {},
        "created_at": a.created_at.isoformat(),
        "updated_at": a.updated_at.isoformat(),
    }


def _collector_to_dict(c: InfraCollector) -> dict[str, Any]:
    now = _utcnow()
    is_stale = True
    if c.last_heartbeat_at:
        hb = c.last_heartbeat_at.replace(tzinfo=timezone.utc) if c.last_heartbeat_at.tzinfo is None else c.last_heartbeat_at
        is_stale = (now - hb) > _STALE_COLLECTOR_AFTER
    return {
        "id": str(c.id),
        "name": c.name,
        "collector_type": c.collector_type,
        "asset_id": str(c.asset_id) if c.asset_id else None,
        "token_prefix": c.token_prefix,
        "version": c.version,
        "active": c.active,
        "stale": is_stale if c.active else False,
        "last_heartbeat_at": c.last_heartbeat_at.isoformat() if c.last_heartbeat_at else None,
        "last_ip": c.last_ip,
        "capabilities_json": c.capabilities_json or {},
        "created_at": c.created_at.isoformat(),
        "revoked_at": c.revoked_at.isoformat() if c.revoked_at else None,
    }


# ---------------------------------------------------------------------------
# Pydantic request models
# ---------------------------------------------------------------------------


class AssetCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    asset_type: AssetType
    target: str = Field(min_length=1, max_length=300)
    environment: Literal["production", "staging", "personal", "demo"] = "production"
    data_mode: DataMode = "live"
    check_interval_seconds: int = Field(default=60, ge=15, le=3600)
    metadata_json: dict[str, Any] = Field(default_factory=dict)


class AssetUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    target: str | None = Field(default=None, min_length=1, max_length=300)
    environment: Literal["production", "staging", "personal", "demo"] | None = None
    enabled: bool | None = None
    check_interval_seconds: int | None = Field(default=None, ge=15, le=3600)
    metadata_json: dict[str, Any] | None = None


class CollectorCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    collector_type: CollectorType
    asset_id: uuid.UUID | None = None


class HeartbeatRequest(BaseModel):
    version: str = Field(default="1.0.0", max_length=32)
    capabilities: dict[str, Any] = Field(default_factory=dict)


class MetricPoint(BaseModel):
    asset_id: uuid.UUID
    metric_name: str = Field(min_length=1, max_length=64)
    metric_value: float
    unit: str = Field(default="", max_length=24)
    labels: dict[str, Any] = Field(default_factory=dict)
    recorded_at: datetime
    idempotency_key: str = Field(min_length=8, max_length=128)


class MetricBatchRequest(BaseModel):
    metrics: list[MetricPoint] = Field(min_length=1, max_length=200)


class DockerContainerItem(BaseModel):
    container_id: str = Field(min_length=4, max_length=80)
    container_name: str = Field(min_length=1, max_length=160)
    image: str = Field(default="", max_length=200)
    state: str = Field(min_length=1, max_length=32)
    health_status: str = Field(default="none", max_length=32)
    cpu_percent: float | None = Field(default=None, ge=0.0)
    memory_mb: float | None = Field(default=None, ge=0.0)
    memory_limit_mb: float | None = Field(default=None, ge=0.0)
    restart_count: int = Field(default=0, ge=0)
    uptime_seconds: int | None = Field(default=None, ge=0)
    idempotency_key: str = Field(min_length=8, max_length=128)


class DockerBatchRequest(BaseModel):
    asset_id: uuid.UUID
    recorded_at: datetime
    containers: list[DockerContainerItem] = Field(min_length=0, max_length=200)


class WebsiteCheckIngestRequest(BaseModel):
    asset_id: uuid.UUID
    checked_at: datetime
    url: str = Field(min_length=1, max_length=300)
    is_up: bool
    status_code: int | None = None
    response_time_ms: int | None = Field(default=None, ge=0)
    tls_expiry_at: datetime | None = None
    tls_days_remaining: int | None = None
    error_message: str | None = Field(default=None, max_length=300)
    idempotency_key: str = Field(min_length=8, max_length=128)


# ---------------------------------------------------------------------------
# Overview & Asset Registry
# ---------------------------------------------------------------------------


@router_infra.get("/overview")
def infra_overview(
    data_mode: DataMode = Query(default="live"),
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    _check_infra_mode(_ctx, data_mode)
    assets = db.scalars(select(InfraAsset).where(InfraAsset.data_mode == data_mode)).all()
    by_type: dict[str, int] = {}
    by_status: dict[str, int] = {"online": 0, "degraded": 0, "offline": 0, "unknown": 0}
    for a in assets:
        by_type[a.asset_type] = by_type.get(a.asset_type, 0) + 1
        by_status[a.status] = by_status.get(a.status, 0) + 1

    # Unscoped tokens belong to neither mode. Only count mode-specific collectors.
    collectors = db.scalars(
        select(InfraCollector)
        .join(InfraAsset, InfraAsset.id == InfraCollector.asset_id)
        .where(InfraCollector.active.is_(True), InfraAsset.data_mode == data_mode)
    ).all()
    now = _utcnow()
    active_hb = 0
    for c in collectors:
        if c.last_heartbeat_at:
            hb = c.last_heartbeat_at.replace(tzinfo=timezone.utc) if c.last_heartbeat_at.tzinfo is None else c.last_heartbeat_at
            if (now - hb) <= _STALE_COLLECTOR_AFTER:
                active_hb += 1

    open_incidents = db.scalar(
        select(func.count(InfraIncident.id))
        .join(InfraAsset, InfraAsset.id == InfraIncident.asset_id)
        .where(InfraAsset.data_mode == data_mode, InfraIncident.status == "open")
    ) or 0

    return {
        "data_mode": data_mode,
        "total_assets": len(assets),
        "by_type": by_type,
        "by_status": by_status,
        "collectors_total": len(collectors),
        "collectors_healthy": active_hb,
        "open_incidents": int(open_incidents),
        "gemini_external_telemetry_allowed": False,
        "updated_at": now.isoformat(),
    }


@router_infra.get("/assets")
def list_assets(
    asset_type: AssetType | None = Query(default=None),
    data_mode: DataMode | None = Query(default=None),
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    _check_infra_mode(_ctx, data_mode)
    stmt = select(InfraAsset).order_by(InfraAsset.asset_type.asc(), InfraAsset.name.asc())
    if asset_type:
        stmt = stmt.where(InfraAsset.asset_type == asset_type)
    if data_mode:
        stmt = stmt.where(InfraAsset.data_mode == data_mode)
    rows = db.scalars(stmt).all()
    return {"items": [_asset_to_dict(a) for a in rows], "total": len(rows)}


@router_infra.post("/assets", status_code=201, dependencies=[Depends(require_csrf)])
def create_asset(
    body: AssetCreateRequest,
    request: Request,
    admin_ctx: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if body.asset_type == "website":
        parsed = urlparse(body.target.strip())
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise HTTPException(
                status_code=422,
                detail={"code": "INVALID_WEBSITE_URL", "message": "Website target must be a valid http(s) URL."},
            )
    asset = InfraAsset(
        name=body.name.strip(),
        asset_type=body.asset_type,
        target=body.target.strip(),
        environment=body.environment,
        data_mode=body.data_mode,
        check_interval_seconds=body.check_interval_seconds,
        metadata_json=body.metadata_json,
    )
    db.add(asset)
    db.flush()
    record_audit(
        db,
        actor_id=admin_ctx.user.id,
        action="infra.asset_created",
        target_type="infra_asset",
        target_id=str(asset.id),
        outcome="ok",
        request_id=get_request_id(request),
        change_summary={"asset_type": asset.asset_type, "data_mode": asset.data_mode},
    )
    db.commit()
    db.refresh(asset)
    return _asset_to_dict(asset)


@router_infra.patch("/assets/{asset_id}", dependencies=[Depends(require_csrf)])
def update_asset(
    asset_id: uuid.UUID,
    body: AssetUpdateRequest,
    request: Request,
    admin_ctx: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    asset = db.get(InfraAsset, asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail={"code": "ASSET_NOT_FOUND", "message": "Asset not found."})
    if body.name is not None:
        asset.name = body.name.strip()
    if body.target is not None:
        asset.target = body.target.strip()
    if body.environment is not None:
        asset.environment = body.environment
    if body.enabled is not None:
        asset.enabled = body.enabled
    if body.check_interval_seconds is not None:
        asset.check_interval_seconds = body.check_interval_seconds
    if body.metadata_json is not None:
        asset.metadata_json = body.metadata_json
    asset.updated_at = _utcnow()
    record_audit(
        db,
        actor_id=admin_ctx.user.id,
        action="infra.asset_updated",
        target_type="infra_asset",
        target_id=str(asset.id),
        outcome="ok",
        request_id=get_request_id(request),
    )
    db.commit()
    db.refresh(asset)
    return _asset_to_dict(asset)


@router_infra.delete("/assets/{asset_id}", dependencies=[Depends(require_csrf)])
def delete_asset(
    asset_id: uuid.UUID,
    request: Request,
    admin_ctx: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    asset = db.get(InfraAsset, asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail={"code": "ASSET_NOT_FOUND", "message": "Asset not found."})
    # Revoke any collectors scoped to this asset so deletion never broadens permissions to unscoped
    scoped_cols = db.scalars(
        select(InfraCollector).where(InfraCollector.asset_id == asset_id, InfraCollector.active.is_(True))
    ).all()
    revoked_now = _utcnow()
    for c in scoped_cols:
        c.active = False
        c.revoked_at = revoked_now
    db.delete(asset)
    record_audit(
        db,
        actor_id=admin_ctx.user.id,
        action="infra.asset_deleted",
        target_type="infra_asset",
        target_id=str(asset_id),
        outcome="ok",
        request_id=get_request_id(request),
    )
    db.commit()
    return {"deleted": True, "id": str(asset_id)}


# ---------------------------------------------------------------------------
# Collector Registry & Heartbeat
# ---------------------------------------------------------------------------


@router_infra.get("/collectors")
def list_collectors(
    data_mode: DataMode | None = Query(default=None),
    _ctx: AuthContext = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    stmt = select(InfraCollector).order_by(InfraCollector.created_at.desc())
    if data_mode:
        # Keep unscoped tokens manageable alongside the scoped ones.
        stmt = stmt.outerjoin(InfraAsset, InfraAsset.id == InfraCollector.asset_id).where(
            (InfraAsset.data_mode == data_mode) | InfraCollector.asset_id.is_(None)
        )
    rows = db.scalars(stmt).all()
    return {"items": [_collector_to_dict(c) for c in rows], "total": len(rows)}


@router_infra.post("/collectors", status_code=201, dependencies=[Depends(require_csrf)])
def create_collector(
    body: CollectorCreateRequest,
    request: Request,
    admin_ctx: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if body.asset_id is not None and db.get(InfraAsset, body.asset_id) is None:
        raise HTTPException(status_code=404, detail={"code": "ASSET_NOT_FOUND", "message": "Linked asset not found."})
    raw_token = f"smc_{secrets.token_urlsafe(32)}"
    col = InfraCollector(
        name=body.name.strip(),
        collector_type=body.collector_type,
        asset_id=body.asset_id,
        token_hash=_token_digest(raw_token),
        token_prefix=raw_token[:12],
        active=True,
    )
    db.add(col)
    db.flush()
    record_audit(
        db,
        actor_id=admin_ctx.user.id,
        action="infra.collector_created",
        target_type="infra_collector",
        target_id=str(col.id),
        outcome="ok",
        request_id=get_request_id(request),
        change_summary={"collector_type": col.collector_type, "token_prefix": col.token_prefix},
    )
    db.commit()
    db.refresh(col)
    out = _collector_to_dict(col)
    out["token"] = raw_token  # Shown once only
    return out


@router_infra.post("/collectors/{collector_id}/revoke", dependencies=[Depends(require_csrf)])
def revoke_collector(
    collector_id: uuid.UUID,
    request: Request,
    admin_ctx: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    col = db.get(InfraCollector, collector_id)
    if col is None:
        raise HTTPException(status_code=404, detail={"code": "COLLECTOR_NOT_FOUND", "message": "Collector not found."})
    col.active = False
    col.revoked_at = _utcnow()
    record_audit(
        db,
        actor_id=admin_ctx.user.id,
        action="infra.collector_revoked",
        target_type="infra_collector",
        target_id=str(col.id),
        outcome="ok",
        request_id=get_request_id(request),
    )
    db.commit()
    return _collector_to_dict(col)


@router_infra.post("/collectors/heartbeat")
def collector_heartbeat(
    body: HeartbeatRequest,
    request: Request,
    collector: InfraCollector = Depends(_require_collector),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    now = _utcnow()
    collector.last_heartbeat_at = now
    collector.version = body.version
    collector.capabilities_json = body.capabilities
    collector.last_ip = request.client.host if request.client else None
    if collector.asset_id:
        asset = db.get(InfraAsset, collector.asset_id)
        if asset:
            asset.last_seen_at = now
            if asset.status == "unknown":
                asset.status = "online"
    db.commit()
    sse_broker.publish_infra({"type": "collector_heartbeat", "collector_id": str(collector.id), "at": now.isoformat()})
    return {"ok": True, "server_time": now.isoformat(), "collector_id": str(collector.id)}


# ---------------------------------------------------------------------------
# Telemetry Ingestion (collector-token authenticated, idempotent)
# ---------------------------------------------------------------------------


@router_infra.post("/ingest/metrics")
def ingest_metrics(
    body: MetricBatchRequest,
    collector: InfraCollector = Depends(_require_collector),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    accepted = 0
    duplicates = 0
    now = _utcnow()
    touched_assets: set[uuid.UUID] = set()

    for pt in body.metrics:
        ts = _validate_timestamp(pt.recorded_at)
        asset = db.get(InfraAsset, pt.asset_id)
        if asset is None:
            raise HTTPException(
                status_code=404,
                detail={"code": "ASSET_NOT_FOUND", "message": f"Asset {pt.asset_id} not found."},
            )
        if collector.asset_id and collector.asset_id != asset.id:
            raise HTTPException(
                status_code=403,
                detail={"code": "COLLECTOR_SCOPE_MISMATCH", "message": "Collector cannot write to another asset."},
            )
        exists = db.scalar(select(InfraMetric.id).where(InfraMetric.idempotency_key == pt.idempotency_key))
        if exists is not None:
            duplicates += 1
            continue
        row = InfraMetric(
            asset_id=asset.id,
            collector_id=collector.id,
            metric_name=pt.metric_name.strip(),
            metric_value=float(pt.metric_value),
            unit=pt.unit.strip(),
            labels_json=pt.labels,
            recorded_at=ts,
            ingested_at=now,
            idempotency_key=pt.idempotency_key,
            data_mode=asset.data_mode,
        )
        db.add(row)
        asset.last_seen_at = now
        if asset.status == "unknown":
            asset.status = "online"
        touched_assets.add(asset.id)
        accepted += 1

        # Operational threshold check (explicitly operational, not cyberattack)
        if pt.metric_name in ("cpu_percent", "memory_percent", "disk_percent"):
            inc_type = f"high_{pt.metric_name}"
            if pt.metric_value >= 90.0:
                _open_or_keep_incident(
                    db,
                    asset_id=asset.id,
                    incident_type=inc_type,
                    severity="high" if pt.metric_value >= 95.0 else "medium",
                    title=f"Elevated {pt.metric_name.replace('_', ' ')} on {asset.name}",
                    summary=f"{pt.metric_name} reported {pt.metric_value:.1f}{pt.unit or '%'} (operational threshold 90%).",
                    metadata={"value": pt.metric_value, "unit": pt.unit},
                )
                asset.status = "degraded"
            elif pt.metric_value < 85.0:
                _resolve_open_incidents(db, asset_id=asset.id, incident_type=inc_type)

    collector.last_heartbeat_at = now
    db.commit()
    if accepted > 0:
        sse_broker.publish_infra(
            {"type": "metrics_ingested", "count": accepted, "asset_ids": [str(a) for a in touched_assets], "at": now.isoformat()}
        )
    return {"accepted": accepted, "duplicates": duplicates}


@router_infra.post("/ingest/docker")
def ingest_docker(
    body: DockerBatchRequest,
    collector: InfraCollector = Depends(_require_collector),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    ts = _validate_timestamp(body.recorded_at)
    asset = db.get(InfraAsset, body.asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail={"code": "ASSET_NOT_FOUND", "message": "Asset not found."})
    if collector.asset_id and collector.asset_id != asset.id:
        raise HTTPException(
            status_code=403,
            detail={"code": "COLLECTOR_SCOPE_MISMATCH", "message": "Collector cannot write to another asset."},
        )

    accepted = 0
    duplicates = 0
    unhealthy_any = False
    for c in body.containers:
        exists = db.scalar(
            select(DockerContainerSnapshot.id).where(DockerContainerSnapshot.idempotency_key == c.idempotency_key)
        )
        if exists is not None:
            duplicates += 1
            continue
        snap = DockerContainerSnapshot(
            asset_id=asset.id,
            collector_id=collector.id,
            container_id=c.container_id,
            container_name=c.container_name,
            image=c.image,
            state=c.state,
            health_status=c.health_status,
            cpu_percent=c.cpu_percent,
            memory_mb=c.memory_mb,
            memory_limit_mb=c.memory_limit_mb,
            restart_count=c.restart_count,
            uptime_seconds=c.uptime_seconds,
            recorded_at=ts,
            idempotency_key=c.idempotency_key,
        )
        db.add(snap)
        accepted += 1

        inc_type = f"docker_container_{c.container_name}"
        if c.state not in ("running", "created") or c.health_status == "unhealthy":
            unhealthy_any = True
            _open_or_keep_incident(
                db,
                asset_id=asset.id,
                incident_type=inc_type,
                severity="high" if c.state in ("exited", "dead") else "medium",
                title=f"Container issue: {c.container_name}",
                summary=f"State={c.state}, health={c.health_status}, restarts={c.restart_count}.",
                metadata={"container_name": c.container_name, "state": c.state, "health_status": c.health_status},
            )
        else:
            _resolve_open_incidents(db, asset_id=asset.id, incident_type=inc_type)

    now = _utcnow()
    asset.last_seen_at = now
    asset.status = "degraded" if unhealthy_any else "online"
    collector.last_heartbeat_at = now
    db.commit()
    if accepted > 0:
        sse_broker.publish_infra({"type": "docker_ingested", "asset_id": str(asset.id), "count": accepted, "at": now.isoformat()})
    return {"accepted": accepted, "duplicates": duplicates}


@router_infra.post("/ingest/website-check")
def ingest_website_check(
    body: WebsiteCheckIngestRequest,
    collector: InfraCollector = Depends(_require_collector),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    ts = _validate_timestamp(body.checked_at)
    asset = db.get(InfraAsset, body.asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail={"code": "ASSET_NOT_FOUND", "message": "Asset not found."})
    if collector.asset_id and collector.asset_id != asset.id:
        raise HTTPException(
            status_code=403,
            detail={"code": "COLLECTOR_SCOPE_MISMATCH", "message": "Collector cannot write to another asset."},
        )
    if db.scalar(select(WebsiteCheck.id).where(WebsiteCheck.idempotency_key == body.idempotency_key)) is not None:
        return {"accepted": 0, "duplicates": 1}

    chk = WebsiteCheck(
        asset_id=asset.id,
        checked_at=ts,
        url=body.url,
        is_up=body.is_up,
        status_code=body.status_code,
        response_time_ms=body.response_time_ms,
        tls_expiry_at=body.tls_expiry_at,
        tls_days_remaining=body.tls_days_remaining,
        error_message=body.error_message,
        idempotency_key=body.idempotency_key,
    )
    db.add(chk)
    asset.last_seen_at = ts
    if body.is_up:
        asset.status = "degraded" if (body.tls_days_remaining is not None and body.tls_days_remaining < 14) else "online"
        _resolve_open_incidents(db, asset_id=asset.id, incident_type="website_down")
    else:
        asset.status = "offline"
        _open_or_keep_incident(
            db,
            asset_id=asset.id,
            incident_type="website_down",
            severity="high",
            title=f"Website unreachable: {asset.name}",
            summary=body.error_message or f"HTTP status {body.status_code}",
            metadata={"url": body.url, "status_code": body.status_code},
        )
    if body.tls_days_remaining is not None and body.tls_days_remaining < 14:
        _open_or_keep_incident(
            db,
            asset_id=asset.id,
            incident_type="tls_expiry_soon",
            severity="medium" if body.tls_days_remaining >= 3 else "high",
            title=f"TLS certificate expiring soon: {asset.name}",
            summary=f"{body.tls_days_remaining} day(s) remaining.",
            metadata={"tls_days_remaining": body.tls_days_remaining},
        )
    elif body.tls_days_remaining is not None and body.tls_days_remaining >= 14:
        _resolve_open_incidents(db, asset_id=asset.id, incident_type="tls_expiry_soon")

    collector.last_heartbeat_at = _utcnow()
    db.commit()
    sse_broker.publish_infra({"type": "website_check", "asset_id": str(asset.id), "is_up": body.is_up, "at": ts.isoformat()})
    return {"accepted": 1, "duplicates": 0}


# ---------------------------------------------------------------------------
# Query Endpoints (authenticated users; real data only)
# ---------------------------------------------------------------------------


@router_infra.get("/host-health")
def host_health(
    data_mode: DataMode = Query(default="live"),
    ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Latest per-host samples, not a blend of different machines."""
    _check_infra_mode(ctx, data_mode)
    hosts = db.scalars(select(InfraAsset).where(
        InfraAsset.asset_type == "vm", InfraAsset.data_mode == data_mode
    ).order_by(InfraAsset.name)).all()
    names = ("cpu_percent", "memory_percent", "disk_percent", "load_1m", "uptime_seconds")
    items = []
    for host in hosts:
        values = {}
        for name in names:
            metric = db.scalar(select(InfraMetric).where(
                InfraMetric.asset_id == host.id, InfraMetric.data_mode == data_mode,
                InfraMetric.metric_name == name,
            ).order_by(InfraMetric.recorded_at.desc(), InfraMetric.id.desc()).limit(1))
            if metric is not None:
                values[name] = {"value": metric.metric_value, "recorded_at": metric.recorded_at.isoformat()}
        items.append({"id": str(host.id), "name": host.name, "status": host.status,
                      "last_seen_at": host.last_seen_at.isoformat() if host.last_seen_at else None,
                      "metrics": values})
    return {"items": items}


@router_infra.get("/metrics")
def query_metrics(
    asset_id: uuid.UUID | None = Query(default=None),
    metric_name: str | None = Query(default=None),
    hours: int = Query(default=24, ge=1, le=720),
    limit: int = Query(default=500, ge=1, le=2000),
    data_mode: DataMode = Query(default="live"),
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    _check_infra_mode(_ctx, data_mode)
    since = _utcnow() - timedelta(hours=hours)
    stmt = (
        select(InfraMetric)
        .where(InfraMetric.data_mode == data_mode, InfraMetric.recorded_at >= since)
        .order_by(InfraMetric.recorded_at.asc())
        .limit(limit)
    )
    if asset_id:
        stmt = stmt.where(InfraMetric.asset_id == asset_id)
    if metric_name:
        stmt = stmt.where(InfraMetric.metric_name == metric_name)
    rows = db.scalars(stmt).all()
    return {
        "items": [
            {
                "id": str(r.id),
                "asset_id": str(r.asset_id),
                "metric_name": r.metric_name,
                "metric_value": r.metric_value,
                "unit": r.unit,
                "labels": r.labels_json or {},
                "recorded_at": r.recorded_at.isoformat(),
            }
            for r in rows
        ],
        "total": len(rows),
    }


@router_infra.get("/websites")
def list_websites(
    data_mode: DataMode = Query(default="live"),
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    _check_infra_mode(_ctx, data_mode)
    sites = db.scalars(
        select(InfraAsset)
        .where(InfraAsset.asset_type == "website", InfraAsset.data_mode == data_mode)
        .order_by(InfraAsset.name.asc())
    ).all()
    since_24h = _utcnow() - timedelta(hours=24)
    items: list[dict[str, Any]] = []
    for s in sites:
        latest = db.scalar(
            select(WebsiteCheck).where(WebsiteCheck.asset_id == s.id).order_by(desc(WebsiteCheck.checked_at)).limit(1)
        )
        checks_24h = db.scalars(
            select(WebsiteCheck).where(WebsiteCheck.asset_id == s.id, WebsiteCheck.checked_at >= since_24h)
        ).all()
        uptime_pct: float | None = None
        avg_latency_ms: int | None = None
        if checks_24h:
            up_cnt = sum(1 for c in checks_24h if c.is_up)
            uptime_pct = round((up_cnt / len(checks_24h)) * 100.0, 2)
            latencies = [c.response_time_ms for c in checks_24h if c.response_time_ms is not None]
            if latencies:
                avg_latency_ms = int(round(sum(latencies) / len(latencies)))
        items.append(
            {
                **_asset_to_dict(s),
                "uptime_24h_percent": uptime_pct,
                "avg_response_time_ms_24h": avg_latency_ms,
                "checks_24h_count": len(checks_24h),
                "analytics_available": False,
                "analytics_note": "No hosting analytics integration connected; visitor counts are not estimated.",
                "latest_check": (
                    {
                        "checked_at": latest.checked_at.isoformat(),
                        "is_up": latest.is_up,
                        "status_code": latest.status_code,
                        "response_time_ms": latest.response_time_ms,
                        "tls_expiry_at": latest.tls_expiry_at.isoformat() if latest.tls_expiry_at else None,
                        "tls_days_remaining": latest.tls_days_remaining,
                        "error_message": latest.error_message,
                    }
                    if latest
                    else None
                ),
            }
        )
    return {"items": items, "total": len(items)}


SECURITY_HEADER_NAMES: tuple[str, ...] = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
)


def _inspect_security_headers(headers: httpx.Headers) -> dict[str, str | None]:
    return {name: (headers.get(name)[:160] if headers.get(name) is not None else None) for name in SECURITY_HEADER_NAMES}


@router_infra.post("/websites/{asset_id}/check", dependencies=[Depends(require_csrf)])
def run_website_check(
    asset_id: uuid.UUID,
    _ctx: AuthContext = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    asset = db.get(InfraAsset, asset_id)
    if asset is None or asset.asset_type != "website":
        raise HTTPException(status_code=404, detail={"code": "WEBSITE_NOT_FOUND", "message": "Website asset not found."})
    ok, reason = _is_safe_public_url(asset.target)
    if not ok:
        raise HTTPException(status_code=422, detail={"code": "UNSAFE_TARGET_URL", "message": reason})

    parsed = urlparse(asset.target)
    started = time.perf_counter()
    is_up = False
    status_code: int | None = None
    error_message: str | None = None
    tls_expiry: datetime | None = None
    tls_days: int | None = None
    security_headers: dict[str, str | None] = {}

    try:
        with httpx.Client(timeout=httpx.Timeout(10.0, connect=5.0), follow_redirects=False, verify=True) as client:
            resp = client.get(asset.target, headers={"User-Agent": "SOCMind-AI-HealthProbe/4.0"})
            status_code = resp.status_code
            is_up = 200 <= resp.status_code < 400
            security_headers = _inspect_security_headers(resp.headers)
    except httpx.HTTPError as exc:
        error_message = str(exc)[:280]

    elapsed_ms = int(round((time.perf_counter() - started) * 1000))
    if parsed.scheme == "https" and parsed.hostname:
        tls_expiry, tls_days = _inspect_tls_expiry(parsed.hostname, parsed.port or 443)

    now = _utcnow()
    chk = WebsiteCheck(
        asset_id=asset.id,
        checked_at=now,
        url=asset.target,
        is_up=is_up,
        status_code=status_code,
        response_time_ms=elapsed_ms,
        tls_expiry_at=tls_expiry,
        tls_days_remaining=tls_days,
        error_message=error_message,
        idempotency_key=f"manual-{asset.id}-{int(now.timestamp() * 1000)}-{secrets.token_hex(4)}",
    )
    db.add(chk)
    asset.last_seen_at = now
    if security_headers:
        meta = dict(asset.metadata_json or {})
        meta["last_security_headers"] = {
            "checked_at": now.isoformat(),
            "headers": security_headers,
            "present_count": sum(1 for v in security_headers.values() if v),
            "expected_count": len(SECURITY_HEADER_NAMES),
        }
        asset.metadata_json = meta
    if is_up:
        asset.status = "degraded" if (tls_days is not None and tls_days < 14) else "online"
        _resolve_open_incidents(db, asset_id=asset.id, incident_type="website_down")
    else:
        asset.status = "offline"
        _open_or_keep_incident(
            db,
            asset_id=asset.id,
            incident_type="website_down",
            severity="high",
            title=f"Website unreachable: {asset.name}",
            summary=error_message or f"HTTP status {status_code}",
        )
    db.commit()
    sse_broker.publish_infra({"type": "website_check", "asset_id": str(asset.id), "is_up": is_up, "at": now.isoformat()})
    return {
        "asset_id": str(asset.id),
        "url": asset.target,
        "checked_at": now.isoformat(),
        "is_up": is_up,
        "status_code": status_code,
        "response_time_ms": elapsed_ms,
        "tls_expiry_at": tls_expiry.isoformat() if tls_expiry else None,
        "tls_days_remaining": tls_days,
        "security_headers": security_headers,
        "error_message": error_message,
    }


@router_infra.get("/docker/containers")
def list_docker_containers(
    data_mode: DataMode = Query(default="live"),
    asset_id: uuid.UUID | None = Query(default=None),
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    _check_infra_mode(_ctx, data_mode)
    stmt = (
        select(DockerContainerSnapshot)
        .join(InfraAsset, InfraAsset.id == DockerContainerSnapshot.asset_id)
        .where(InfraAsset.data_mode == data_mode)
        .order_by(desc(DockerContainerSnapshot.recorded_at))
        .limit(500)
    )
    if asset_id:
        stmt = stmt.where(DockerContainerSnapshot.asset_id == asset_id)
    rows = db.scalars(stmt).all()
    latest_by_key: dict[tuple[str, str], DockerContainerSnapshot] = {}
    for r in rows:
        key = (str(r.asset_id), r.container_name)
        if key not in latest_by_key:
            latest_by_key[key] = r
    items = [
        {
            "asset_id": str(s.asset_id),
            "container_id": s.container_id,
            "container_name": s.container_name,
            "image": s.image,
            "state": s.state,
            "health_status": s.health_status,
            "cpu_percent": s.cpu_percent,
            "memory_mb": s.memory_mb,
            "memory_limit_mb": s.memory_limit_mb,
            "restart_count": s.restart_count,
            "uptime_seconds": s.uptime_seconds,
            "recorded_at": s.recorded_at.isoformat(),
        }
        for s in sorted(latest_by_key.values(), key=lambda x: x.container_name)
    ]
    return {"items": items, "total": len(items)}


@router_infra.get("/incidents")
def list_infra_incidents(
    status_filter: Literal["open", "resolved"] | None = Query(default=None, alias="status"),
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    _check_infra_mode(_ctx, None)
    stmt = select(InfraIncident).order_by(desc(InfraIncident.opened_at)).limit(200)
    if status_filter:
        stmt = stmt.where(InfraIncident.status == status_filter)
    rows = db.scalars(stmt).all()
    return {
        "items": [
            {
                "id": str(i.id),
                "asset_id": str(i.asset_id),
                "incident_type": i.incident_type,
                "severity": i.severity,
                "title": i.title,
                "summary": i.summary,
                "status": i.status,
                "opened_at": i.opened_at.isoformat(),
                "resolved_at": i.resolved_at.isoformat() if i.resolved_at else None,
                "metadata_json": i.metadata_json or {},
            }
            for i in rows
        ],
        "total": len(rows),
    }


@router_infra.post("/retention/prune", dependencies=[Depends(require_csrf)])
def prune_retention(
    request: Request,
    days: int = Query(default=30, ge=1, le=365),
    admin_ctx: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    cutoff = _utcnow() - timedelta(days=days)
    m_del = db.query(InfraMetric).filter(InfraMetric.recorded_at < cutoff).delete(synchronize_session=False)
    w_del = db.query(WebsiteCheck).filter(WebsiteCheck.checked_at < cutoff).delete(synchronize_session=False)
    d_del = (
        db.query(DockerContainerSnapshot)
        .filter(DockerContainerSnapshot.recorded_at < cutoff)
        .delete(synchronize_session=False)
    )
    record_audit(
        db,
        actor_id=admin_ctx.user.id,
        action="infra.retention_pruned",
        target_type="infra_telemetry",
        target_id=f"days:{days}",
        outcome="ok",
        request_id=get_request_id(request),
        change_summary={"metrics_deleted": m_del, "checks_deleted": w_del, "docker_deleted": d_del},
    )
    db.commit()
    return {"cutoff": cutoff.isoformat(), "metrics_deleted": m_del, "checks_deleted": w_del, "docker_deleted": d_del}


@router_infra.get("/stream")
async def stream_infra(
    request: Request,
    _ctx: AuthContext = Depends(require_staff),
) -> StreamingResponse:
    _check_infra_mode(_ctx, None)
    q = sse_broker.subscribe_infra()

    async def gen():
        try:
            yield f"event: ready\ndata: {{\"at\":\"{_utcnow().isoformat()}\"}}\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    msg = await asyncio.wait_for(q.get(), timeout=15.0)
                    yield f"data: {msg}\n\n"
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            sse_broker.unsubscribe_infra(q)

    return StreamingResponse(
        gen(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-transform",
            "Connection": "keep-alive",
            "Content-Encoding": "identity",
            "X-Accel-Buffering": "no",
        },
    )
