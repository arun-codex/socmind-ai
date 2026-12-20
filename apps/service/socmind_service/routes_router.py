"""SOCMind AI Phase 4.18 — Authenticated Read-Only Router Intelligence API."""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from socmind_service.db import get_db
from socmind_service.models import (
    InfraAsset,
    InfraCollector,
    InfraIncident,
    InfraMetric,
    NetworkDevice,
)
from socmind_service.realtime import sse_broker
from socmind_service.routes_infra import (
    _open_or_keep_incident,
    _require_collector,
    _resolve_open_incidents,
    _utcnow,
    _validate_timestamp,
)
from socmind_service.audit import record_audit
from socmind_service.security import (
    AuthContext,
    get_request_id,
    require_admin,
    require_csrf,
    require_staff,
)

router_intel = APIRouter(prefix="/api/v1/infra", tags=["router-intelligence"])

DataMode = Literal["live", "demo"]


def compute_rate_kbps(prev_bytes: int | None, cur_bytes: int | None, dt_seconds: float) -> float | None:
    """Compute counter-reset-safe delta rate in kbps. Returns None on missing data, non-positive dt, or counter reset."""
    if prev_bytes is None or cur_bytes is None or dt_seconds <= 0:
        return None
    if cur_bytes < prev_bytes:
        # 32-bit/64-bit counter wrap or router reboot — do not invent a spike
        return None
    return round(((cur_bytes - prev_bytes) * 8.0 / 1000.0) / dt_seconds, 2)


class RouterDeviceIn(BaseModel):
    mac_address: str = Field(min_length=11, max_length=32)
    ip_address: str | None = Field(default=None, max_length=64)
    ipv6_addresses: list[str] = Field(default_factory=list, max_length=8)
    hostname: str | None = Field(default=None, max_length=160)
    vendor: str | None = Field(default=None, max_length=120)
    connection_type: Literal["wifi_2g", "wifi_5g", "ethernet", "unknown"] = "unknown"
    status: Literal["online", "stale", "unreachable", "offline", "unknown"] = "online"


class RouterSecurityEventIn(BaseModel):
    timestamp: datetime
    severity: Literal["low", "medium", "high", "critical"] = "low"
    category: str = Field(min_length=1, max_length=64)
    summary: str = Field(min_length=1, max_length=300)
    event_key: str = Field(min_length=4, max_length=96)


class RouterIngestRequest(BaseModel):
    asset_id: uuid.UUID
    recorded_at: datetime
    model: str | None = Field(default=None, max_length=120)
    firmware: str | None = Field(default=None, max_length=120)
    uptime_seconds: int | None = Field(default=None, ge=0)
    cpu_percent: float | None = Field(default=None, ge=0.0, le=100.0)
    memory_percent: float | None = Field(default=None, ge=0.0, le=100.0)
    wan_up: bool | None = None
    wan_rx_bytes: int | None = Field(default=None, ge=0)
    wan_tx_bytes: int | None = Field(default=None, ge=0)
    wan_download_kbps: float | None = Field(default=None, ge=0.0)
    wan_upload_kbps: float | None = Field(default=None, ge=0.0)
    radios: dict[str, Any] = Field(default_factory=dict)
    cellular: dict[str, Any] = Field(default_factory=dict)
    capabilities: dict[str, bool] = Field(default_factory=dict)
    devices: list[RouterDeviceIn] = Field(default_factory=list, max_length=512)
    security_events: list[RouterSecurityEventIn] = Field(default_factory=list, max_length=64)
    source: str = Field(default="router_collector", max_length=64)


class RouterModeUpdateRequest(BaseModel):
    integration_mode: Literal["syslog", "edge", "hybrid"]
    asset_id: uuid.UUID | None = None


def _is_stale(iso_ts: str | None, minutes: int = 5) -> bool:
    if not iso_ts:
        return True
    try:
        dt = datetime.fromisoformat(str(iso_ts).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return (_utcnow() - dt) > timedelta(minutes=minutes)
    except ValueError:
        return True


def _has_router_measurements(body: RouterIngestRequest) -> bool:
    return any(getattr(body, field) is not None for field in (
        "model", "firmware", "uptime_seconds", "cpu_percent", "memory_percent",
        "wan_up", "wan_rx_bytes", "wan_tx_bytes", "wan_download_kbps", "wan_upload_kbps",
    )) or bool(body.radios or body.cellular or body.devices)


def _is_authenticated_sample(body: RouterIngestRequest) -> bool:
    # Collector attestation, NOT server-side proof of authentication to the router.
    # Require a successful read with data, never a heartbeat or a Syslog frame.
    return (
        body.source == "router_collector"
        and body.capabilities.get("router_auth_session") is True
        and _has_router_measurements(body)
    )


def _merge_router_info(prev_info: dict[str, Any], body: RouterIngestRequest, dl_kbps: float | None, ul_kbps: float | None, ts: datetime) -> dict[str, Any]:
    """Source-aware partial merge: Syslog-only pushes NEVER overwrite authenticated router metrics."""
    merged = dict(prev_info)
    if body.source in ("direct_syslog", "router_syslog"):
        previous = merged.get("last_syslog_at")
        if not previous or ts.isoformat() > previous:
            merged["last_syslog_at"] = ts.isoformat()
        merged["syslog_event_count"] = int(merged.get("syslog_event_count") or 0) + len(body.security_events)
        merged["source"] = body.source
        return merged
    if not _is_authenticated_sample(body):
        return merged
    previous = merged.get("last_authenticated_poll_at")
    if previous and ts.isoformat() <= previous:
        return merged
    for field_name in ("model", "firmware", "uptime_seconds", "cpu_percent", "memory_percent", "wan_up", "wan_rx_bytes", "wan_tx_bytes"):
        val = getattr(body, field_name)
        if val is not None:
            merged[field_name] = val
    if dl_kbps is not None:
        merged["wan_download_kbps"] = dl_kbps
    if ul_kbps is not None:
        merged["wan_upload_kbps"] = ul_kbps
    if body.radios:
        radios = dict(merged.get("radios") or {})
        radios.update(body.radios)
        merged["radios"] = radios
    if body.cellular:
        cell = dict(merged.get("cellular") or {})
        cell.update(body.cellular)
        merged["cellular"] = cell

    merged["last_polling_at"] = ts.isoformat()
    merged["last_authenticated_poll_at"] = ts.isoformat()
    merged["last_polling_source"] = body.source
    merged["recorded_at"] = ts.isoformat()
    merged["source"] = body.source
    return merged


def _select_router_asset(db: Session, data_mode: DataMode, asset_id: uuid.UUID | None = None) -> InfraAsset | None:
    if asset_id is not None:
        a = db.get(InfraAsset, asset_id)
        if a and a.data_mode == data_mode and a.asset_type == "router":
            return a
        return None
    # Prefer an asset that has received authenticated router telemetry
    assets = db.scalars(
        select(InfraAsset)
        .where(InfraAsset.asset_type == "router", InfraAsset.data_mode == data_mode)
        .order_by(desc(InfraAsset.last_seen_at))
    ).all()
    for a in assets:
        if (a.metadata_json or {}).get("router_info"):
            return a
    return assets[0] if assets else None


@router_intel.post("/ingest/router")
def ingest_router_telemetry(
    body: RouterIngestRequest,
    collector: InfraCollector = Depends(_require_collector),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    ts = _validate_timestamp(body.recorded_at)
    asset = db.get(InfraAsset, body.asset_id)
    if asset is None or asset.asset_type != "router":
        raise HTTPException(status_code=404, detail={"code": "ASSET_NOT_FOUND", "message": "Router asset not found."})
    if collector.asset_id != asset.id:
        raise HTTPException(status_code=403, detail={"code": "COLLECTOR_SCOPE_MISMATCH", "message": "Collector token is not scoped to this router asset."})

    is_syslog = body.source in ("direct_syslog", "router_syslog")
    if body.source not in ("direct_syslog", "router_syslog", "router_collector"):
        raise HTTPException(status_code=422, detail={"code": "INVALID_ROUTER_SOURCE", "message": "Unsupported router telemetry source."})
    if is_syslog and _has_router_measurements(body):
        raise HTTPException(status_code=422, detail={"code": "SYSLOG_METRICS_NOT_ALLOWED", "message": "Syslog cannot write router polling metrics."})
    if not is_syslog and not _is_authenticated_sample(body):
        raise HTTPException(status_code=422, detail={"code": "AUTHENTICATED_SAMPLE_REQUIRED", "message": "Polling requires a successful authenticated read with measurements. Use collector heartbeat for liveness."})
    meta = dict(asset.metadata_json or {})
    prev_info = dict(meta.get("router_info") or {})
    if not is_syslog:
        last = prev_info.get("last_authenticated_poll_at")
        if last and ts <= datetime.fromisoformat(last):
            # Late/replayed snapshots must not reset counters or current device state.
            return {"asset_id": str(asset.id), "source": body.source, "metrics_written": 0,
                    "new_devices": 0, "updated_devices": 0, "events_received": 0,
                    "duplicate_or_late": True}
    prev_ts_str = prev_info.get("recorded_at")
    dt_s = 0.0
    if prev_ts_str:
        try:
            prev_dt = datetime.fromisoformat(str(prev_ts_str))
            dt_s = max(0.0, (ts - prev_dt).total_seconds())
        except ValueError:
            dt_s = 0.0

    # Counter-reset-safe delta calculation when caller didn't pre-compute rates
    dl_kbps = body.wan_download_kbps
    if dl_kbps is None and body.wan_rx_bytes is not None:
        dl_kbps = compute_rate_kbps(prev_info.get("wan_rx_bytes"), body.wan_rx_bytes, dt_s)
    ul_kbps = body.wan_upload_kbps
    if ul_kbps is None and body.wan_tx_bytes is not None:
        ul_kbps = compute_rate_kbps(prev_info.get("wan_tx_bytes"), body.wan_tx_bytes, dt_s)

    # Conservative deterministic operational & security checks
    prev_uptime = prev_info.get("uptime_seconds")
    if body.uptime_seconds is not None and prev_uptime is not None and body.uptime_seconds + 30 < int(prev_uptime):
        _open_or_keep_incident(
            db,
            asset_id=asset.id,
            incident_type="router_reboot",
            severity="low",
            title=f"Router reboot detected: {asset.name}",
            summary=f"Uptime reset from {prev_uptime}s to {body.uptime_seconds}s.",
            metadata={"source": "router_collector", "category": "operational"},
        )
    if body.wan_up is False:
        _open_or_keep_incident(
            db,
            asset_id=asset.id,
            incident_type="router_wan_down",
            severity="high",
            title=f"Router WAN disconnected: {asset.name}",
            summary="Router reported WAN link offline.",
            metadata={"source": "router_collector", "category": "operational"},
        )
    elif body.wan_up is True:
        _resolve_open_incidents(db, asset_id=asset.id, incident_type="router_wan_down")

    if body.cpu_percent is not None and body.cpu_percent >= 90.0:
        _open_or_keep_incident(
            db,
            asset_id=asset.id,
            incident_type="router_high_cpu",
            severity="medium",
            title=f"Router high CPU: {body.cpu_percent:.1f}%",
            summary=f"Router {asset.name} reported elevated CPU utilization.",
            metadata={"source": "router_collector", "category": "operational"},
        )
    if body.memory_percent is not None and body.memory_percent >= 90.0:
        _open_or_keep_incident(
            db,
            asset_id=asset.id,
            incident_type="router_high_memory",
            severity="medium",
            title=f"Router high memory: {body.memory_percent:.1f}%",
            summary=f"Router {asset.name} reported elevated memory utilization.",
            metadata={"source": "router_collector", "category": "operational"},
        )
    rsrp = (body.cellular or {}).get("rsrp_dbm")
    if isinstance(rsrp, (int, float)) and rsrp < -110:
        _open_or_keep_incident(
            db,
            asset_id=asset.id,
            incident_type="router_cellular_degraded",
            severity="low",
            title=f"Degraded cellular signal: {rsrp} dBm",
            summary=f"Router {asset.name} reported weak cellular RSRP.",
            metadata={"source": "router_collector", "category": "operational"},
        )

    # Record verified router metrics (strictly separate from laptop wlan0 metrics via router_* names)
    metric_pairs: list[tuple[str, float | None, str]] = [
        ("router_cpu_percent", body.cpu_percent, "%"),
        ("router_memory_percent", body.memory_percent, "%"),
        ("router_uptime_seconds", float(body.uptime_seconds) if body.uptime_seconds is not None else None, "s"),
        ("router_wan_download_kbps", dl_kbps, "kbps"),
        ("router_wan_upload_kbps", ul_kbps, "kbps"),
        ("router_wan_rx_bytes", float(body.wan_rx_bytes) if body.wan_rx_bytes is not None else None, "B"),
        ("router_wan_tx_bytes", float(body.wan_tx_bytes) if body.wan_tx_bytes is not None else None, "B"),
        ("router_cell_rsrp_dbm", float(rsrp) if isinstance(rsrp, (int, float)) else None, "dBm"),
    ]
    cell_sinr = (body.cellular or {}).get("sinr_db")
    if isinstance(cell_sinr, (int, float)):
        metric_pairs.append(("router_cell_sinr_db", float(cell_sinr), "dB"))

    now = _utcnow()
    metrics_written = 0
    for m_name, m_val, m_unit in metric_pairs:
        if m_val is None:
            continue
        idem = hashlib.sha256(f"rtr|{asset.id}|{m_name}|{ts.isoformat()}".encode()).hexdigest()[:48]
        if db.scalar(select(InfraMetric.id).where(InfraMetric.idempotency_key == idem)) is None:
            db.add(
                InfraMetric(
                    asset_id=asset.id,
                    collector_id=collector.id,
                    metric_name=m_name,
                    metric_value=float(m_val),
                    unit=m_unit,
                    recorded_at=ts,
                    ingested_at=now,
                    idempotency_key=idem,
                    data_mode=asset.data_mode,
                )
            )
            metrics_written += 1

    # Deduplicate router devices by MAC (dual-stack IPv4 + IPv6)
    deduped: dict[str, dict[str, Any]] = {}
    for d in body.devices:
        mac = d.mac_address.strip().lower()
        existing_entry = deduped.get(mac)
        if existing_entry is None:
            v6s = list(d.ipv6_addresses)
            if d.ip_address and ":" in d.ip_address and d.ip_address not in v6s:
                v6s.append(d.ip_address)
            deduped[mac] = {"item": d, "ipv6": v6s}
        else:
            for v6 in d.ipv6_addresses:
                if v6 not in existing_entry["ipv6"]:
                    existing_entry["ipv6"].append(v6)
            if d.ip_address and ":" in d.ip_address and d.ip_address not in existing_entry["ipv6"]:
                existing_entry["ipv6"].append(d.ip_address)
            prev_d: RouterDeviceIn = existing_entry["item"]
            if (d.ip_address and ":" not in d.ip_address) and (not prev_d.ip_address or ":" in prev_d.ip_address):
                existing_entry["item"] = d

    new_devices = 0
    updated_devices = 0
    for mac, wrapped in deduped.items():
        d = wrapped["item"]
        db_status = "online" if d.status == "online" else ("offline" if d.status in ("offline", "unreachable") else "unknown")
        dev_meta = {
            "source": "router_authenticated",
            "connection_type": d.connection_type,
            "ipv6_addresses": wrapped["ipv6"][:8],
            "neighbor_state": d.status,
            "is_virtual": False,
        }
        existing = db.scalar(select(NetworkDevice).where(NetworkDevice.asset_id == asset.id, NetworkDevice.mac_address == mac))
        if existing is None:
            db.add(
                NetworkDevice(
                    asset_id=asset.id,
                    mac_address=mac,
                    ip_address=d.ip_address,
                    hostname=d.hostname,
                    vendor=d.vendor,
                    status=db_status,
                    is_known=False,
                    first_seen_at=ts,
                    last_seen_at=ts,
                    metadata_json=dev_meta,
                )
            )
            new_devices += 1
            _open_or_keep_incident(
                db,
                asset_id=asset.id,
                incident_type=f"new_device_{mac}",
                severity="low",
                title=f"New router client observed: {d.hostname or d.ip_address or mac}",
                summary=f"MAC {mac} ({d.connection_type}) reported by {asset.name}. Informational only — review and mark trusted if authorized.",
                metadata={"mac_address": mac, "connection_type": d.connection_type, "category": "operational"},
            )
        else:
            existing.ip_address = d.ip_address or existing.ip_address
            existing.hostname = d.hostname or existing.hostname
            existing.vendor = d.vendor or existing.vendor
            existing.status = db_status
            existing.last_seen_at = ts
            em = dict(existing.metadata_json or {})
            em.update(dev_meta)
            existing.metadata_json = em
            updated_devices += 1

    # Store verified router security events as incidents with occurrence tracking & original timestamp
    for ev in body.security_events:
        inc_type = f"router_sec_{ev.event_key[:48]}"
        ev_ts = _validate_timestamp(ev.timestamp)
        is_routine = ev.category in ("dhcp_server", "ntp", "ddns", "maintenance", "wan_dhcp", "wlan")
        existing_inc = db.scalar(
            select(InfraIncident).where(
                InfraIncident.asset_id == asset.id,
                InfraIncident.incident_type == inc_type,
            ).order_by(desc(InfraIncident.opened_at))
        )
        if existing_inc is not None:
            im = dict(existing_inc.metadata_json or {})
            im["occurrences"] = int(im.get("occurrences") or 1) + 1
            im["last_event_at"] = ev_ts.isoformat()
            im["ingest_source"] = body.source
            existing_inc.metadata_json = im
            existing_inc.summary = ev.summary
        else:
            _open_or_keep_incident(
                db,
                asset_id=asset.id,
                incident_type=inc_type,
                severity=ev.severity,
                title=f"Router {ev.category} event",
                summary=ev.summary,
                metadata={
                    "source": body.source,
                    "event_category": ev.category,
                    "category": "operational" if is_routine else "security",
                    "event_key": ev.event_key,
                    "original_timestamp": ev_ts.isoformat(),
                    "last_event_at": ev_ts.isoformat(),
                    "occurrences": 1,
                },
            )

    # Source-aware partial merge so Syslog never erases authenticated router metrics
    meta["router_info"] = _merge_router_info(prev_info, body, dl_kbps, ul_kbps, ts)
    if body.capabilities:
        caps = dict(meta.get("router_capabilities") or {})
        caps.update({"syslog_udp": True} if is_syslog and body.capabilities.get("syslog_udp") is True else
                    {} if is_syslog else body.capabilities)
        meta["router_capabilities"] = caps
    asset.metadata_json = meta
    asset.last_seen_at = now
    if body.wan_up is not None:
        asset.status = "offline" if body.wan_up is False else "online"
    elif not is_syslog and asset.status == "unknown":
        asset.status = "online"
    collector.last_heartbeat_at = now
    db.commit()

    sse_broker.publish_infra({"type": "router_ingested", "asset_id": str(asset.id), "source": body.source, "at": now.isoformat()})
    return {
        "asset_id": str(asset.id),
        "source": body.source,
        "metrics_written": metrics_written,
        "new_devices": new_devices,
        "updated_devices": updated_devices,
        "events_received": len(body.security_events),
        "wan_download_kbps": dl_kbps,
        "wan_upload_kbps": ul_kbps,
    }


@router_intel.patch("/router/mode", dependencies=[Depends(require_csrf)])
def update_router_integration_mode(
    body: RouterModeUpdateRequest,
    request: Request,
    admin_ctx: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    asset = _select_router_asset(db, "live", body.asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail={"code": "ASSET_NOT_FOUND", "message": "Router asset not found."})
    meta = dict(asset.metadata_json or {})
    meta["integration_mode"] = body.integration_mode
    asset.metadata_json = meta
    record_audit(
        db,
        actor_id=admin_ctx.user.id,
        action="infra.router_mode_updated",
        target_type="infra_asset",
        target_id=str(asset.id),
        outcome="ok",
        request_id=get_request_id(request),
        change_summary={"integration_mode": body.integration_mode},
    )
    db.commit()
    return {"asset_id": str(asset.id), "integration_mode": body.integration_mode}


@router_intel.get("/router/status")
def get_router_status(
    data_mode: DataMode = Query(default="live"),
    asset_id: uuid.UUID | None = Query(default=None),
    ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if ctx.user.role == "viewer" and data_mode == "live":
        raise HTTPException(status_code=403, detail={"code": "FORBIDDEN", "message": "Viewers cannot access live router telemetry."})
    asset = _select_router_asset(db, data_mode, asset_id)
    if asset is None:
        return {
            "configured": False,
            "authenticated": False,
            "integration_mode": "edge",
            "data_mode": data_mode,
            "router_info": None,
            "sources": {"syslog": {"status": "unconfigured"}, "polling": {"status": "unconfigured"}, "local_wifi": {"status": "unconfigured"}},
            "status": "unconfigured",
        }
    meta = asset.metadata_json or {}
    r_info = dict(meta.get("router_info") or {}) or None
    wifi_info = meta.get("wifi_info") or {}
    last_seen = asset.last_seen_at.isoformat() if asset.last_seen_at else None
    last_syslog = (r_info or {}).get("last_syslog_at")
    last_polling = (r_info or {}).get("last_authenticated_poll_at")
    last_wifi = wifi_info.get("updated_at")
    is_authenticated = bool(last_polling) and not _is_stale(last_polling, 5)
    stale = _is_stale(last_seen, minutes=5)
    syslog_status = "active" if (last_syslog and not _is_stale(last_syslog, 10)) else ("stale" if last_syslog else "awaiting_events")
    polling_status = "active" if (last_polling and not _is_stale(last_polling, 5)) else ("stale" if last_polling else "awaiting_auth")
    wifi_status = "active" if (last_wifi and not _is_stale(last_wifi, 5)) else ("stale" if last_wifi else "unconfigured")
    return {
        "configured": True,
        "authenticated": is_authenticated,
        "integration_mode": meta.get("integration_mode") or "hybrid",
        "data_mode": data_mode,
        "asset_id": str(asset.id),
        "asset_name": asset.name,
        "status": asset.status,
        "stale": stale,
        "last_seen_at": last_seen,
        "router_info": r_info,
        "sources": {
            "syslog": {"status": syslog_status, "last_received_at": last_syslog, "events_total": int((r_info or {}).get("syslog_event_count") or 0)},
            "polling": {"status": polling_status, "last_received_at": last_polling},
            "local_wifi": {"status": wifi_status, "last_received_at": last_wifi, "ssid": wifi_info.get("ssid"), "interface": wifi_info.get("interface")},
        },
        "disclaimer": "Router-wide metrics come only from authenticated polling; Syslog ingestion preserves existing polling metrics.",
    }


@router_intel.get("/router/capabilities")
def get_router_capabilities(
    data_mode: DataMode = Query(default="live"),
    ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if ctx.user.role == "viewer" and data_mode == "live":
        raise HTTPException(status_code=403, detail={"code": "FORBIDDEN", "message": "Viewers cannot access live router capabilities."})
    asset = _select_router_asset(db, data_mode)
    caps = ((asset.metadata_json or {}).get("router_capabilities") if asset else None) or {}
    return {
        "data_mode": data_mode,
        "capabilities": {
            "router_auth_session": bool(caps.get("router_auth_session", False)),
            "snmpv3": bool(caps.get("snmpv3", False)),
            "cpu_memory": bool(caps.get("cpu_memory", False)),
            "wan_counters": bool(caps.get("wan_counters", False)),
            "client_inventory": bool(caps.get("client_inventory", False)),
            "radios_2g_5g": bool(caps.get("radios_2g_5g", False)),
            "cellular_5g": bool(caps.get("cellular_5g", False)),
            "security_logs": bool(caps.get("security_logs", False)),
        },
        "source": ((asset.metadata_json or {}).get("router_info") or {}).get("source") if asset else None,
    }


@router_intel.get("/router/metrics")
def get_router_metrics(
    data_mode: DataMode = Query(default="live"),
    hours: int = Query(default=24, ge=1, le=168),
    ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if ctx.user.role == "viewer" and data_mode == "live":
        raise HTTPException(status_code=403, detail={"code": "FORBIDDEN", "message": "Viewers cannot access live router metrics."})
    cutoff = _utcnow() - timedelta(hours=hours)
    rows = db.scalars(
        select(InfraMetric)
        .where(
            InfraMetric.data_mode == data_mode,
            InfraMetric.metric_name.like("router_%"),
            InfraMetric.recorded_at >= cutoff,
        )
        .order_by(desc(InfraMetric.recorded_at))
        .limit(1000)
    ).all()
    items = [
        {
            "metric_name": m.metric_name,
            "metric_value": m.metric_value,
            "unit": m.unit,
            "recorded_at": m.recorded_at.isoformat(),
        }
        for m in reversed(rows)
    ]
    return {"items": items, "total": len(items)}


@router_intel.get("/router/devices")
def get_router_devices(
    data_mode: DataMode = Query(default="live"),
    ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if ctx.user.role == "viewer" and data_mode == "live":
        raise HTTPException(status_code=403, detail={"code": "FORBIDDEN", "message": "Viewers cannot access live router devices."})
    rows = db.scalars(
        select(NetworkDevice)
        .join(InfraAsset, InfraAsset.id == NetworkDevice.asset_id)
        .where(InfraAsset.data_mode == data_mode, InfraAsset.asset_type == "router")
        .order_by(desc(NetworkDevice.last_seen_at))
        .limit(500)
    ).all()
    items = []
    for d in rows:
        meta = d.metadata_json or {}
        if meta.get("source") != "router_authenticated":
            continue
        items.append(
            {
                "id": str(d.id),
                "mac_address": d.mac_address,
                "ip_address": d.ip_address,
                "ipv6_addresses": meta.get("ipv6_addresses") or [],
                "hostname": d.hostname,
                "vendor": d.vendor,
                "connection_type": meta.get("connection_type") or "unknown",
                "status": meta.get("neighbor_state") or d.status,
                "is_known": d.is_known,
                "first_seen_at": d.first_seen_at.isoformat(),
                "last_seen_at": d.last_seen_at.isoformat(),
            }
        )
    return {"items": items, "total": len(items)}


@router_intel.get("/router/events")
def get_router_events(
    data_mode: DataMode = Query(default="live"),
    ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if ctx.user.role == "viewer" and data_mode == "live":
        raise HTTPException(status_code=403, detail={"code": "FORBIDDEN", "message": "Viewers cannot access live router events."})
    rows = db.scalars(
        select(InfraIncident)
        .join(InfraAsset, InfraAsset.id == InfraIncident.asset_id)
        .where(InfraAsset.data_mode == data_mode, InfraAsset.asset_type == "router")
        .order_by(desc(InfraIncident.opened_at))
        .limit(100)
    ).all()
    return {
        "items": [
            {
                "id": str(i.id),
                "incident_type": i.incident_type,
                "severity": i.severity,
                "title": i.title,
                "summary": i.summary,
                "status": i.status,
                "category": (i.metadata_json or {}).get("category") or "operational",
                "event_category": (i.metadata_json or {}).get("event_category") or i.incident_type,
                "source": (i.metadata_json or {}).get("source") or "router",
                "occurrences": int((i.metadata_json or {}).get("occurrences") or 1),
                "original_timestamp": (i.metadata_json or {}).get("original_timestamp") or i.opened_at.isoformat(),
                "last_event_at": (i.metadata_json or {}).get("last_event_at") or i.opened_at.isoformat(),
                "opened_at": i.opened_at.isoformat(),
                "resolved_at": i.resolved_at.isoformat() if i.resolved_at else None,
            }
            for i in rows
        ],
        "total": len(rows),
    }

