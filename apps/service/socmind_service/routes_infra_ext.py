"""SOCMind AI 4.0 — Phase 4.5 (Network), 4.6 (Endpoints), 4.7 (GitHub), and Metric Downsampling."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

import httpx
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from socmind_service.audit import record_audit
from socmind_service.config import get_settings
from socmind_service.db import get_db
from socmind_service.models import (
    EndpointSecurityEvent,
    GitHubRepositoryState,
    GitHubWebhookDelivery,
    InfraAsset,
    InfraCollector,
    InfraMetric,
    NetworkDevice,
)
from socmind_service.realtime import sse_broker
from socmind_service.routes_infra import (
    _check_infra_mode,
    _open_or_keep_incident,
    _require_collector,
    _utcnow,
    _validate_timestamp,
)
from socmind_service.security import (
    AuthContext,
    get_request_id,
    require_admin,
    require_analyst,
    require_csrf,
    require_staff,
)

router_infra_ext = APIRouter(prefix="/api/v1/infra", tags=["infrastructure-ext"])

DataMode = Literal["live", "demo"]


# ---------------------------------------------------------------------------
# Phase 4.5 — Wi-Fi & Network Monitoring
# ---------------------------------------------------------------------------


VIRTUAL_IFACE_PREFIXES = ("docker", "br-", "veth", "lo", "tailscale", "virbr", "tun", "tap")


def _is_virtual_iface(iface: str | None) -> bool:
    if not iface:
        return False
    low = iface.strip().lower()
    return any(low == p or low.startswith(p) for p in VIRTUAL_IFACE_PREFIXES)


def _is_virtual_device(ip_addr: str | None, meta: dict[str, Any] | None) -> bool:
    m = meta or {}
    if m.get("is_virtual") is True:
        return True
    if _is_virtual_iface(m.get("interface")):
        return True
    if m.get("source") == "local_neighbor_table" and ip_addr:
        if ip_addr.startswith(("172.17.", "172.18.", "172.19.", "172.20.", "172.21.", "127.")):
            return True
    return False


class NetworkDeviceItem(BaseModel):
    mac_address: str = Field(min_length=11, max_length=32)
    ip_address: str | None = Field(default=None, max_length=64)
    hostname: str | None = Field(default=None, max_length=160)
    vendor: str | None = Field(default=None, max_length=120)
    status: Literal["online", "stale", "unreachable", "offline", "unknown"] = "online"
    metadata_json: dict[str, Any] = Field(default_factory=dict)


class NetworkDeviceUpdateRequest(BaseModel):
    hostname: str | None = Field(default=None, max_length=160)
    is_known: bool | None = None


class NetworkIngestRequest(BaseModel):
    asset_id: uuid.UUID
    recorded_at: datetime
    interface: str | None = Field(default=None, max_length=48)
    gateway_up: bool | None = None
    gateway_latency_ms: float | None = Field(default=None, ge=0.0)
    packet_loss_pct: float | None = Field(default=None, ge=0.0, le=100.0)
    download_kbps: float | None = Field(default=None, ge=0.0)
    upload_kbps: float | None = Field(default=None, ge=0.0)
    wifi_info: dict[str, Any] = Field(default_factory=dict)
    capabilities: dict[str, bool] = Field(default_factory=dict)
    devices: list[NetworkDeviceItem] = Field(default_factory=list, max_length=512)


@router_infra_ext.post("/ingest/network")
def ingest_network(
    body: NetworkIngestRequest,
    collector: InfraCollector = Depends(_require_collector),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    ts = _validate_timestamp(body.recorded_at)
    asset = db.get(InfraAsset, body.asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail={"code": "ASSET_NOT_FOUND", "message": "Network asset not found."})
    if collector.asset_id and collector.asset_id != asset.id:
        raise HTTPException(
            status_code=403,
            detail={"code": "COLLECTOR_SCOPE_MISMATCH", "message": "Collector cannot write to another asset."},
        )

    new_devices = 0
    updated_devices = 0
    # Deduplicate by MAC within the same batch (e.g. dual-stack IPv4 + IPv6 neighbor entries)
    deduped_devices: dict[str, dict[str, Any]] = {}
    for d in body.devices:
        mac = d.mac_address.strip().lower()
        iface = (d.metadata_json or {}).get("interface") or body.interface
        is_v6 = bool(d.ip_address and ":" in d.ip_address)
        entry = deduped_devices.get(mac)
        if entry is None:
            meta = dict(d.metadata_json or {})
            if iface and not meta.get("interface"):
                meta["interface"] = iface
            if is_v6:
                meta["ipv6_addresses"] = [d.ip_address]
            deduped_devices[mac] = {"item": d, "meta": meta}
        else:
            if is_v6 and d.ip_address:
                v6s = list(entry["meta"].get("ipv6_addresses") or [])
                if d.ip_address not in v6s:
                    v6s.append(d.ip_address)
                entry["meta"]["ipv6_addresses"] = v6s[:6]
            prev: NetworkDeviceItem = entry["item"]
            prev_is_v4 = bool(prev.ip_address and ":" not in prev.ip_address)
            cur_is_v4 = bool(d.ip_address and ":" not in d.ip_address)
            if (cur_is_v4 and not prev_is_v4) or (d.status == "online" and prev.status != "online"):
                entry["item"] = d

    for mac, wrapped in deduped_devices.items():
        d = wrapped["item"]
        merged_meta = wrapped["meta"]
        is_virt = _is_virtual_device(d.ip_address, merged_meta)
        merged_meta["is_virtual"] = is_virt
        # Preserve fine-grained neighbor state in metadata_json while respecting ck_network_devices_status
        merged_meta["neighbor_state"] = d.status
        db_status = "online" if d.status == "online" else ("offline" if d.status in ("offline", "unreachable") else "unknown")
        existing = db.scalar(
            select(NetworkDevice).where(NetworkDevice.asset_id == asset.id, NetworkDevice.mac_address == mac)
        )
        if existing is None:
            dev = NetworkDevice(
                asset_id=asset.id,
                mac_address=mac,
                ip_address=d.ip_address,
                hostname=d.hostname,
                vendor=d.vendor,
                status=db_status,
                is_known=False,
                first_seen_at=ts,
                last_seen_at=ts,
                metadata_json=merged_meta,
            )
            db.add(dev)
            new_devices += 1
            # Only raise informational new-device incidents for real non-virtual devices
            if not is_virt:
                _open_or_keep_incident(
                    db,
                    asset_id=asset.id,
                    incident_type=f"new_device_{mac}",
                    severity="low",
                    title=f"New Wi-Fi/LAN device observed: {d.hostname or d.ip_address or mac}",
                    summary=f"MAC {mac} (IP {d.ip_address or 'unknown'}) seen on {merged_meta.get('interface') or asset.name}. Review and acknowledge if authorized.",
                    metadata={"mac_address": mac, "ip_address": d.ip_address, "hostname": d.hostname, "interface": merged_meta.get("interface")},
                )
        else:
            existing.ip_address = d.ip_address or existing.ip_address
            existing.hostname = d.hostname or existing.hostname
            existing.vendor = d.vendor or existing.vendor
            existing.status = db_status
            existing.last_seen_at = ts
            existing_meta = dict(existing.metadata_json or {})
            existing_meta.update(merged_meta)
            existing.metadata_json = existing_meta
            updated_devices += 1

    # Record operational network metrics (strictly separate from auth events)
    metric_pairs: list[tuple[str, float, str]] = []
    if body.gateway_latency_ms is not None:
        metric_pairs.append(("gateway_latency_ms", body.gateway_latency_ms, "ms"))
    if body.packet_loss_pct is not None:
        metric_pairs.append(("gateway_packet_loss_pct", body.packet_loss_pct, "%"))
    if body.download_kbps is not None:
        metric_pairs.append(("net_download_kbps", body.download_kbps, "kbps"))
    if body.upload_kbps is not None:
        metric_pairs.append(("net_upload_kbps", body.upload_kbps, "kbps"))
    wifi = body.wifi_info or {}
    if wifi.get("signal_dbm") is not None:
        metric_pairs.append(("wifi_signal_dbm", float(wifi["signal_dbm"]), "dBm"))
    if wifi.get("freq_mhz") is not None:
        metric_pairs.append(("wifi_freq_mhz", float(wifi["freq_mhz"]), "MHz"))
    if wifi.get("rx_bitrate_mbps") is not None:
        metric_pairs.append(("wifi_rx_bitrate_mbps", float(wifi["rx_bitrate_mbps"]), "Mbps"))
    if wifi.get("tx_bitrate_mbps") is not None:
        metric_pairs.append(("wifi_tx_bitrate_mbps", float(wifi["tx_bitrate_mbps"]), "Mbps"))
    if wifi.get("rx_bytes") is not None:
        metric_pairs.append(("wifi_rx_bytes", float(wifi["rx_bytes"]), "B"))
    if wifi.get("tx_bytes") is not None:
        metric_pairs.append(("wifi_tx_bytes", float(wifi["tx_bytes"]), "B"))
    now = _utcnow()
    for m_name, m_val, m_unit in metric_pairs:
        idem = hashlib.sha256(f"net|{asset.id}|{m_name}|{ts.isoformat()}".encode()).hexdigest()[:48]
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

    asset.last_seen_at = now
    asset.status = "offline" if body.gateway_up is False else "online"
    meta = dict(asset.metadata_json or {})
    if body.capabilities:
        meta["network_capabilities"] = body.capabilities
    if wifi:
        meta["wifi_info"] = {**wifi, "interface": body.interface or wifi.get("interface"), "updated_at": ts.isoformat()}
    asset.metadata_json = meta
    collector.last_heartbeat_at = now
    db.commit()
    sse_broker.publish_infra(
        {"type": "network_ingested", "asset_id": str(asset.id), "new_devices": new_devices, "at": now.isoformat()}
    )
    return {"new_devices": new_devices, "updated_devices": updated_devices}


@router_infra_ext.get("/networks/summary")
def get_network_summary(
    data_mode: DataMode = Query(default="live"),
    ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if ctx.user.role == "viewer" and data_mode == "live":
        raise HTTPException(status_code=403, detail={"code": "FORBIDDEN", "message": "Viewers cannot access live network data."})
    router_assets = db.scalars(
        select(InfraAsset)
        .where(InfraAsset.asset_type == "router", InfraAsset.data_mode == data_mode)
        .order_by(desc(InfraAsset.last_seen_at))
    ).all()
    devices = db.scalars(
        select(NetworkDevice)
        .join(InfraAsset, InfraAsset.id == NetworkDevice.asset_id)
        .where(InfraAsset.data_mode == data_mode)
    ).all()
    real_devs = [d for d in devices if not _is_virtual_device(d.ip_address, d.metadata_json)]
    virt_devs = [d for d in devices if _is_virtual_device(d.ip_address, d.metadata_json)]

    primary_wifi: dict[str, Any] | None = None
    capabilities: dict[str, Any] = {}
    asset_status = "unknown"
    last_seen: str | None = None
    asset_id_str: str | None = None
    for a in router_assets:
        meta = a.metadata_json or {}
        if meta.get("wifi_info") and primary_wifi is None:
            primary_wifi = meta["wifi_info"]
            capabilities = meta.get("network_capabilities") or {}
            asset_status = a.status
            last_seen = a.last_seen_at.isoformat() if a.last_seen_at else None
            asset_id_str = str(a.id)
    if primary_wifi is None and router_assets:
        a = router_assets[0]
        capabilities = (a.metadata_json or {}).get("network_capabilities") or {}
        asset_status = a.status
        last_seen = a.last_seen_at.isoformat() if a.last_seen_at else None
        asset_id_str = str(a.id)

    return {
        "data_mode": data_mode,
        "asset_id": asset_id_str,
        "status": asset_status,
        "last_seen_at": last_seen,
        "wifi_info": primary_wifi,
        "capabilities": capabilities,
        "counts": {
            "wifi_total": len(real_devs),
            "wifi_online": sum(1 for d in real_devs if (d.metadata_json or {}).get("neighbor_state", d.status) == "online"),
            "wifi_stale": sum(1 for d in real_devs if (d.metadata_json or {}).get("neighbor_state", d.status) == "stale"),
            "wifi_known": sum(1 for d in real_devs if d.is_known),
            "wifi_unknown": sum(1 for d in real_devs if not d.is_known),
            "virtual_excluded": len(virt_devs),
        },
        "disclaimer": "Local interface bandwidth and neighbor-table devices reflect observations from this host only, not total router bandwidth or complete Wi-Fi client inventory.",
    }


@router_infra_ext.get("/networks/devices")
def list_network_devices(
    asset_id: uuid.UUID | None = Query(default=None),
    data_mode: DataMode = Query(default="live"),
    exclude_virtual: bool = Query(default=False),
    interface: str | None = Query(default=None),
    ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if ctx.user.role == "viewer" and data_mode == "live":
        raise HTTPException(status_code=403, detail={"code": "FORBIDDEN", "message": "Viewers cannot access live network data."})
    stmt = (
        select(NetworkDevice)
        .join(InfraAsset, InfraAsset.id == NetworkDevice.asset_id)
        .where(InfraAsset.data_mode == data_mode)
        .order_by(desc(NetworkDevice.last_seen_at))
        .limit(500)
    )
    if asset_id:
        stmt = stmt.where(NetworkDevice.asset_id == asset_id)
    rows = db.scalars(stmt).all()
    items = []
    for d in rows:
        meta = d.metadata_json or {}
        is_virt = _is_virtual_device(d.ip_address, meta)
        dev_iface = meta.get("interface")
        if exclude_virtual and is_virt:
            continue
        if interface and dev_iface != interface:
            continue
        items.append(
            {
                "id": str(d.id),
                "asset_id": str(d.asset_id),
                "mac_address": d.mac_address,
                "ip_address": d.ip_address,
                "ipv6_addresses": meta.get("ipv6_addresses") or [],
                "hostname": d.hostname,
                "vendor": d.vendor,
                "interface": dev_iface,
                "is_virtual": is_virt,
                "status": meta.get("neighbor_state") or d.status,
                "is_known": d.is_known,
                "first_seen_at": d.first_seen_at.isoformat(),
                "last_seen_at": d.last_seen_at.isoformat(),
            }
        )
    return {"items": items, "total": len(items)}


@router_infra_ext.patch("/networks/devices/{device_id}", dependencies=[Depends(require_csrf)])
def update_network_device(
    device_id: uuid.UUID,
    body: NetworkDeviceUpdateRequest,
    request: Request,
    admin_ctx: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    dev = db.get(NetworkDevice, device_id)
    if dev is None:
        raise HTTPException(status_code=404, detail={"code": "DEVICE_NOT_FOUND", "message": "Network device not found."})
    if body.hostname is not None:
        dev.hostname = body.hostname.strip() or None
    if body.is_known is not None:
        dev.is_known = body.is_known
        if body.is_known:
            _resolve_open_incidents(db, asset_id=dev.asset_id, incident_type=f"new_device_{dev.mac_address}")
    record_audit(
        db,
        actor_id=admin_ctx.user.id,
        action="infra.network_device_updated",
        target_type="network_device",
        target_id=str(dev.id),
        outcome="ok",
        request_id=get_request_id(request),
        change_summary={"hostname": dev.hostname, "is_known": dev.is_known},
    )
    db.commit()
    return {"id": str(dev.id), "hostname": dev.hostname, "is_known": dev.is_known}


@router_infra_ext.post("/networks/devices/{device_id}/ack", dependencies=[Depends(require_csrf)])
def acknowledge_network_device(
    device_id: uuid.UUID,
    request: Request,
    admin_ctx: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    dev = db.get(NetworkDevice, device_id)
    if dev is None:
        raise HTTPException(status_code=404, detail={"code": "DEVICE_NOT_FOUND", "message": "Network device not found."})
    dev.is_known = True
    record_audit(
        db,
        actor_id=admin_ctx.user.id,
        action="infra.network_device_acknowledged",
        target_type="network_device",
        target_id=str(dev.id),
        request_id=get_request_id(request),
        outcome="ok",
        change_summary={"mac_address": dev.mac_address},
    )
    db.commit()
    return {"id": str(dev.id), "is_known": True}


# ---------------------------------------------------------------------------
# Phase 4.6 — Endpoint Security Events (strictly separate from infra_metrics)
# ---------------------------------------------------------------------------


class EndpointEventItem(BaseModel):
    event_type: str = Field(min_length=2, max_length=48)
    severity: Literal["info", "low", "medium", "high", "critical"] = "low"
    summary: str = Field(min_length=2, max_length=400)
    source_ip: str | None = Field(default=None, max_length=64)
    username: str | None = Field(default=None, max_length=120)
    recorded_at: datetime
    idempotency_key: str = Field(min_length=8, max_length=128)


class EndpointEventBatchRequest(BaseModel):
    asset_id: uuid.UUID
    events: list[EndpointEventItem] = Field(min_length=1, max_length=200)


@router_infra_ext.post("/ingest/endpoint-events")
def ingest_endpoint_events(
    body: EndpointEventBatchRequest,
    collector: InfraCollector = Depends(_require_collector),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    asset = db.get(InfraAsset, body.asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail={"code": "ASSET_NOT_FOUND", "message": "Endpoint asset not found."})
    if collector.asset_id and collector.asset_id != asset.id:
        raise HTTPException(
            status_code=403,
            detail={"code": "COLLECTOR_SCOPE_MISMATCH", "message": "Collector cannot write to another asset."},
        )

    accepted = 0
    duplicates = 0
    now = _utcnow()
    for ev in body.events:
        ts = _validate_timestamp(ev.recorded_at)
        if db.scalar(select(EndpointSecurityEvent.id).where(EndpointSecurityEvent.idempotency_key == ev.idempotency_key)):
            duplicates += 1
            continue
        db.add(
            EndpointSecurityEvent(
                asset_id=asset.id,
                collector_id=collector.id,
                event_type=ev.event_type.strip(),
                severity=ev.severity,
                summary=ev.summary.strip(),
                source_ip=ev.source_ip,
                username=ev.username,
                recorded_at=ts,
                ingested_at=now,
                idempotency_key=ev.idempotency_key,
            )
        )
        accepted += 1
    asset.last_seen_at = now
    collector.last_heartbeat_at = now
    db.flush()

    # Phase 4.9 deterministic detection: repeated failed SSH auth (>=5 from same IP in 5 min)
    cutoff_5m = now - timedelta(minutes=5)
    touched_ips = {ev.source_ip for ev in body.events if ev.event_type == "ssh_auth_failure" and ev.source_ip}
    for sip in touched_ips:
        fail_rows = db.scalars(
            select(EndpointSecurityEvent).where(
                EndpointSecurityEvent.asset_id == asset.id,
                EndpointSecurityEvent.event_type == "ssh_auth_failure",
                EndpointSecurityEvent.source_ip == sip,
                EndpointSecurityEvent.recorded_at >= cutoff_5m,
            )
        ).all()
        if len(fail_rows) >= 5:
            _open_or_keep_incident(
                db,
                asset_id=asset.id,
                incident_type=f"ssh_bruteforce_{sip}",
                severity="high",
                title=f"Repeated failed SSH auth from {sip} on {asset.name}",
                summary=(
                    f"{len(fail_rows)} failed SSH logins from {sip} in 5 minutes. "
                    "Remediation: verify source IP, enforce key-only SSH, and review UFW/NSG rules."
                ),
                metadata={"source_ip": sip, "failure_count": len(fail_rows), "category": "security"},
            )

    db.commit()
    if accepted:
        sse_broker.publish_infra(
            {"type": "endpoint_events_ingested", "asset_id": str(asset.id), "count": accepted, "at": now.isoformat()}
        )
    return {"accepted": accepted, "duplicates": duplicates}


@router_infra_ext.post("/incidents/{incident_id}/resolve", dependencies=[Depends(require_csrf)])
def resolve_infra_incident(
    incident_id: uuid.UUID,
    request: Request,
    ctx: AuthContext = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    from socmind_service.models import InfraIncident

    inc = db.get(InfraIncident, incident_id)
    if inc is None:
        raise HTTPException(status_code=404, detail={"code": "INCIDENT_NOT_FOUND", "message": "Incident not found."})
    now = _utcnow()
    inc.status = "resolved"
    inc.resolved_at = now
    record_audit(
        db,
        actor_id=ctx.user.id,
        action="infra.incident_resolved",
        target_type="infra_incident",
        target_id=str(inc.id),
        request_id=get_request_id(request),
        outcome="ok",
        change_summary={"incident_type": inc.incident_type},
    )
    db.commit()
    sse_broker.publish_infra({"type": "incident_resolved", "incident_id": str(inc.id), "at": now.isoformat()})
    return {"id": str(inc.id), "status": inc.status, "resolved_at": now.isoformat()}


@router_infra_ext.post("/collectors/check-stale", dependencies=[Depends(require_csrf)])
def check_stale_collectors(
    _ctx: AuthContext = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    now = _utcnow()
    stale_after = timedelta(minutes=5)
    opened = 0
    for c in db.scalars(select(InfraCollector).where(InfraCollector.active.is_(True))).all():
        if not c.asset_id:
            continue
        hb = c.last_heartbeat_at
        if hb is not None and hb.tzinfo is None:
            hb = hb.replace(tzinfo=timezone.utc)
        if hb is not None and (now - hb) > stale_after:
            _open_or_keep_incident(
                db,
                asset_id=c.asset_id,
                incident_type=f"collector_stale_{c.id}",
                severity="medium",
                title=f"Collector disconnected: {c.name}",
                summary=(
                    f"No heartbeat since {hb.isoformat()}. "
                    "Operational issue (not a cyberattack). Check systemd status and network connectivity."
                ),
                metadata={"collector_id": str(c.id), "category": "operational"},
            )
            opened += 1
    db.commit()
    return {"checked_at": now.isoformat(), "stale_flagged": opened}


@router_infra_ext.get("/endpoints/events")
def list_endpoint_events(
    asset_id: uuid.UUID | None = Query(default=None),
    data_mode: DataMode = Query(default="live"),
    limit: int = Query(default=100, ge=1, le=500),
    ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if ctx.user.role == "viewer" and data_mode == "live":
        raise HTTPException(status_code=403, detail={"code": "FORBIDDEN", "message": "Viewers cannot access live endpoint events."})
    stmt = (
        select(EndpointSecurityEvent)
        .join(InfraAsset, InfraAsset.id == EndpointSecurityEvent.asset_id)
        .where(InfraAsset.data_mode == data_mode)
        .order_by(desc(EndpointSecurityEvent.recorded_at))
        .limit(limit)
    )
    if asset_id:
        stmt = stmt.where(EndpointSecurityEvent.asset_id == asset_id)
    rows = db.scalars(stmt).all()
    return {
        "items": [
            {
                "id": str(r.id),
                "asset_id": str(r.asset_id),
                "event_type": r.event_type,
                "severity": r.severity,
                "summary": r.summary,
                "source_ip": r.source_ip,
                "username": r.username,
                "recorded_at": r.recorded_at.isoformat(),
            }
            for r in rows
        ],
        "total": len(rows),
    }


# ---------------------------------------------------------------------------
# Phase 4.7 — Read-Only GitHub Integration (polling + signed webhooks)
# ---------------------------------------------------------------------------


@router_infra_ext.get("/github/status")
def github_status(_ctx: AuthContext = Depends(require_staff)) -> dict[str, Any]:
    s = get_settings()
    return {
        "token_configured": bool(s.github_token.strip()),
        "webhook_secret_configured": bool(s.github_webhook_secret.strip()),
        "api_base": s.github_api_base,
        "read_only": True,
    }


@router_infra_ext.get("/github/repos")
def list_github_repos(
    data_mode: DataMode = Query(default="live"),
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    _check_infra_mode(_ctx, data_mode)
    assets = db.scalars(
        select(InfraAsset).where(InfraAsset.asset_type == "github_repo", InfraAsset.data_mode == data_mode)
    ).all()
    items = []
    for a in assets:
        st = db.scalar(select(GitHubRepositoryState).where(GitHubRepositoryState.asset_id == a.id))
        items.append(
            {
                "asset_id": str(a.id),
                "name": a.name,
                "repo_full_name": a.target,
                "status": a.status,
                "last_seen_at": a.last_seen_at.isoformat() if a.last_seen_at else None,
                "state": (
                    {
                        "default_branch": st.default_branch,
                        "last_commit_sha": st.last_commit_sha,
                        "last_commit_msg": st.last_commit_msg,
                        "last_commit_at": st.last_commit_at.isoformat() if st.last_commit_at else None,
                        "open_prs_count": st.open_prs_count,
                        "last_workflow_name": st.last_workflow_name,
                        "last_workflow_status": st.last_workflow_status,
                        "last_workflow_conclusion": st.last_workflow_conclusion,
                        "last_workflow_at": st.last_workflow_at.isoformat() if st.last_workflow_at else None,
                        "last_deployment_env": st.last_deployment_env,
                        "last_deployment_state": st.last_deployment_state,
                        "security_alerts_count": st.security_alerts_count,
                        "security_alerts_available": st.security_alerts_available,
                        "last_synced_at": st.last_synced_at.isoformat() if st.last_synced_at else None,
                    }
                    if st
                    else None
                ),
            }
        )
    return {"items": items, "total": len(items)}


@router_infra_ext.post("/github/repos/{asset_id}/sync", dependencies=[Depends(require_csrf)])
def sync_github_repo(
    asset_id: uuid.UUID,
    _ctx: AuthContext = Depends(require_analyst),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    s = get_settings()
    if not s.github_token.strip():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "code": "GITHUB_NOT_CONFIGURED",
                "message": "GITHUB_TOKEN is not configured on the backend server.",
            },
        )
    asset = db.get(InfraAsset, asset_id)
    if asset is None or asset.asset_type != "github_repo":
        raise HTTPException(status_code=404, detail={"code": "REPO_NOT_FOUND", "message": "GitHub repository asset not found."})

    repo = asset.target.strip().strip("/")
    headers = {
        "Authorization": f"Bearer {s.github_token.strip()}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "SOCMind-AI/4.0",
    }
    base = s.github_api_base.rstrip("/")
    with httpx.Client(timeout=httpx.Timeout(10.0, connect=5.0), follow_redirects=False) as client:
        r_repo = client.get(f"{base}/repos/{repo}", headers=headers)
        if r_repo.status_code != 200:
            raise HTTPException(
                status_code=502,
                detail={"code": "GITHUB_API_ERROR", "message": f"GitHub returned HTTP {r_repo.status_code}."},
            )
        repo_json = r_repo.json()

        r_commits = client.get(f"{base}/repos/{repo}/commits?per_page=1", headers=headers)
        commit_json = r_commits.json()[0] if r_commits.status_code == 200 and r_commits.json() else None

        r_prs = client.get(f"{base}/repos/{repo}/pulls?state=open&per_page=100", headers=headers)
        open_prs = len(r_prs.json()) if r_prs.status_code == 200 and isinstance(r_prs.json(), list) else None

        r_runs = client.get(f"{base}/repos/{repo}/actions/runs?per_page=1", headers=headers)
        runs = r_runs.json().get("workflow_runs", []) if r_runs.status_code == 200 else []
        wf = runs[0] if runs else None

        r_sec = client.get(f"{base}/repos/{repo}/dependabot/alerts?state=open&per_page=100", headers=headers)
        sec_avail = r_sec.status_code == 200 and isinstance(r_sec.json(), list)
        sec_count = len(r_sec.json()) if sec_avail else None

    st = db.scalar(select(GitHubRepositoryState).where(GitHubRepositoryState.asset_id == asset.id))
    if st is None:
        st = GitHubRepositoryState(asset_id=asset.id, repo_full_name=repo)
        db.add(st)
    now = _utcnow()
    st.default_branch = repo_json.get("default_branch")
    if commit_json:
        st.last_commit_sha = str(commit_json.get("sha", ""))[:12]
        st.last_commit_msg = str((commit_json.get("commit") or {}).get("message", "")).splitlines()[0][:240]
        dt_str = ((commit_json.get("commit") or {}).get("author") or {}).get("date")
        if dt_str:
            st.last_commit_at = datetime.fromisoformat(dt_str.replace("Z", "+00:00"))
    st.open_prs_count = open_prs
    if wf:
        st.last_workflow_name = str(wf.get("name", ""))[:160]
        st.last_workflow_status = str(wf.get("status", ""))[:40]
        st.last_workflow_conclusion = wf.get("conclusion")
        if wf.get("updated_at"):
            st.last_workflow_at = datetime.fromisoformat(str(wf["updated_at"]).replace("Z", "+00:00"))
    st.security_alerts_available = sec_avail
    st.security_alerts_count = sec_count
    st.last_synced_at = now
    asset.last_seen_at = now
    asset.status = "degraded" if (wf and wf.get("conclusion") == "failure") else "online"
    db.commit()
    return {"synced": True, "repo": repo, "security_alerts_available": sec_avail, "last_synced_at": now.isoformat()}


@router_infra_ext.post("/github/webhook")
async def github_webhook(
    request: Request,
    x_hub_signature_256: str | None = Header(default=None, alias="X-Hub-Signature-256"),
    x_github_event: str | None = Header(default=None, alias="X-GitHub-Event"),
    x_github_delivery: str | None = Header(default=None, alias="X-GitHub-Delivery"),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    s = get_settings()
    secret = s.github_webhook_secret.strip()
    if not secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"code": "WEBHOOK_NOT_CONFIGURED", "message": "GITHUB_WEBHOOK_SECRET is not configured."},
        )
    raw = await request.body()
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()
    if not x_hub_signature_256 or not hmac.compare_digest(expected, x_hub_signature_256):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "INVALID_SIGNATURE", "message": "Webhook signature verification failed."},
        )
    if not x_github_delivery:
        raise HTTPException(status_code=400, detail={"code": "MISSING_DELIVERY_ID", "message": "Missing X-GitHub-Delivery."})
    if db.get(GitHubWebhookDelivery, x_github_delivery) is not None:
        return {"ok": True, "duplicate": True}

    payload = json.loads(raw.decode("utf-8") or "{}")
    repo_name = (payload.get("repository") or {}).get("full_name")
    db.add(
        GitHubWebhookDelivery(
            delivery_id=x_github_delivery[:128],
            event_type=(x_github_event or "unknown")[:64],
            repo_full_name=str(repo_name)[:180] if repo_name else None,
            received_at=_utcnow(),
        )
    )
    db.commit()
    sse_broker.publish_infra(
        {"type": "github_webhook", "event": x_github_event or "unknown", "repo": repo_name, "at": _utcnow().isoformat()}
    )
    return {"ok": True, "duplicate": False, "event": x_github_event}


# ---------------------------------------------------------------------------
# Downsampled Time-Series Metrics (for efficient Recharts rendering)
# ---------------------------------------------------------------------------


@router_infra_ext.get("/metrics/series")
def metrics_series(
    asset_id: uuid.UUID,
    metric_name: str,
    hours: int = Query(default=24, ge=1, le=720),
    bucket_minutes: int = Query(default=5, ge=1, le=120),
    data_mode: DataMode = Query(default="live"),
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    _check_infra_mode(_ctx, data_mode)
    since = _utcnow() - timedelta(hours=hours)
    rows = db.scalars(
        select(InfraMetric)
        .where(
            InfraMetric.asset_id == asset_id,
            InfraMetric.metric_name == metric_name,
            InfraMetric.data_mode == data_mode,
            InfraMetric.recorded_at >= since,
        )
        .order_by(desc(InfraMetric.recorded_at))
        .limit(20000)
    ).all()
    rows = list(reversed(rows))
    bucket_sec = bucket_minutes * 60
    buckets: dict[int, list[float]] = defaultdict(list)
    unit = rows[0].unit if rows else ""
    for r in rows:
        ts = r.recorded_at.replace(tzinfo=timezone.utc) if r.recorded_at.tzinfo is None else r.recorded_at
        b = int(ts.timestamp()) // bucket_sec * bucket_sec
        buckets[b].append(r.metric_value)
    series = [
        {
            "timestamp": datetime.fromtimestamp(b, tz=timezone.utc).isoformat(),
            "avg": round(sum(vals) / len(vals), 2),
            "min": round(min(vals), 2),
            "max": round(max(vals), 2),
            "samples": len(vals),
        }
        for b, vals in sorted(buckets.items())
    ]
    return {"asset_id": str(asset_id), "metric_name": metric_name, "unit": unit, "points": series}


@router_infra_ext.get("/websites/{asset_id}/checks")
def list_website_checks(
    asset_id: uuid.UUID,
    hours: int = Query(default=24, ge=1, le=720),
    limit: int = Query(default=120, ge=1, le=500),
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    from socmind_service.models import WebsiteCheck

    asset = db.get(InfraAsset, asset_id)
    _check_infra_mode(_ctx, asset.data_mode if asset else None)
    since = _utcnow() - timedelta(hours=hours)
    rows = db.scalars(
        select(WebsiteCheck)
        .where(WebsiteCheck.asset_id == asset_id, WebsiteCheck.checked_at >= since)
        .order_by(desc(WebsiteCheck.checked_at))
        .limit(limit)
    ).all()
    rows = list(reversed(rows))
    return {
        "asset_id": str(asset_id),
        "items": [
            {
                "checked_at": r.checked_at.isoformat(),
                "is_up": r.is_up,
                "status_code": r.status_code,
                "response_time_ms": r.response_time_ms,
                "tls_days_remaining": r.tls_days_remaining,
                "error_message": r.error_message,
            }
            for r in rows
        ],
        "total": len(rows),
    }


@router_infra_ext.get("/timeline")
def unified_infra_timeline(
    data_mode: DataMode = Query(default="live"),
    limit: int = Query(default=50, ge=1, le=200),
    _ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    from socmind_service.models import InfraIncident, WebsiteCheck

    _check_infra_mode(_ctx, data_mode)
    events: list[dict[str, Any]] = []
    assets = {a.id: a for a in db.scalars(select(InfraAsset).where(InfraAsset.data_mode == data_mode)).all()}
    if not assets:
        return {"items": [], "total": 0, "data_mode": data_mode}
    asset_ids = list(assets.keys())

    for inc in db.scalars(
        select(InfraIncident)
        .where(InfraIncident.asset_id.in_(asset_ids))
        .order_by(desc(InfraIncident.opened_at))
        .limit(limit)
    ).all():
        a = assets.get(inc.asset_id)
        events.append(
            {
                "id": f"inc-{inc.id}",
                "kind": "incident",
                "severity": inc.severity,
                "title": inc.title,
                "summary": inc.summary,
                "asset_name": a.name if a else str(inc.asset_id),
                "asset_type": a.asset_type if a else "unknown",
                "status": inc.status,
                "timestamp": inc.opened_at.isoformat(),
            }
        )

    for ev in db.scalars(
        select(EndpointSecurityEvent)
        .where(EndpointSecurityEvent.asset_id.in_(asset_ids))
        .order_by(desc(EndpointSecurityEvent.recorded_at))
        .limit(limit)
    ).all():
        a = assets.get(ev.asset_id)
        events.append(
            {
                "id": f"ep-{ev.id}",
                "kind": "endpoint_event",
                "severity": ev.severity,
                "title": ev.event_type,
                "summary": ev.summary,
                "asset_name": a.name if a else str(ev.asset_id),
                "asset_type": a.asset_type if a else "endpoint",
                "status": "recorded",
                "timestamp": ev.recorded_at.isoformat(),
            }
        )

    for chk in db.scalars(
        select(WebsiteCheck)
        .where(WebsiteCheck.asset_id.in_(asset_ids))
        .order_by(desc(WebsiteCheck.checked_at))
        .limit(min(limit, 30))
    ).all():
        a = assets.get(chk.asset_id)
        events.append(
            {
                "id": f"web-{chk.id}",
                "kind": "website_check",
                "severity": "info" if chk.is_up else "high",
                "title": f"{'UP' if chk.is_up else 'DOWN'}: {a.name if a else chk.url}",
                "summary": f"HTTP {chk.status_code if chk.status_code is not None else 'ERR'} · {chk.response_time_ms or 0} ms",
                "asset_name": a.name if a else chk.url,
                "asset_type": "website",
                "status": "ok" if chk.is_up else "down",
                "timestamp": chk.checked_at.isoformat(),
            }
        )

    events.sort(key=lambda x: x["timestamp"], reverse=True)
    return {"items": events[:limit], "total": len(events[:limit]), "data_mode": data_mode}
