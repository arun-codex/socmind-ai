"""SOCMind AI 6.0 — Advanced Network Access Control (NAC) API.

Implements:
- Honest native router capability registry (default: pending_discovery).
- Gateway & monitoring-workstation protection guards.
- Admin-only + CSRF + explicit confirmation + expiry + replay-proof nonce.
- Outbound authenticated edge-agent command channel (zero inbound ports).
- Reversible actions with previous_state snapshots & verified rollback.
- Auto-blocking is strictly DISABLED by default.
"""
from __future__ import annotations

import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from socmind_service.audit import record_audit
from socmind_service.db import get_db
from socmind_service.models import (
    InfraAsset,
    InfraCollector,
    NetworkAccessCapability,
    NetworkControlCommand,
    NetworkDevice,
    NetworkDeviceHistory,
    NetworkDevicePolicy,
)
from socmind_service.realtime import sse_broker
from socmind_service.routes_infra import _token_digest
from socmind_service.security import (
    AuthContext,
    get_request_id,
    require_admin,
    require_csrf,
    require_staff,
)

router_nac = APIRouter(prefix="/api/v1/nac", tags=["network-access-control"])

DEFAULT_CAPABILITIES: list[tuple[str, str]] = [
    ("mac_filtering", "Native MAC address filtering (allow/deny list)"),
    ("device_block", "Individual device block / unblock"),
    ("internet_pause", "Temporary internet pause per device"),
    ("access_schedule", "Scheduled internet access restrictions"),
    ("device_quarantine", "Isolated quarantine group or VLAN"),
    ("parental_control", "Parental control rules"),
    ("qos", "QoS / priority queue rules"),
    ("per_device_bandwidth_stats", "Per-device rx/tx byte counters"),
    ("per_device_bandwidth_limit", "Per-device bandwidth cap (kbps)"),
]

ACTION_TO_CAPABILITY: dict[str, str] = {
    "block": "device_block",
    "unblock": "device_block",
    "pause": "internet_pause",
    "resume": "internet_pause",
    "quarantine": "device_quarantine",
    "unquarantine": "device_quarantine",
    "schedule": "access_schedule",
    "bandwidth_limit": "per_device_bandwidth_limit",
}

PROTECTED_GATEWAY_IPS = {"192.168.1.1", "192.168.0.1"}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _err(status: int, code: str, message: str):
    raise HTTPException(status_code=status, detail={"code": code, "message": message})


def _auto_protect_reason(device: NetworkDevice) -> str | None:
    ip = (device.ip_address or "").strip()
    host = (device.hostname or "").lower()
    meta = device.metadata_json or {}
    if ip in PROTECTED_GATEWAY_IPS or "gateway" in host:
        return "Network gateway (auto-protected)"
    if meta.get("is_collector") or "kali" in host or "socmind" in host:
        return "Monitoring workstation / collector (auto-protected)"
    return None


def _get_or_create_policy(db: Session, device: NetworkDevice) -> NetworkDevicePolicy:
    pol = db.scalar(select(NetworkDevicePolicy).where(NetworkDevicePolicy.device_id == device.id))
    if pol is not None:
        return pol
    reason = _auto_protect_reason(device)
    pol = NetworkDevicePolicy(
        device_id=device.id,
        asset_id=device.asset_id,
        mac_address=device.mac_address,
        protected=reason is not None,
        protection_reason=reason,
        access_state="allowed",
        updated_at=_now(),
    )
    db.add(pol)
    db.flush()
    return pol


def _ensure_default_capabilities(db: Session, asset_id: uuid.UUID) -> list[NetworkAccessCapability]:
    existing = {
        c.capability_key: c
        for c in db.scalars(
            select(NetworkAccessCapability).where(NetworkAccessCapability.asset_id == asset_id)
        )
    }
    now = _now()
    for key, label in DEFAULT_CAPABILITIES:
        if key not in existing:
            row = NetworkAccessCapability(
                asset_id=asset_id,
                capability_key=key,
                status="pending_discovery",
                evidence_note=f"{label} — awaiting owner-authenticated router verification.",
                updated_at=now,
            )
            db.add(row)
            existing[key] = row
    db.flush()
    return [existing[k] for k, _ in DEFAULT_CAPABILITIES]


def _require_collector(db: Session, x_collector_token: str | None) -> InfraCollector:
    if not x_collector_token or not x_collector_token.startswith("smc_"):
        _err(401, "INVALID_COLLECTOR_TOKEN", "Valid scoped collector token required.")
    digest = _token_digest(x_collector_token)
    col = db.scalar(
        select(InfraCollector).where(InfraCollector.token_hash == digest).with_for_update()
    )
    if not col or not col.active:
        _err(401, "INVALID_COLLECTOR_TOKEN", "Invalid or revoked collector token.")
    if not secrets.compare_digest(col.token_hash, digest):
        _err(401, "INVALID_COLLECTOR_TOKEN", "Invalid collector token.")
    return col


def _policy_snapshot(pol: NetworkDevicePolicy) -> dict:
    return {
        "access_state": pol.access_state,
        "paused_until": pol.paused_until.isoformat() if pol.paused_until else None,
        "schedule_json": pol.schedule_json,
        "bandwidth_limit_kbps": pol.bandwidth_limit_kbps,
    }


def _cmd_to_dict(c: NetworkControlCommand) -> dict:
    return {
        "id": str(c.id),
        "asset_id": str(c.asset_id),
        "device_id": str(c.device_id),
        "mac_address": c.mac_address,
        "action": c.action,
        "payload_json": c.payload_json,
        "previous_state_json": c.previous_state_json,
        "expires_at": c.expires_at.isoformat(),
        "status": c.status,
        "confirmed_by_admin": c.confirmed_by_admin,
        "verification_note": c.verification_note,
        "rollback_of_id": str(c.rollback_of_id) if c.rollback_of_id else None,
        "created_at": c.created_at.isoformat(),
        "completed_at": c.completed_at.isoformat() if c.completed_at else None,
    }


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ProtectionPatch(StrictModel):
    protected: bool
    reason: str | None = Field(default=None, max_length=160)


class CreateCommandRequest(StrictModel):
    asset_id: uuid.UUID
    device_id: uuid.UUID
    action: Literal[
        "block",
        "unblock",
        "pause",
        "resume",
        "quarantine",
        "unquarantine",
        "schedule",
        "bandwidth_limit",
    ]
    confirm: bool = False
    expires_in_seconds: int = Field(default=300, ge=60, le=1800)
    duration_minutes: int | None = Field(default=None, ge=1, le=1440)
    schedule_json: dict | None = None
    bandwidth_limit_kbps: int | None = Field(default=None, ge=64, le=1_000_000)


class EdgePollRequest(StrictModel):
    asset_id: uuid.UUID


class EdgeReportRequest(StrictModel):
    asset_id: uuid.UUID
    command_id: uuid.UUID
    nonce: str = Field(min_length=16, max_length=64)
    status: Literal["verified", "failed", "unsupported", "rejected"]
    verification_note: str = Field(default="", max_length=400)


class CapabilityReportItem(StrictModel):
    capability_key: Literal[
        "mac_filtering",
        "device_block",
        "internet_pause",
        "access_schedule",
        "device_quarantine",
        "parental_control",
        "qos",
        "per_device_bandwidth_stats",
        "per_device_bandwidth_limit",
    ]
    status: Literal["supported", "unsupported", "pending_discovery"]
    evidence_note: str | None = Field(default=None, max_length=400)


class EdgeCapabilitiesRequest(StrictModel):
    asset_id: uuid.UUID
    capabilities: list[CapabilityReportItem] = Field(min_length=1, max_length=20)


@router_nac.get("/overview")
def nac_overview(
    asset_id: uuid.UUID | None = Query(default=None),
    data_mode: Literal["demo", "live"] = Query(default="live"),
    ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
):
    if data_mode == "live" and ctx.user.role == "viewer":
        _err(403, "FORBIDDEN", "Viewers cannot access live infrastructure control data.")

    asset: InfraAsset | None = None
    if asset_id is not None:
        asset = db.get(InfraAsset, asset_id)
        if not asset or asset.data_mode != data_mode:
            _err(404, "ASSET_NOT_FOUND", "Router asset not found.")
    else:
        asset = db.scalar(
            select(InfraAsset)
            .where(InfraAsset.data_mode == data_mode, InfraAsset.asset_type == "router", InfraAsset.enabled.is_(True))
            .order_by(InfraAsset.name)
            .limit(1)
        )

    if not asset:
        return {
            "asset": None,
            "auto_block_enabled": False,
            "capabilities": [],
            "devices": [],
            "commands": [],
        }

    caps = _ensure_default_capabilities(db, asset.id)
    cap_labels = dict(DEFAULT_CAPABILITIES)
    devices = list(
        db.scalars(
            select(NetworkDevice)
            .where(NetworkDevice.asset_id == asset.id)
            .order_by(NetworkDevice.last_seen_at.desc())
            .limit(200)
        )
    )
    device_rows = []
    for d in devices:
        pol = _get_or_create_policy(db, d)
        device_rows.append(
            {
                "id": str(d.id),
                "mac_address": d.mac_address,
                "ip_address": d.ip_address,
                "hostname": d.hostname,
                "vendor": d.vendor,
                "status": d.status,
                "is_known": d.is_known,
                "first_seen_at": d.first_seen_at.isoformat(),
                "last_seen_at": d.last_seen_at.isoformat(),
                "protected": pol.protected,
                "protection_reason": pol.protection_reason,
                "access_state": pol.access_state,
                "paused_until": pol.paused_until.isoformat() if pol.paused_until else None,
                "schedule_json": pol.schedule_json,
                "bandwidth_limit_kbps": pol.bandwidth_limit_kbps,
                "rx_bytes": pol.rx_bytes,
                "tx_bytes": pol.tx_bytes,
            }
        )

    cmds = list(
        db.scalars(
            select(NetworkControlCommand)
            .where(NetworkControlCommand.asset_id == asset.id)
            .order_by(NetworkControlCommand.created_at.desc())
            .limit(50)
        )
    )
    db.commit()

    return {
        "asset": {"id": str(asset.id), "name": asset.name, "asset_type": asset.asset_type, "data_mode": asset.data_mode},
        "auto_block_enabled": False,
        "capabilities": [
            {
                "capability_key": c.capability_key,
                "label": cap_labels.get(c.capability_key, c.capability_key),
                "status": c.status,
                "evidence_note": c.evidence_note,
                "verified_at": c.verified_at.isoformat() if c.verified_at else None,
            }
            for c in caps
        ],
        "devices": device_rows,
        "commands": [_cmd_to_dict(c) for c in cmds],
    }


@router_nac.get("/devices/{device_id}/history")
def device_history(
    device_id: uuid.UUID,
    ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
):
    device = db.get(NetworkDevice, device_id)
    if not device:
        _err(404, "DEVICE_NOT_FOUND", "Device not found.")
    asset = db.get(InfraAsset, device.asset_id)
    if asset and asset.data_mode == "live" and ctx.user.role == "viewer":
        _err(403, "FORBIDDEN", "Viewers cannot access live device history.")
    rows = list(
        db.scalars(
            select(NetworkDeviceHistory)
            .where(NetworkDeviceHistory.device_id == device_id)
            .order_by(NetworkDeviceHistory.recorded_at.desc())
            .limit(100)
        )
    )
    return {
        "device_id": str(device_id),
        "items": [
            {
                "id": str(r.id),
                "event_type": r.event_type,
                "ip_address": r.ip_address,
                "summary": r.summary,
                "recorded_at": r.recorded_at.isoformat(),
            }
            for r in rows
        ],
    }


@router_nac.patch("/devices/{device_id}/protection", dependencies=[Depends(require_csrf)])
def update_device_protection(
    device_id: uuid.UUID,
    body: ProtectionPatch,
    request: Request,
    ctx: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    device = db.get(NetworkDevice, device_id)
    if not device:
        _err(404, "DEVICE_NOT_FOUND", "Device not found.")
    pol = _get_or_create_policy(db, device)
    auto_reason = _auto_protect_reason(device)
    if not body.protected and auto_reason is not None:
        _err(403, "ESSENTIAL_DEVICE_PROTECTED", f"Cannot remove protection: {auto_reason}.")
    pol.protected = body.protected
    pol.protection_reason = body.reason if body.protected else None
    pol.updated_by = ctx.user.id
    pol.updated_at = _now()
    pol.version += 1
    db.add(
        NetworkDeviceHistory(
            device_id=device.id,
            asset_id=device.asset_id,
            event_type="protected" if body.protected else "unprotected",
            ip_address=device.ip_address,
            summary="Device protection enabled" if body.protected else "Device protection removed",
            actor_id=ctx.user.id,
            recorded_at=_now(),
        )
    )
    record_audit(
        db,
        actor_id=ctx.user.id,
        action="nac.protection_updated",
        target_type="network_device",
        target_id=str(device.id),
        request_id=get_request_id(request),
        outcome="success",
        change_summary={"protected": body.protected},
    )
    db.commit()
    return {"device_id": str(device.id), "protected": pol.protected, "protection_reason": pol.protection_reason}


@router_nac.post("/commands", status_code=201, dependencies=[Depends(require_csrf)])
def create_command(
    body: CreateCommandRequest,
    request: Request,
    ctx: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    if not body.confirm:
        _err(422, "CONFIRMATION_REQUIRED", "Explicit admin confirmation (confirm=true) is required.")

    asset = db.get(InfraAsset, body.asset_id)
    if not asset or not asset.enabled:
        _err(404, "ASSET_NOT_FOUND", "Enabled router asset not found.")
    device = db.get(NetworkDevice, body.device_id)
    if not device or device.asset_id != asset.id:
        _err(404, "DEVICE_NOT_FOUND", "Device does not belong to the specified asset.")

    pol = _get_or_create_policy(db, device)
    auto_reason = _auto_protect_reason(device)
    restrictive = body.action in ("block", "pause", "quarantine", "schedule", "bandwidth_limit")
    if restrictive and (pol.protected or auto_reason is not None):
        _err(
            403,
            "PROTECTED_DEVICE",
            f"Refusing to restrict protected device: {pol.protection_reason or auto_reason}.",
        )

    cap_key = ACTION_TO_CAPABILITY[body.action]
    caps = {c.capability_key: c for c in _ensure_default_capabilities(db, asset.id)}
    cap = caps.get(cap_key)
    if not cap or cap.status != "supported":
        state = cap.status if cap else "unsupported"
        _err(
            409,
            "UNSUPPORTED_CAPABILITY",
            f"Router capability '{cap_key}' is currently '{state}'. Action was NOT queued or simulated.",
        )

    payload: dict = {}
    if body.action == "pause":
        mins = body.duration_minutes or 30
        payload["duration_minutes"] = mins
    elif body.action == "schedule":
        if not body.schedule_json:
            _err(422, "SCHEDULE_REQUIRED", "schedule_json is required for scheduled restrictions.")
        payload["schedule_json"] = body.schedule_json
    elif body.action == "bandwidth_limit":
        if body.bandwidth_limit_kbps is None:
            _err(422, "LIMIT_REQUIRED", "bandwidth_limit_kbps is required for bandwidth_limit.")
        payload["bandwidth_limit_kbps"] = body.bandwidth_limit_kbps

    now = _now()
    cmd = NetworkControlCommand(
        asset_id=asset.id,
        device_id=device.id,
        mac_address=device.mac_address,
        action=body.action,
        payload_json=payload,
        previous_state_json=_policy_snapshot(pol),
        nonce=secrets.token_hex(24),
        expires_at=now + timedelta(seconds=body.expires_in_seconds),
        status="pending",
        requested_by=ctx.user.id,
        confirmed_by_admin=True,
        confirmed_at=now,
        created_at=now,
    )
    db.add(cmd)
    db.flush()
    record_audit(
        db,
        actor_id=ctx.user.id,
        action="nac.command_queued",
        target_type="network_control_command",
        target_id=str(cmd.id),
        request_id=get_request_id(request),
        outcome="success",
        change_summary={"action": body.action, "device_id": str(device.id), "mac": device.mac_address},
    )
    db.commit()
    return _cmd_to_dict(cmd)


@router_nac.post("/commands/{command_id}/rollback", status_code=201, dependencies=[Depends(require_csrf)])
def rollback_command(
    command_id: uuid.UUID,
    request: Request,
    ctx: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    orig = db.get(NetworkControlCommand, command_id)
    if not orig:
        _err(404, "COMMAND_NOT_FOUND", "Command not found.")
    if orig.status not in ("verified", "pending", "leased"):
        _err(409, "CANNOT_ROLLBACK", f"Cannot roll back command in status '{orig.status}'.")

    now = _now()
    if orig.status == "pending":
        orig.status = "rolled_back"
        orig.completed_at = now
        orig.verification_note = "Cancelled by admin before edge pickup."
        record_audit(
            db,
            actor_id=ctx.user.id,
            action="nac.command_cancelled",
            target_type="network_control_command",
            target_id=str(orig.id),
            request_id=get_request_id(request),
            outcome="success",
        )
        db.commit()
        return _cmd_to_dict(orig)

    pol = db.scalar(select(NetworkDevicePolicy).where(NetworkDevicePolicy.device_id == orig.device_id))
    rb = NetworkControlCommand(
        asset_id=orig.asset_id,
        device_id=orig.device_id,
        mac_address=orig.mac_address,
        action="rollback",
        payload_json={"restore_state": orig.previous_state_json},
        previous_state_json=_policy_snapshot(pol) if pol else {},
        nonce=secrets.token_hex(24),
        expires_at=now + timedelta(seconds=300),
        status="pending",
        requested_by=ctx.user.id,
        confirmed_by_admin=True,
        confirmed_at=now,
        rollback_of_id=orig.id,
        created_at=now,
    )
    db.add(rb)
    db.flush()
    record_audit(
        db,
        actor_id=ctx.user.id,
        action="nac.rollback_queued",
        target_type="network_control_command",
        target_id=str(rb.id),
        request_id=get_request_id(request),
        outcome="success",
        change_summary={"rollback_of": str(orig.id)},
    )
    db.commit()
    return _cmd_to_dict(rb)


@router_nac.post("/edge/poll")
def edge_poll_command(
    body: EdgePollRequest,
    x_collector_token: str | None = Header(default=None),
    db: Session = Depends(get_db),
):
    col = _require_collector(db, x_collector_token)
    if col.asset_id != body.asset_id:
        _err(403, "ASSET_SCOPE_MISMATCH", "Collector token is not scoped to this router asset.")
    now = _now()
    col.last_heartbeat_at = now

    # Expire overdue pending commands
    for stale in db.scalars(
        select(NetworkControlCommand).where(
            NetworkControlCommand.asset_id == body.asset_id,
            NetworkControlCommand.status.in_(("pending", "leased")),
            NetworkControlCommand.expires_at < now,
        )
    ):
        stale.status = "expired"
        stale.completed_at = now
        stale.verification_note = "Expired before verified completion."

    cmd = db.scalar(
        select(NetworkControlCommand)
        .where(
            NetworkControlCommand.asset_id == body.asset_id,
            NetworkControlCommand.status == "pending",
            NetworkControlCommand.expires_at >= now,
        )
        .order_by(NetworkControlCommand.created_at.asc())
        .limit(1)
        .with_for_update()
    )
    if not cmd:
        db.commit()
        return {"command": None}

    cmd.status = "leased"
    cmd.leased_at = now
    db.commit()
    return {
        "command": {
            "id": str(cmd.id),
            "nonce": cmd.nonce,
            "action": cmd.action,
            "mac_address": cmd.mac_address,
            "payload_json": cmd.payload_json,
            "expires_at": cmd.expires_at.isoformat(),
        }
    }


@router_nac.post("/edge/report")
def edge_report_result(
    body: EdgeReportRequest,
    request: Request,
    x_collector_token: str | None = Header(default=None),
    db: Session = Depends(get_db),
):
    col = _require_collector(db, x_collector_token)
    if col.asset_id != body.asset_id:
        _err(403, "ASSET_SCOPE_MISMATCH", "Collector token is not scoped to this router asset.")

    cmd = db.scalar(
        select(NetworkControlCommand)
        .where(NetworkControlCommand.id == body.command_id)
        .with_for_update()
    )
    if not cmd or cmd.asset_id != body.asset_id:
        _err(404, "COMMAND_NOT_FOUND", "Command not found for this asset.")
    if not secrets.compare_digest(cmd.nonce, body.nonce):
        _err(403, "NONCE_MISMATCH", "Command nonce mismatch (replay protection).")
    if cmd.status != "leased":
        _err(409, "INVALID_COMMAND_STATE", f"Command in status '{cmd.status}' cannot be reported again.")

    now = _now()
    if cmd.expires_at < now:
        cmd.status = "expired"
        cmd.completed_at = now
        cmd.verification_note = "Report arrived after command expiry."
        db.commit()
        _err(409, "COMMAND_EXPIRED", "Command expired before completion report.")

    cmd.status = body.status
    cmd.completed_at = now
    cmd.verification_note = body.verification_note[:400]

    if body.status == "verified":
        device = db.get(NetworkDevice, cmd.device_id)
        if device:
            pol = _get_or_create_policy(db, device)
            if cmd.action == "block":
                pol.access_state = "blocked"
            elif cmd.action in ("unblock", "resume", "unquarantine"):
                pol.access_state = "allowed"
                pol.paused_until = None
            elif cmd.action == "pause":
                mins = int(cmd.payload_json.get("duration_minutes") or 30)
                pol.access_state = "paused"
                pol.paused_until = now + timedelta(minutes=mins)
            elif cmd.action == "quarantine":
                pol.access_state = "quarantined"
            elif cmd.action == "schedule":
                pol.access_state = "scheduled"
                pol.schedule_json = cmd.payload_json.get("schedule_json")
            elif cmd.action == "bandwidth_limit":
                pol.bandwidth_limit_kbps = cmd.payload_json.get("bandwidth_limit_kbps")
            elif cmd.action == "rollback":
                restore = cmd.payload_json.get("restore_state") or {}
                pol.access_state = restore.get("access_state", "allowed")
                pol.schedule_json = restore.get("schedule_json")
                pol.bandwidth_limit_kbps = restore.get("bandwidth_limit_kbps")
                pol.paused_until = None
                if cmd.rollback_of_id:
                    orig = db.get(NetworkControlCommand, cmd.rollback_of_id)
                    if orig:
                        orig.status = "rolled_back"
            pol.updated_at = now
            pol.version += 1
            db.add(
                NetworkDeviceHistory(
                    device_id=device.id,
                    asset_id=device.asset_id,
                    event_type=cmd.action,
                    ip_address=device.ip_address,
                    summary=f"Verified router action: {cmd.action}",
                    actor_id=cmd.requested_by,
                    recorded_at=now,
                )
            )

    record_audit(
        db,
        actor_id=cmd.requested_by,
        action=f"nac.command_{body.status}",
        target_type="network_control_command",
        target_id=str(cmd.id),
        request_id=get_request_id(request),
        outcome="success" if body.status == "verified" else "failure",
        change_summary={"action": cmd.action, "status": body.status},
    )
    db.commit()
    sse_broker.publish_infra({"type": "nac_command_update", "asset_id": str(cmd.asset_id), "command_id": str(cmd.id)})
    return {"id": str(cmd.id), "status": cmd.status}


@router_nac.post("/edge/capabilities")
def edge_report_capabilities(
    body: EdgeCapabilitiesRequest,
    x_collector_token: str | None = Header(default=None),
    db: Session = Depends(get_db),
):
    col = _require_collector(db, x_collector_token)
    if col.asset_id != body.asset_id:
        _err(403, "ASSET_SCOPE_MISMATCH", "Collector token is not scoped to this router asset.")
    now = _now()
    existing = {c.capability_key: c for c in _ensure_default_capabilities(db, body.asset_id)}
    for item in body.capabilities:
        row = existing[item.capability_key]
        row.status = item.status
        row.evidence_note = item.evidence_note
        row.verified_at = now if item.status in ("supported", "unsupported") else None
        row.updated_at = now
    col.last_heartbeat_at = now
    db.commit()
    return {"updated": len(body.capabilities)}
