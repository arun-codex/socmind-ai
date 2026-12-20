"""Scoped, deterministic edge review ingestion; never treats metadata as attack proof."""
from __future__ import annotations
import hashlib
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Literal
from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, AwareDatetime, model_validator
from sqlalchemy import select, func
from sqlalchemy.orm import Session
from socmind_service.audit import record_audit
from socmind_service.db import get_db
from socmind_service.models import Alert, Asset, EdgeIntelEpisode, EdgeIntelSource, InfraAsset, Incident, LogSource, User
from socmind_service.realtime import sse_broker
from socmind_service.security import AuthContext, get_request_id, require_admin, require_csrf

router_edge = APIRouter(prefix="/api/v1/edge-intelligence", tags=["edge-intelligence"])
RULES = {
    "download_kbps": ("Unusual local download throughput", 25),
    "upload_kbps": ("Unusual local upload throughput", 25),
    "gateway_latency_ms": ("Sustained gateway latency", 45),
    "gateway_packet_loss_pct": ("Sustained gateway packet loss", 45),
    "signal_dbm": ("Local Wi-Fi signal degradation", 25),
    "newly_observed_devices": ("Newly observed device review", 25),
    "security_activity": ("Router security activity review", 50),
    "correlated_security_activity": ("Correlated router security activity review", 75),
    "wan_gateway_context": ("Gateway and router operational event overlap", 45),
}
METRICS = {"download_kbps","upload_kbps","gateway_latency_ms","gateway_packet_loss_pct","signal_dbm"}


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


class Enroll(Strict):
    asset_id: uuid.UUID


class Evidence(Strict):
    metric: str | None = Field(None, max_length=40)
    value: float | None = Field(None, ge=-130, le=1e12)
    reason: Literal["absolute_threshold","baseline_deviation"] | None = None
    baseline_samples: int | None = Field(None, ge=0, le=120)
    distinct_events: int | None = Field(None, ge=0, le=10000)
    window_seconds: Literal[300] | None = None
    categories: dict[Literal["firewall","remote_mgmt"], int] | None = None
    repeated_new_observations: int | None = Field(None, ge=1, le=512)
    scope: Literal["local_neighbor_cache"] | None = None
    gateway_findings: int | None = Field(None, ge=1, le=2)
    router_operational_events: int | None = Field(None, ge=1, le=10000)
    attribution: Literal["temporal overlap only"] | None = None


class Finding(Strict):
    asset_id: uuid.UUID
    rule: Literal["download_kbps","upload_kbps","gateway_latency_ms","gateway_packet_loss_pct","signal_dbm",
                  "newly_observed_devices","security_activity","correlated_security_activity","wan_gateway_context"]
    opened_at: AwareDatetime
    observed_at: AwareDatetime
    evidence: Evidence

    @model_validator(mode="after")
    def validate_evidence(self):
        e, r = self.evidence, self.rule
        supplied = set(e.model_dump(exclude_none=True))
        if r in METRICS:
            if supplied != {"metric","value","reason","baseline_samples"} or e.metric != r:
                raise ValueError("Metric evidence mismatch")
            if (r=="signal_dbm" and not -130<=e.value<=0) or (r!="signal_dbm" and e.value<0) or (r=="gateway_packet_loss_pct" and e.value>100):
                raise ValueError("Invalid measurement")
            if e.reason=="baseline_deviation" and e.baseline_samples<12:
                raise ValueError("Insufficient baseline")
            if e.reason=="absolute_threshold" and not (
                (r=="gateway_latency_ms" and e.value>=50) or
                (r=="gateway_packet_loss_pct" and e.value>=30) or
                (r=="signal_dbm" and e.value<=-80)):
                raise ValueError("Absolute threshold not met")
        elif r in ("security_activity","correlated_security_activity"):
            if supplied != {"distinct_events","window_seconds","categories"}:
                raise ValueError("Security metadata evidence required")
            counts = e.categories
            if any(n<0 or n>10000 for n in counts.values()) or sum(counts.values())!=e.distinct_events:
                raise ValueError("Inconsistent event counts")
            if e.distinct_events<3 or (r.startswith("correlated") and min(counts.get("firewall",0),counts.get("remote_mgmt",0))<2):
                raise ValueError("Insufficient correlation evidence")
        elif r=="newly_observed_devices":
            if supplied != {"repeated_new_observations","scope"}:
                raise ValueError("Device observation evidence required")
        elif supplied != {"gateway_findings","router_operational_events","window_seconds","attribution"}:
            raise ValueError("Operational context evidence required")
        return self


def now_utc():
    return datetime.now(timezone.utc)


def fail(status, message):
    raise HTTPException(status_code=status, detail={"code":"EDGE_INTEL_REJECTED","message":message})


@router_edge.post("/enroll", status_code=201, dependencies=[Depends(require_csrf)])
def enroll(body: Enroll, request: Request, ctx: AuthContext=Depends(require_admin), db: Session=Depends(get_db)):
    asset = db.get(InfraAsset, body.asset_id)
    if not asset or not asset.enabled or asset.asset_type not in ("router","vm","endpoint"):
        fail(422,"Enabled local network or host asset required.")
    token="sme_"+secrets.token_urlsafe(32)
    source=EdgeIntelSource(data_mode=asset.data_mode,asset_id=asset.id,owner_id=ctx.user.id,token_hash=hashlib.sha256(token.encode()).digest())
    db.add(source)
    db.flush()
    record_audit(db,actor_id=ctx.user.id,action="edge_intel.enrolled",target_type="edge_intel_source",
                 target_id=str(source.id),request_id=get_request_id(request),outcome="success",
                 change_summary={"asset_id":str(asset.id)})
    db.commit()
    return {"id":str(source.id),"asset_id":str(asset.id),"token":token}


@router_edge.post("/sources/{source_id}/revoke", dependencies=[Depends(require_csrf)])
def revoke(source_id: uuid.UUID, request: Request, ctx: AuthContext=Depends(require_admin),db: Session=Depends(get_db)):
    source=db.scalar(select(EdgeIntelSource).where(EdgeIntelSource.id==source_id).with_for_update())
    if not source:
        fail(404,"Source not found.")
    source.active=False
    record_audit(db,actor_id=ctx.user.id,action="edge_intel.revoked",target_type="edge_intel_source",
                 target_id=str(source.id),request_id=get_request_id(request),outcome="success")
    db.commit()
    return {"active":False}


@router_edge.post("/ingest")
def ingest(body: Finding, request: Request, x_edge_token: str | None=Header(None), db: Session=Depends(get_db)):
    if not x_edge_token or not x_edge_token.startswith("sme_") or len(x_edge_token)!=47:
        fail(401,"Valid dedicated edge token required.")
    digest=hashlib.sha256(x_edge_token.encode()).digest()
    # Serialize episodes and revocation on their source row; PG transaction lock.
    source=db.scalar(select(EdgeIntelSource).where(EdgeIntelSource.token_hash==digest).with_for_update())
    if not source or not source.active or not secrets.compare_digest(source.token_hash,digest):
        fail(401,"Invalid or revoked edge token.")
    if source.asset_id!=body.asset_id:
        fail(403,"Edge token asset scope mismatch.")
    asset=db.scalar(select(InfraAsset).where(InfraAsset.id==source.asset_id).with_for_update())
    owner=db.get(User,source.owner_id)
    if not asset or not asset.enabled or asset.data_mode!=source.data_mode or not owner or not owner.active or owner.pending_approval or owner.role not in ("admin","analyst"):
        fail(403,"Asset or enrolled case owner unavailable.")
    now=now_utc()
    opened, observed=body.opened_at.astimezone(timezone.utc),body.observed_at.astimezone(timezone.utc)
    if observed>now+timedelta(seconds=30) or observed<now-timedelta(minutes=10) or opened>observed or opened<now-timedelta(days=7):
        fail(422,"Observation timestamp outside accepted window.")
    group="security_activity" if body.rule=="correlated_security_activity" else body.rule
    key=(source.id,group,opened)
    episode=db.get(EdgeIntelEpisode,key)
    title,risk=RULES[body.rule]
    if episode and observed<=episode.last_observed_at:
        if db.get(Alert,episode.alert_id).data_mode!=asset.data_mode:
            fail(409,"Asset data mode changed; enroll a new source.")
        return {"alert_id":str(episode.alert_id),"duplicate":True}
    # No attacker IP or login event is inferred. The legacy non-null INET
    # column uses the unspecified sentinel, explicitly labeled in facts/UI.
    facts={"edge_intelligence":True,"edge_title":title,"source_label":"Local observation (no attacker IP)",
           "scope":"local_interface_only","edge_asset_name":asset.name,"review_only":True,"mitre_attack":[],
           "mitre_reason":"Aggregate observations do not establish an ATT&CK technique.",
           "edge_evidence":body.evidence.model_dump(exclude_none=True),
           "edge_observed_at":observed.isoformat(),"edge_opened_at":opened.isoformat(),
           "ml_status":"rules_only","score_breakdown":{"strongest_rule":body.rule,"strongest_points":risk,
           "breadth_bonus":0,"asset_bonus":0,"volume_bonus":0,"ml_adjustment":0}}
    if episode:
        alert=db.scalar(select(Alert).where(Alert.id==episode.alert_id).with_for_update())
        if alert.data_mode!=asset.data_mode:
            fail(409,"Asset data mode changed; enroll a new source.")
        episode.last_observed_at=observed
        # Analyst verdict and historical peak evidence are immutable to routine
        # review updates. Only a higher-priority finding changes an active alert.
        changed=alert.state not in ("resolved","false_positive") and risk>alert.risk
        if changed:
            alert.risk=risk
            alert.rule_points=risk
            alert.rule_ids=[body.rule]
            alert.facts=facts
            alert.version+=1
            alert.updated_at=now
    else:
        count=db.scalar(select(func.count()).select_from(EdgeIntelEpisode).where(
            EdgeIntelEpisode.source_id==source.id,EdgeIntelEpisode.opened_at>=now-timedelta(hours=1))) or 0
        if count>=60:
            fail(429,"New episode capacity reached.")
        # Separate log source per logical rule group avoids the legacy
        # per-source/window uniqueness collision without inventing timestamps.
        name=f"edge:{source.id.hex}:{group}:{asset.data_mode}"
        log=db.scalar(select(LogSource).where(LogSource.name==name))
        if log is None:
            log=LogSource(name=name,source_type="ingest_api",data_mode=asset.data_mode,
                          status="connected",enabled=True,created_by=source.owner_id,
                          config_json={"edge_intelligence":True})
            db.add(log)
            db.flush()
        ref="edge-"+asset.id.hex
        if db.get(Asset,ref) is None:
            db.add(Asset(asset_ref=ref,critical=False))
            db.flush()
        alert=Alert(source_id=log.id,source_ip="0.0.0.0",asset_ref=ref,window_start=opened,
                    rule_ids=[body.rule],rule_version="edge-5.9",facts=facts,critical_snapshot=False,
                    rule_points=risk,risk=risk,state="new",version=1,data_mode=asset.data_mode,
                    created_at=now,updated_at=now)
        db.add(alert)
        db.flush()
        db.add(EdgeIntelEpisode(source_id=source.id,group_key=group,opened_at=opened,last_observed_at=observed,alert_id=alert.id))
        changed=True
    if changed and risk>=70 and alert.state=="new" and alert.incident_id is None:
        case=Incident(title=title,owner_id=source.owner_id,state="open",data_mode=asset.data_mode)
        db.add(case)
        db.flush()
        alert.owner_id=source.owner_id
        alert.incident_id=case.id
        alert.state="escalated"
        alert.version+=1
    source.last_seen_at=now
    if changed:
        record_audit(db,actor_id=None,action="edge_intel.review_updated",target_type="alert",
                     target_id=str(alert.id),request_id=get_request_id(request),outcome="success",
                     change_summary={"source_id":str(source.id),"rule":body.rule,"risk":risk,"review_only":True})
    db.commit()
    if changed:
        db.refresh(alert)
        # Existing authenticated stream and dashboard refresh notification.
        sse_broker.publish_infra({"type":"edge_intel_alert","data_mode":alert.data_mode,"alert_id":str(alert.id)})
    return {"alert_id":str(alert.id),"incident_id":str(alert.incident_id) if alert.incident_id else None,
            "changed":changed,"duplicate":False,"risk":alert.risk}
