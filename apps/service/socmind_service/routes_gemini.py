"""Phase 3.8 Gemini Copilot endpoints: /copilot/preview, /copilot/ask, and /admin/copilot/status."""

from __future__ import annotations

import hashlib
import uuid
from typing import Any, Literal

import httpx
from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from socmind_service.audit import record_audit
from socmind_service.config import get_settings
from socmind_service.db import get_db, get_session_factory
from socmind_service.gemini_adapter import call_gemini_interaction
from socmind_service.gemini_policy import (
    IntentType,
    LangType,
    LevelType,
    build_approved_summary,
    build_local_explanation,
    check_alert_provenance,
    compute_alert_facts,
    consume_preview_token,
    gemini_config_status,
    get_daily_cloud_calls_used,
    issue_preview_token,
    release_cloud_slot,
    resolve_gemini_api_key,
    runtime_state,
    summary_digest,
    try_reserve_cloud_slot,
)
from socmind_service.models import AIUsage, Alert, CopilotConversation, Event, AlertEvent, User
from socmind_service.security import (
    AuthContext,
    api_error,
    get_request_id,
    rate_limiter,
    require_admin,
    require_csrf,
)

router_gemini = APIRouter(prefix="/api/v1", tags=["gemini"])

# Optional injected AsyncBaseTransport strictly for offline tests (never set in production)
_test_transport: httpx.AsyncBaseTransport | None = None


def set_test_transport(transport: httpx.AsyncBaseTransport | None) -> None:
    global _test_transport
    _test_transport = transport


class StrictGeminiIn(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CopilotPreviewIn(StrictGeminiIn):
    alert_id: uuid.UUID
    alert_version: int = Field(ge=1)
    conversation_id: uuid.UUID | None = None
    intent: IntentType = "next_check"
    language: LangType = "en"
    level: LevelType = "beginner"


class CopilotAskIn(StrictGeminiIn):
    alert_id: uuid.UUID
    alert_version: int = Field(ge=1)
    conversation_id: uuid.UUID | None = None
    intent: IntentType = "next_check"
    language: LangType = "en"
    level: LevelType = "beginner"
    mode: Literal["local", "gemini"] = "local"
    preview_token: str | None = Field(default=None, max_length=128)
    client_request_id: str = Field(min_length=4, max_length=64)


def _check_conversation_owner(db: Session, conv_id: uuid.UUID | None, user: User, request: Request) -> None:
    if conv_id is None:
        return
    conv = db.get(CopilotConversation, conv_id)
    if conv is None or conv.user_id != user.id:
        raise api_error(403, "FORBIDDEN", "Conversation not accessible.", request)


def _evidence_links(alert: Alert, events: list[Event]) -> list[dict[str, str]]:
    links: list[dict[str, str]] = [
        {"ref_type": "alert", "ref_id": str(alert.id), "label": f"Alert ({alert.risk})"}
    ]
    for rid in alert.rule_ids or []:
        links.append({"ref_type": "rule", "ref_id": rid, "label": rid})
    for ev in events[:6]:
        links.append({"ref_type": "event", "ref_id": ev.event_ref, "label": ev.event_ref})
    return links


def _remaining_allowance(db: Session) -> dict[str, int]:
    settings = get_settings()
    daily_used = get_daily_cloud_calls_used(db)
    with runtime_state._lock:
        run_used = runtime_state.run_calls_used
    return {
        "run_cap": settings.gemini_max_calls_per_run,
        "run_used": run_used,
        "run_remaining": max(0, settings.gemini_max_calls_per_run - run_used),
        "daily_cap": settings.gemini_max_calls_per_day,
        "daily_used": daily_used,
        "daily_remaining": max(0, settings.gemini_max_calls_per_day - daily_used),
    }


def _reauthorize_post_await(user_id: uuid.UUID, alert_id: uuid.UUID, expected_version: int) -> tuple[bool, str]:
    """Fresh DB session re-check after awaiting provider: verify user active, alert exists & version unchanged."""
    SessionLocal = get_session_factory()
    with SessionLocal() as db:
        u = db.get(User, user_id)
        if u is None or not u.active:
            return False, "access_revoked"
        al = db.get(Alert, alert_id)
        if al is None:
            return False, "alert_missing"
        if al.version != expected_version:
            return False, "alert_version_changed"
        ok_prov, prov_reason = check_alert_provenance(db, al)
        if not ok_prov:
            return False, prov_reason or "provenance_invalid"
    return True, "ok"


@router_gemini.post("/copilot/preview")
def preview_copilot(
    body: CopilotPreviewIn,
    request: Request,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Zero-cloud-call local preview showing the exact minimized summary eligible for Google Gemini."""
    settings = get_settings()
    rid = get_request_id(request)
    _check_conversation_owner(db, body.conversation_id, ctx.user, request)

    alert = db.get(Alert, body.alert_id)
    if alert is None:
        raise api_error(404, "NOT_FOUND", "Alert not found.", request)
    if alert.version != body.alert_version:
        raise api_error(409, "STALE_ALERT", "Alert version changed. Refresh before previewing.", request)

    facts, _ev_rows, allowed_checks, _focus = compute_alert_facts(db, alert)
    summary = build_approved_summary(
        intent=body.intent,
        language=body.language,
        level=body.level,
        allowed_checks=allowed_checks,
        facts=facts,
    )
    allowance = _remaining_allowance(db)

    cfg_ok, cfg_reason = gemini_config_status(settings)
    prov_ok, prov_reason = check_alert_provenance(db, alert, settings)

    eligible = False
    reason_code: str | None = None
    if not prov_ok:
        reason_code = prov_reason
    elif not cfg_ok:
        reason_code = cfg_reason
    elif allowance["run_remaining"] <= 0:
        reason_code = "run_budget_exhausted"
    elif allowance["daily_remaining"] <= 0:
        reason_code = "daily_budget_exhausted"
    else:
        eligible = True

    preview_token: str | None = None
    expires_at: str | None = None
    if eligible:
        preview_token, expires_at = issue_preview_token(
            user_id=ctx.user.id,
            alert_id=alert.id,
            alert_version=alert.version,
            intent=body.intent,
            language=body.language,
            level=body.level,
            summary=summary,
            settings=settings,
        )

    return {
        "request_id": str(rid),
        "eligible": eligible,
        "reason_code": reason_code,
        "requested_provider": "gemini" if eligible else "deterministic",
        "model": settings.gemini_model,
        "data_scope": "verified_demo_only",
        "alert_id": str(alert.id),
        "alert_version": alert.version,
        "summary": summary,
        "preview_token": preview_token,
        "expires_at": expires_at,
        "allowance": allowance,
        "disclosure": (
            "Only the summarized synthetic counts, timing intervals, and rule codes above leave this laptop. "
            "IPs, accounts, timestamps, notes, and IDs stay local. Cloud calls consume API quota and may incur charges."
        ),
    }


@router_gemini.post("/copilot/ask")
async def ask_copilot(
    body: CopilotAskIn,
    request: Request,
    ctx: AuthContext = Depends(require_csrf),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Execute local explanation or single consent-bound Gemini call with strict validation & DB release."""
    settings = get_settings()
    rid = get_request_id(request)
    if not rate_limiter.check(f"ai:{ctx.user.id}", settings.ai_rate_limit_per_min, 60):
        raise api_error(429, "RATE_LIMITED", "Copilot rate limit exceeded. Please wait briefly.", request)

    _check_conversation_owner(db, body.conversation_id, ctx.user, request)

    alert = db.get(Alert, body.alert_id)
    if alert is None:
        raise api_error(404, "NOT_FOUND", "Alert not found.", request)
    if alert.version != body.alert_version:
        raise api_error(409, "STALE_ALERT", "Alert version changed. Refresh before asking Copilot.", request)

    facts, ev_rows, allowed_checks, expected_focus = compute_alert_facts(db, alert)
    summary = build_approved_summary(
        intent=body.intent,
        language=body.language,
        level=body.level,
        allowed_checks=allowed_checks,
        facts=facts,
    )
    local_exp = build_local_explanation(
        facts=facts,
        alert=alert,
        language=body.language,
        level=body.level,
        intent=body.intent,
    )
    links = _evidence_links(alert, ev_rows)

    # Local-only mode: zero outbound calls
    if body.mode == "local":
        return {
            "request_id": str(rid),
            "outcome": "local",
            "requested_provider": "deterministic",
            "served_by": "deterministic",
            "label": "Rules explanation",
            "reason_code": None,
            "alert_id": str(alert.id),
            "alert_version": alert.version,
            "local_explanation": local_exp,
            "gemini_suggestion": None,
            "evidence_links": links,
            "model_configured": settings.gemini_model,
            "model_reported": None,
            "attempted": False,
            "latency_ms": 0,
            "usage": None,
            "allowance": _remaining_allowance(db),
        }

    # Idempotency check scoped to (user_id, alert_id, client_request_id)
    req_digest = hashlib.sha256(
        f"{body.alert_version}|{body.intent}|{body.language}|{body.level}|{summary_digest(summary)}".encode("utf-8")
    ).hexdigest()
    idem_key = f"{ctx.user.id}:{alert.id}:{body.client_request_id}"
    with runtime_state._lock:
        cached = runtime_state.idempotency.get(idem_key)
    if cached is not None:
        if cached["digest"] != req_digest:
            raise api_error(409, "IDEMPOTENCY_MISMATCH", "Request ID was already used with different parameters.", request)
        return dict(cached["response"])

    # Enforce provenance & configuration BEFORE touching network or budget
    prov_ok, prov_reason = check_alert_provenance(db, alert, settings)
    if not prov_ok:
        return {
            "request_id": str(rid),
            "outcome": "local",
            "requested_provider": "gemini",
            "served_by": "deterministic",
            "label": "Local analysis only",
            "reason_code": prov_reason,
            "alert_id": str(alert.id),
            "alert_version": alert.version,
            "local_explanation": local_exp,
            "gemini_suggestion": None,
            "evidence_links": links,
            "model_configured": settings.gemini_model,
            "model_reported": None,
            "attempted": False,
            "latency_ms": 0,
            "usage": None,
            "allowance": _remaining_allowance(db),
        }

    cfg_ok, cfg_reason = gemini_config_status(settings)
    if not cfg_ok:
        return {
            "request_id": str(rid),
            "outcome": "local",
            "requested_provider": "gemini",
            "served_by": "deterministic",
            "label": "Rules explanation",
            "reason_code": cfg_reason,
            "alert_id": str(alert.id),
            "alert_version": alert.version,
            "local_explanation": local_exp,
            "gemini_suggestion": None,
            "evidence_links": links,
            "model_configured": settings.gemini_model,
            "model_reported": None,
            "attempted": False,
            "latency_ms": 0,
            "usage": None,
            "allowance": _remaining_allowance(db),
        }

    # Require valid single-use preview token matching recomputed summary
    if not body.preview_token:
        raise api_error(409, "PREVIEW_REQUIRED", "Preview the synthetic summary before sending to Gemini.", request)
    ok_tok, tok_reason = consume_preview_token(
        token=body.preview_token,
        user_id=ctx.user.id,
        alert_id=alert.id,
        alert_version=alert.version,
        intent=body.intent,
        language=body.language,
        level=body.level,
        summary=summary,
        settings=settings,
    )
    if not ok_tok:
        raise api_error(409, "STALE_PREVIEW", f"Preview invalid ({tok_reason}). Request a fresh preview.", request)

    # Atomic concurrency + run/daily cap + circuit breaker reservation
    reserved, res_reason = try_reserve_cloud_slot(db, settings)
    if not reserved:
        return {
            "request_id": str(rid),
            "outcome": "local",
            "requested_provider": "gemini",
            "served_by": "deterministic",
            "label": "Rules explanation",
            "reason_code": res_reason,
            "alert_id": str(alert.id),
            "alert_version": alert.version,
            "local_explanation": local_exp,
            "gemini_suggestion": None,
            "evidence_links": links,
            "model_configured": settings.gemini_model,
            "model_reported": None,
            "attempted": False,
            "latency_ms": 0,
            "usage": None,
            "allowance": _remaining_allowance(db),
        }

    # Save primitives & release DB transaction BEFORE awaiting external HTTPS call
    user_id = ctx.user.id
    alert_id = alert.id
    alert_ver = alert.version
    db.commit()

    result = None
    try:
        result = await call_gemini_interaction(
            approved_summary=summary,
            expected_focus=expected_focus,
            allowed_checks=allowed_checks,
            allowed_facts=facts,
            language=body.language,
            level=body.level,
            settings=settings,
            transport=_test_transport,
        )
    finally:
        release_cloud_slot(
            transient_failure=bool(result and result.transient),
            success=bool(result and result.ok),
            model_reported=result.model_reported if result else None,
            latency_ms=result.latency_ms if result else None,
        )

    assert result is not None

    # Record usage metadata & audit safely in a fresh short DB session (even if cancelled/revoked)
    SessionLocal = get_session_factory()
    with SessionLocal() as fdb:
        fdb.add(
            AIUsage(
                id=uuid.uuid4(),
                user_id=user_id,
                provider="gemini",
                model_name=result.model_reported or settings.gemini_model,
                prompt_chars=0,
                response_chars=0,
                latency_ms=result.latency_ms,
                fallback_used=not result.ok,
            )
        )
        record_audit(
            fdb,
            actor_id=user_id,
            action="copilot.gemini_turn",
            target_type="alert",
            target_id=str(alert_id),
            request_id=rid,
            outcome="success" if result.ok else "failure",
            change_summary={
                "model_configured": settings.gemini_model,
                "model_reported": result.model_reported,
                "http_status": result.http_status,
                "reason_code": result.reason_code,
                "latency_ms": result.latency_ms,
                "attempted": result.attempted,
            },
        )
        fdb.commit()

    # Re-authorize user & alert version AFTER await; discard if revoked or changed
    reauth_ok, reauth_reason = _reauthorize_post_await(user_id, alert_id, alert_ver)
    if not reauth_ok:
        raise api_error(403 if reauth_reason == "access_revoked" else 409, "DISCARDED_RESPONSE", f"Response discarded ({reauth_reason}).", request)

    if await request.is_disconnected():
        return {"cancelled": True, "request_id": str(rid), "attempted": result.attempted}

    if not result.ok:
        runtime_state.record_error(result.reason_code, "gemini_fallback")
        label_reason = result.reason_code.replace("_", " ")
        resp_payload = {
            "request_id": str(rid),
            "outcome": "local_fallback",
            "requested_provider": "gemini",
            "served_by": "deterministic",
            "label": f"Rules fallback · {label_reason}",
            "reason_code": result.reason_code,
            "alert_id": str(alert_id),
            "alert_version": alert_ver,
            "local_explanation": local_exp,
            "gemini_suggestion": None,
            "evidence_links": links,
            "model_configured": settings.gemini_model,
            "model_reported": result.model_reported,
            "attempted": result.attempted,
            "latency_ms": result.latency_ms,
            "usage": result.usage,
            "allowance": _remaining_allowance(db),
        }
    else:
        resp_payload = {
            "request_id": str(rid),
            "outcome": "gemini_checked",
            "requested_provider": "gemini",
            "served_by": "gemini",
            "label": "Gemini · checked suggestion",
            "reason_code": None,
            "alert_id": str(alert_id),
            "alert_version": alert_ver,
            "local_explanation": local_exp,
            "gemini_suggestion": result.suggestion,
            "evidence_links": links,
            "model_configured": settings.gemini_model,
            "model_reported": result.model_reported or settings.gemini_model,
            "attempted": result.attempted,
            "latency_ms": result.latency_ms,
            "usage": result.usage,
            "allowance": _remaining_allowance(db),
        }

    with runtime_state._lock:
        runtime_state.idempotency[idem_key] = {"digest": req_digest, "response": resp_payload}
    return resp_payload


@router_gemini.get("/admin/copilot/status")
def admin_copilot_status(
    _ctx: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Admin-only sanitized Gemini provider readiness, allowance, and recent error state (zero secrets)."""
    settings = get_settings()
    cfg_ok, cfg_reason = gemini_config_status(settings)
    key_present = bool(resolve_gemini_api_key(settings))
    allowance = _remaining_allowance(db)
    with runtime_state._lock:
        last_success = runtime_state.last_success_at
        last_outcome = runtime_state.last_outcome
        last_latency = runtime_state.last_latency_ms
        last_model = runtime_state.last_model_reported
        recent_errors = list(runtime_state.recent_errors)
        in_flight = runtime_state.in_flight
    return {
        "ai_enabled": settings.ai_enabled,
        "ai_provider": settings.ai_provider,
        "gemini_enabled": settings.gemini_enabled,
        "allow_external_data": settings.ai_allow_external_data,
        "data_scope": settings.gemini_data_scope,
        "model_configured": settings.gemini_model,
        "api_revision": settings.gemini_api_revision,
        "key_present": key_present,
        "available_to_test": cfg_ok,
        "unavailable_reason": cfg_reason,
        "in_flight": in_flight,
        "allowance": allowance,
        "last_success_at": last_success,
        "last_outcome": last_outcome,
        "last_latency_ms": last_latency,
        "last_model_reported": last_model,
        "recent_errors": recent_errors,
    }
