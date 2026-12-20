"""SOCMind AI 6.2 — Advanced GitHub Security Intelligence API & Webhook Processor.

Extends existing GitHub models/routes (InfraAsset, GitHubRepositoryState,
GitHubWebhookDelivery) without duplicating modules.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

import httpx
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from socmind_service.audit import record_audit
from socmind_service.config import get_settings
from socmind_service.db import get_db
from socmind_service.models import (
    Alert,
    Asset,
    GitHubEvent,
    GitHubRepositoryState,
    GitHubSecurityAlert,
    GitHubSyncCheckpoint,
    GitHubWebhookDelivery,
    InfraAsset,
    LogSource,
    User,
)
from socmind_service.realtime import sse_broker
from socmind_service.security import (
    AuthContext,
    get_request_id,
    require_admin,
    require_csrf,
    require_staff,
)

router_github_intel = APIRouter(prefix="/api/v1/github/intel", tags=["github-intelligence"])

REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
SENSITIVE_WORKFLOW_PREFIX = ".github/workflows/"

INITIAL_CAPABILITIES = [
    {"source": "commits_pushes", "label": "Commits & Pushes", "public": True, "pat": True, "github_app": True, "note": "Supported via REST API and push webhook."},
    {"source": "branches_tags_releases", "label": "Branches, Tags & Releases", "public": True, "pat": True, "github_app": True, "note": "Supported via REST API and create/delete/release webhooks."},
    {"source": "pull_requests_issues", "label": "Pull Requests, Reviews & Issues", "public": True, "pat": True, "github_app": True, "note": "Supported via REST API and PR/issue webhooks."},
    {"source": "actions_workflows", "label": "GitHub Actions Runs & Jobs", "public": True, "pat": True, "github_app": True, "note": "Metadata only; raw sensitive logs are never stored."},
    {"source": "deployments", "label": "Deployments & Statuses", "public": True, "pat": True, "github_app": True, "note": "Supported via REST API and deployment_status webhook."},
    {"source": "dependabot_alerts", "label": "Dependabot Alerts", "public": False, "pat": True, "github_app": True, "note": "Requires read-only security_events/vulnerability_alerts permission."},
    {"source": "code_scanning_alerts", "label": "Code Scanning Alerts", "public": False, "pat": True, "github_app": True, "note": "Requires GitHub Advanced Security or public repo with code scanning enabled."},
    {"source": "secret_scanning_metadata", "label": "Secret Scanning Alert Metadata", "public": False, "pat": True, "github_app": True, "note": "Metadata only; raw secret values are never stored."},
    {"source": "repo_settings_collaborators", "label": "Repository Settings & Collaborator Changes", "public": False, "pat": True, "github_app": True, "note": "Limited to repository-level webhook events and admin/read scopes."},
    {"source": "account_login_history", "label": "GitHub Account Login History", "public": False, "pat": False, "github_app": False, "note": "Unavailable on personal accounts without GitHub Enterprise audit log API."},
    {"source": "enterprise_audit_logs", "label": "Enterprise Audit Logs", "public": False, "pat": False, "github_app": False, "note": "Unavailable unless authorized on a GitHub Enterprise plan."},
]


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _err(status: int, code: str, message: str):
    raise HTTPException(status_code=status, detail={"code": code, "message": message})


def _sev_rank(sev: str) -> int:
    return {"critical": 90, "high": 75, "medium": 50, "low": 25, "info": 10}.get(sev, 10)


def _safe_url(url: str | None) -> str | None:
    if not url or not isinstance(url, str):
        return None
    if url.startswith("https://github.com/"):
        return url[:400]
    return None


def _emit_github_alert(
    db: Session,
    *,
    asset: InfraAsset,
    rule_id: str,
    title: str,
    severity: str,
    kind: str,
    summary: str,
    mitre: list[str],
    source_url: str | None,
    event_key: str,
) -> Alert | None:
    owner = db.scalar(select(User).where(User.role == "admin", User.active.is_(True)))
    if owner is None:
        return None
    risk = _sev_rank(severity)
    log_name = f"github:{asset.id.hex}:{asset.data_mode}"
    log = db.scalar(select(LogSource).where(LogSource.name == log_name))
    if log is None:
        log = LogSource(
            name=log_name,
            source_type="ingest_api",
            data_mode=asset.data_mode,
            status="connected",
            enabled=True,
            created_by=owner.id,
            config_json={"github_intelligence": True, "repo": asset.target},
        )
        db.add(log)
        db.flush()
    ref = f"gh-{asset.id.hex[:24]}"
    if db.get(Asset, ref) is None:
        db.add(Asset(asset_ref=ref, critical=False))
        db.flush()
    now = _now()
    # Bucket per minute + deterministic key hash keeps alerts idempotent without collisions
    win = now.replace(second=0, microsecond=0) + timedelta(seconds=int(hashlib.sha256(event_key.encode()).hexdigest()[:4], 16) % 59)
    facts = {
        "github_intelligence": True,
        "repo_full_name": asset.target,
        "kind": kind,
        "title": title,
        "summary": summary[:320],
        "source_url": source_url,
        "mitre_attack": mitre,
        "mitre_reason": (
            "Repository metadata, configuration changes, and vulnerability alerts are "
            "review signals and do not by themselves establish an executed ATT&CK technique."
            if not mitre else None
        ),
        "source_label": f"GitHub ({asset.target})",
        "review_only": kind == "operational",
        "ml_status": "rules_only",
        "score_breakdown": {
            "strongest_rule": rule_id,
            "strongest_points": risk,
            "breadth_bonus": 0,
            "asset_bonus": 0,
            "volume_bonus": 0,
            "ml_adjustment": 0,
        },
    }
    alert = Alert(
        source_id=log.id,
        source_ip="0.0.0.0",
        asset_ref=ref,
        window_start=win,
        rule_ids=[rule_id],
        rule_version="github-6.2",
        facts=facts,
        critical_snapshot=severity == "critical",
        rule_points=risk,
        risk=risk,
        state="new",
        version=1,
        data_mode=asset.data_mode,
        created_at=now,
        updated_at=now,
    )
    db.add(alert)
    db.flush()
    return alert


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class EnrollRepoRequest(StrictModel):
    repo_full_name: str = Field(min_length=3, max_length=180)
    display_name: str | None = Field(default=None, max_length=120)
    data_mode: Literal["demo", "live"] = "live"


@router_github_intel.get("/capabilities")
def github_capabilities(_ctx: AuthContext = Depends(require_staff)):
    s = get_settings()
    return {
        "auth": {
            "pat_configured": bool(s.github_token.strip()),
            "webhook_secret_configured": bool(s.github_webhook_secret.strip()),
            "api_base": s.github_api_base,
        },
        "capabilities": INITIAL_CAPABILITIES,
    }


@router_github_intel.get("/overview")
def github_overview(
    data_mode: Literal["demo", "live"] = Query(default="live"),
    ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
):
    if data_mode == "live" and ctx.user.role == "viewer":
        _err(403, "FORBIDDEN", "Viewers cannot access live GitHub intelligence.")
    s = get_settings()
    assets = list(
        db.scalars(
            select(InfraAsset)
            .where(InfraAsset.asset_type == "github_repo", InfraAsset.data_mode == data_mode)
            .order_by(InfraAsset.name)
        )
    )
    open_alerts = list(
        db.scalars(
            select(GitHubSecurityAlert).where(
                GitHubSecurityAlert.data_mode == data_mode, GitHubSecurityAlert.state == "open"
            )
        )
    )
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for a in open_alerts:
        if a.severity in sev_counts:
            sev_counts[a.severity] += 1

    failed_workflows = (
        db.scalar(
            select(func.count())
            .select_from(GitHubEvent)
            .where(
                GitHubEvent.data_mode == data_mode,
                GitHubEvent.category == "actions",
                GitHubEvent.event_type == "workflow_run_failure",
                GitHubEvent.occurred_at >= _now() - timedelta(days=7),
            )
        )
        or 0
    )
    repos = []
    for a in assets:
        st = db.scalar(select(GitHubRepositoryState).where(GitHubRepositoryState.asset_id == a.id))
        cp = db.get(GitHubSyncCheckpoint, a.id)
        repos.append(
            {
                "asset_id": str(a.id),
                "name": a.name,
                "repo_full_name": a.target,
                "enabled": a.enabled,
                "visibility": cp.visibility if cp else None,
                "auth_status": cp.auth_status if cp else ("unconfigured" if not s.github_token.strip() else "pending"),
                "rate_limit_remaining": cp.rate_limit_remaining if cp else None,
                "last_error": cp.last_error if cp else None,
                "last_synced_at": cp.last_synced_at.isoformat() if cp and cp.last_synced_at else (st.last_synced_at.isoformat() if st and st.last_synced_at else None),
                "default_branch": st.default_branch if st else None,
                "last_commit_sha": st.last_commit_sha if st else None,
                "open_prs_count": st.open_prs_count if st else None,
                "last_workflow_conclusion": st.last_workflow_conclusion if st else None,
                "security_alerts_open": sum(1 for x in open_alerts if x.asset_id == a.id),
            }
        )
    return {
        "data_mode": data_mode,
        "token_configured": bool(s.github_token.strip()),
        "webhook_secret_configured": bool(s.github_webhook_secret.strip()),
        "kpis": {
            "total_repos": len(assets),
            "open_security_alerts": len(open_alerts),
            "critical_alerts": sev_counts["critical"],
            "high_alerts": sev_counts["high"],
            "failed_workflows_7d": failed_workflows,
            "severity_breakdown": sev_counts,
        },
        "repos": repos,
    }


@router_github_intel.post("/repos", status_code=201, dependencies=[Depends(require_csrf)])
def enroll_github_repo(
    body: EnrollRepoRequest,
    request: Request,
    ctx: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    repo = body.repo_full_name.strip()
    if not REPO_RE.fullmatch(repo):
        _err(422, "INVALID_REPO_NAME", "Repository must match 'owner/repo'.")
    existing = db.scalar(
        select(InfraAsset).where(
            InfraAsset.asset_type == "github_repo",
            InfraAsset.target == repo,
            InfraAsset.data_mode == body.data_mode,
        )
    )
    if existing:
        _err(409, "REPO_ALREADY_ENROLLED", f"Repository '{repo}' is already enrolled.")
    asset = InfraAsset(
        name=(body.display_name or repo)[:120],
        asset_type="github_repo",
        target=repo,
        data_mode=body.data_mode,
        enabled=True,
    )
    db.add(asset)
    db.flush()
    db.add(
        GitHubSyncCheckpoint(
            asset_id=asset.id,
            repo_full_name=repo,
            auth_status="unconfigured" if not get_settings().github_token.strip() else "pending",
            cursor_json={},
            permission_matrix_json={},
            updated_at=_now(),
        )
    )
    record_audit(
        db,
        actor_id=ctx.user.id,
        action="github.repo_enrolled",
        target_type="infra_asset",
        target_id=str(asset.id),
        request_id=get_request_id(request),
        outcome="success",
        change_summary={"repo": repo, "data_mode": body.data_mode},
    )
    db.commit()
    return {"asset_id": str(asset.id), "repo_full_name": repo, "data_mode": body.data_mode}


@router_github_intel.delete("/repos/{asset_id}", dependencies=[Depends(require_csrf)])
def remove_github_repo(
    asset_id: uuid.UUID,
    request: Request,
    ctx: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    asset = db.get(InfraAsset, asset_id)
    if not asset or asset.asset_type != "github_repo":
        _err(404, "REPO_NOT_FOUND", "GitHub repository asset not found.")
    repo = asset.target
    db.delete(asset)
    record_audit(
        db,
        actor_id=ctx.user.id,
        action="github.repo_removed",
        target_type="infra_asset",
        target_id=str(asset_id),
        request_id=get_request_id(request),
        outcome="success",
        change_summary={"repo": repo},
    )
    db.commit()
    return {"removed": True, "repo_full_name": repo}


@router_github_intel.get("/repos/{asset_id}/check")
def check_github_repo(
    asset_id: uuid.UUID,
    ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
):
    asset = db.get(InfraAsset, asset_id)
    if not asset or asset.asset_type != "github_repo":
        _err(404, "REPO_NOT_FOUND", "GitHub repository asset not found.")
    if asset.data_mode == "live" and ctx.user.role == "viewer":
        _err(403, "FORBIDDEN", "Viewers cannot run live GitHub checks.")
    s = get_settings()
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "SOCMind-AI-6.2"}
    if s.github_token.strip():
        headers["Authorization"] = f"Bearer {s.github_token.strip()}"
    url = f"{s.github_api_base.rstrip('/')}/repos/{asset.target}"
    cp = db.get(GitHubSyncCheckpoint, asset.id) or GitHubSyncCheckpoint(
        asset_id=asset.id, repo_full_name=asset.target, cursor_json={}, permission_matrix_json={}, updated_at=_now()
    )
    try:
        with httpx.Client(verify=True, trust_env=False, timeout=10) as client:
            r = client.get(url, headers=headers)
        rem = r.headers.get("X-RateLimit-Remaining")
        cp.rate_limit_remaining = int(rem) if rem and rem.isdigit() else cp.rate_limit_remaining
        if r.status_code == 200:
            d = r.json()
            cp.visibility = "private" if d.get("private") else "public"
            cp.auth_status = "ok" if s.github_token.strip() else "public_only"
            cp.last_error = None
            cp.permission_matrix_json = d.get("permissions") or {}
        elif r.status_code == 401:
            cp.auth_status = "expired"
            cp.last_error = "GitHub credential rejected (HTTP 401)."
        elif r.status_code in (403, 429):
            cp.auth_status = "rate_limited" if r.status_code == 429 or cp.rate_limit_remaining == 0 else "forbidden"
            cp.last_error = f"HTTP {r.status_code} from GitHub API."
        elif r.status_code == 404:
            cp.auth_status = "not_found"
            cp.last_error = "Repository not found or private without valid credentials."
        else:
            cp.auth_status = "error"
            cp.last_error = f"HTTP {r.status_code} from GitHub API."
    except httpx.HTTPError as exc:
        cp.auth_status = "error"
        cp.last_error = str(exc)[:300]
    cp.updated_at = _now()
    db.add(cp)
    db.commit()
    return {
        "asset_id": str(asset.id),
        "repo_full_name": asset.target,
        "visibility": cp.visibility,
        "auth_status": cp.auth_status,
        "rate_limit_remaining": cp.rate_limit_remaining,
        "last_error": cp.last_error,
    }


@router_github_intel.get("/events")
def list_github_events(
    data_mode: Literal["demo", "live"] = Query(default="live"),
    repo: str | None = Query(default=None),
    category: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    q: str | None = Query(default=None, max_length=120),
    limit: int = Query(default=100, ge=1, le=500),
    ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
):
    if data_mode == "live" and ctx.user.role == "viewer":
        _err(403, "FORBIDDEN", "Viewers cannot access live GitHub events.")
    stmt = select(GitHubEvent).where(GitHubEvent.data_mode == data_mode)
    if repo:
        stmt = stmt.where(GitHubEvent.repo_full_name == repo)
    if category:
        stmt = stmt.where(GitHubEvent.category == category)
    if severity:
        stmt = stmt.where(GitHubEvent.severity == severity)
    if q:
        stmt = stmt.where(GitHubEvent.summary.ilike(f"%{q.strip()}%"))
    rows = list(db.scalars(stmt.order_by(GitHubEvent.occurred_at.desc()).limit(limit)))
    return {
        "items": [
            {
                "id": str(r.id),
                "repo_full_name": r.repo_full_name,
                "category": r.category,
                "event_type": r.event_type,
                "severity": r.severity,
                "kind": r.kind,
                "actor_login": r.actor_login,
                "summary": r.summary,
                "source_url": r.source_url,
                "occurred_at": r.occurred_at.isoformat(),
            }
            for r in rows
        ]
    }


@router_github_intel.get("/alerts")
def list_github_alerts(
    data_mode: Literal["demo", "live"] = Query(default="live"),
    repo: str | None = Query(default=None),
    alert_source: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    state: str | None = Query(default=None),
    ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
):
    if data_mode == "live" and ctx.user.role == "viewer":
        _err(403, "FORBIDDEN", "Viewers cannot access live GitHub security alerts.")
    stmt = select(GitHubSecurityAlert).where(GitHubSecurityAlert.data_mode == data_mode)
    if repo:
        stmt = stmt.where(GitHubSecurityAlert.repo_full_name == repo)
    if alert_source:
        stmt = stmt.where(GitHubSecurityAlert.alert_source == alert_source)
    if severity:
        stmt = stmt.where(GitHubSecurityAlert.severity == severity)
    if state:
        stmt = stmt.where(GitHubSecurityAlert.state == state)
    rows = list(db.scalars(stmt.order_by(GitHubSecurityAlert.updated_at.desc()).limit(200)))
    return {
        "items": [
            {
                "id": str(r.id),
                "repo_full_name": r.repo_full_name,
                "alert_source": r.alert_source,
                "external_number": r.external_number,
                "severity": r.severity,
                "state": r.state,
                "title": r.title,
                "rule_or_package": r.rule_or_package,
                "source_url": r.source_url,
                "detected_at": r.detected_at.isoformat(),
                "updated_at": r.updated_at.isoformat(),
            }
            for r in rows
        ]
    }


@router_github_intel.post("/webhook")
async def github_intel_webhook(
    request: Request,
    x_hub_signature_256: str | None = Header(default=None, alias="X-Hub-Signature-256"),
    x_github_event: str | None = Header(default=None, alias="X-GitHub-Event"),
    x_github_delivery: str | None = Header(default=None, alias="X-GitHub-Delivery"),
    db: Session = Depends(get_db),
):
    secret = get_settings().github_webhook_secret.strip()
    if not secret:
        _err(503, "WEBHOOK_NOT_CONFIGURED", "GITHUB_WEBHOOK_SECRET is not configured.")
    raw = await request.body()
    expected = "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()
    if not x_hub_signature_256 or not hmac.compare_digest(expected, x_hub_signature_256):
        _err(403, "INVALID_SIGNATURE", "Webhook HMAC-SHA256 signature verification failed.")
    if not x_github_delivery:
        _err(400, "MISSING_DELIVERY_ID", "X-GitHub-Delivery header is required.")
    if db.get(GitHubWebhookDelivery, x_github_delivery) is not None:
        return {"ok": True, "duplicate": True, "event": x_github_event}

    try:
        payload: dict[str, Any] = await request.json()
    except Exception:
        _err(400, "INVALID_JSON", "Invalid JSON payload.")

    repo_name = str((payload.get("repository") or {}).get("full_name") or "").strip()
    event_name = (x_github_event or "unknown").lower()
    actor = str((payload.get("sender") or {}).get("login") or "") or None
    now = _now()

    db.add(
        GitHubWebhookDelivery(
            delivery_id=x_github_delivery[:128],
            event_type=event_name[:64],
            repo_full_name=repo_name[:180] or None,
            received_at=now,
        )
    )

    # Auto-discover newly created / added repos via installation events
    if event_name in ("installation", "installation_repositories"):
        from socmind_service.models import GitHubInstallation
        from socmind_service.routes_github_account import upsert_discovered_repos

        acct = (payload.get("installation") or {}).get("account") or {}
        acct_login = str(acct.get("login") or "").strip()
        inst = db.scalar(select(GitHubInstallation).where(GitHubInstallation.account_login == acct_login)) if acct_login else None
        added_repos = payload.get("repositories_added") or payload.get("repositories") or []
        summary = upsert_discovered_repos(db, installation=inst, repos=added_repos, data_mode="live")
        db.commit()
        return {"ok": True, "duplicate": False, "event": event_name, "auto_discovered": summary}

    asset = db.scalar(
        select(InfraAsset).where(
            InfraAsset.asset_type == "github_repo", InfraAsset.target == repo_name
        )
    )
    if asset is None:
        db.commit()
        return {"ok": True, "duplicate": False, "enrolled": False, "event": event_name}

    category = "repository"
    ev_type = event_name
    severity = "info"
    kind = "operational"
    summary = f"GitHub event: {event_name}"
    src_url = _safe_url((payload.get("repository") or {}).get("html_url"))
    alert_emitted = False

    if event_name == "push":
        category = "commits"
        ref = str(payload.get("ref") or "")
        commits = payload.get("commits") or []
        summary = f"Push to {ref} ({len(commits)} commit(s))"
        touched_workflows = any(
            str(f).startswith(SENSITIVE_WORKFLOW_PREFIX)
            for c in commits
            for f in (c.get("added") or []) + (c.get("modified") or []) + (c.get("removed") or [])
        )
        if touched_workflows:
            ev_type = "workflow_config_change"
            severity = "medium"
            kind = "security"
            summary = f"Sensitive workflow configuration modified in {ref}"
            _emit_github_alert(
                db,
                asset=asset,
                rule_id="gh_workflow_change",
                title="GitHub Actions workflow modified",
                severity="medium",
                kind="security",
                summary=summary,
                mitre=[],
                source_url=src_url,
                event_key=x_github_delivery,
            )
            alert_emitted = True
    elif event_name == "delete":
        category = "branches"
        summary = f"Deleted {payload.get('ref_type')} '{payload.get('ref')}'"
        if payload.get("ref") in ("main", "master"):
            ev_type = "protected_branch_deleted"
            severity = "high"
            kind = "security"
            _emit_github_alert(
                db,
                asset=asset,
                rule_id="gh_branch_deleted",
                title="Primary branch deleted",
                severity="high",
                kind="security",
                summary=summary,
                mitre=[],
                source_url=src_url,
                event_key=x_github_delivery,
            )
            alert_emitted = True
    elif event_name == "pull_request":
        category = "pull_requests"
        pr = payload.get("pull_request") or {}
        summary = f"PR #{pr.get('number')} {payload.get('action')}: {str(pr.get('title') or '')[:120]}"
        src_url = _safe_url(pr.get("html_url")) or src_url
    elif event_name == "workflow_run":
        category = "actions"
        wr = payload.get("workflow_run") or {}
        concl = str(wr.get("conclusion") or payload.get("action") or "")
        summary = f"Workflow '{wr.get('name')}' {concl}"
        src_url = _safe_url(wr.get("html_url")) or src_url
        if concl == "failure":
            ev_type = "workflow_run_failure"
            severity = "medium"
            kind = "operational"
            recent_fails = (
                db.scalar(
                    select(func.count())
                    .select_from(GitHubEvent)
                    .where(
                        GitHubEvent.asset_id == asset.id,
                        GitHubEvent.event_type == "workflow_run_failure",
                        GitHubEvent.occurred_at >= now - timedelta(hours=1),
                    )
                )
                or 0
            )
            if recent_fails >= 2:
                _emit_github_alert(
                    db,
                    asset=asset,
                    rule_id="gh_repeated_workflow_failure",
                    title="Repeated CI/CD workflow failures (operational)",
                    severity="medium",
                    kind="operational",
                    summary=f"{recent_fails + 1} failed workflow runs in 1h on {repo_name}",
                    mitre=[],
                    source_url=src_url,
                    event_key=x_github_delivery,
                )
                alert_emitted = True
    elif event_name == "deployment_status":
        category = "deployments"
        ds = payload.get("deployment_status") or {}
        summary = f"Deployment {ds.get('state')} ({ds.get('environment')})"
        if ds.get("state") == "failure":
            severity = "low"
            kind = "operational"
    elif event_name in ("repository",):
        category = "audit"
        action = str(payload.get("action") or "")
        summary = f"Repository setting changed: {action}"
        if action in ("publicized", "privatized"):
            ev_type = f"visibility_{action}"
            severity = "high"
            kind = "security"
            _emit_github_alert(
                db,
                asset=asset,
                rule_id="gh_visibility_change",
                title=f"Repository visibility changed ({action})",
                severity="high",
                kind="security",
                summary=summary,
                mitre=[],
                source_url=src_url,
                event_key=x_github_delivery,
            )
            alert_emitted = True
    elif event_name in ("member", "membership"):
        category = "audit"
        severity = "medium"
        kind = "security"
        ev_type = f"collaborator_{payload.get('action')}"
        summary = f"Collaborator/permission change: {payload.get('action')}"
        _emit_github_alert(
            db,
            asset=asset,
            rule_id="gh_collaborator_change",
            title="Collaborator permission changed",
            severity="medium",
            kind="security",
            summary=summary,
            mitre=[],
            source_url=src_url,
            event_key=x_github_delivery,
        )
        alert_emitted = True
    elif event_name in ("secret_scanning_alert", "dependabot_alert", "code_scanning_alert"):
        category = "security"
        kind = "security"
        src_key = event_name.replace("_alert", "")
        al = payload.get("alert") or {}
        ext_num = int(al.get("number") or 0)
        # Never store secret values — metadata only!
        raw_sev = str(
            al.get("security_vulnerability", {}).get("severity")
            or al.get("rule", {}).get("security_severity_level")
            or ("high" if event_name == "secret_scanning_alert" else "medium")
        ).lower()
        severity = raw_sev if raw_sev in ("critical", "high", "medium", "low") else "medium"
        title = (
            f"Secret scanning alert #{ext_num} ({al.get('secret_type_display_name') or al.get('secret_type') or 'credential'})"
            if event_name == "secret_scanning_alert"
            else f"{src_key.replace('_', ' ').title()} alert #{ext_num}"
        )
        summary = f"{title} ({payload.get('action')})"
        src_url = _safe_url(al.get("html_url")) or src_url
        state = "open" if payload.get("action") in ("created", "reopened", "auto_reopened") else "resolved"
        if ext_num > 0:
            existing_al = db.scalar(
                select(GitHubSecurityAlert).where(
                    GitHubSecurityAlert.asset_id == asset.id,
                    GitHubSecurityAlert.alert_source == src_key,
                    GitHubSecurityAlert.external_number == ext_num,
                )
            )
            if existing_al:
                existing_al.state = state
                existing_al.severity = severity
                existing_al.updated_at = now
            else:
                db.add(
                    GitHubSecurityAlert(
                        asset_id=asset.id,
                        repo_full_name=repo_name,
                        alert_source=src_key,
                        external_number=ext_num,
                        severity=severity,
                        state=state,
                        title=title[:240],
                        rule_or_package=str(al.get("secret_type") or al.get("rule", {}).get("id") or "")[:160] or None,
                        source_url=src_url,
                        data_mode=asset.data_mode,
                        detected_at=now,
                        updated_at=now,
                    )
                )
        if state == "open" and severity in ("critical", "high"):
            mitre = []
            _emit_github_alert(
                db,
                asset=asset,
                rule_id=f"gh_{src_key}_{severity}",
                title=title,
                severity=severity,
                kind="security",
                summary=summary,
                mitre=mitre,
                source_url=src_url,
                event_key=x_github_delivery,
            )
            alert_emitted = True

    db.add(
        GitHubEvent(
            asset_id=asset.id,
            repo_full_name=repo_name,
            category=category,
            event_type=ev_type[:64],
            severity=severity,
            kind=kind,
            actor_login=actor[:120] if actor else None,
            summary=summary[:400],
            source_url=src_url,
            metadata_json={"delivery_id": x_github_delivery[:128]},
            idempotency_key=hashlib.sha256(f"{asset.id}|{x_github_delivery}".encode()).hexdigest(),
            data_mode=asset.data_mode,
            occurred_at=now,
            ingested_at=now,
        )
    )
    db.commit()
    sse_broker.publish_infra({"type": "github_intel_event", "repo": repo_name, "event": event_name, "alert": alert_emitted})
    return {"ok": True, "duplicate": False, "enrolled": True, "event": event_name, "alert_emitted": alert_emitted}
