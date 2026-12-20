"""SOCMind AI 6.3 — Account-Wide GitHub Discovery, Controls, Health & Bulk Operations."""
from __future__ import annotations

import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from socmind_service.audit import record_audit
from socmind_service.config import get_settings
from socmind_service.db import get_db
from socmind_service.models import (
    GitHubEvent,
    GitHubInstallation,
    GitHubMgmtOperation,
    GitHubRepoControl,
    GitHubSecurityAlert,
    GitHubSyncCheckpoint,
    InfraAsset,
)
from socmind_service.routes_github_mgmt import ACTION_IMPACT, IRREVERSIBLE_ACTIONS, ManagementAction, SENSITIVE_ACTIONS
from socmind_service.security import (
    AuthContext,
    get_request_id,
    require_admin,
    require_csrf,
    require_staff,
)

router_github_account = APIRouter(prefix="/api/v1/github/account", tags=["github-account-wide"])

NEXT_LINK_RE = re.compile(r'<([^>]+)>;\s*rel="next"')
ACCOUNT_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _err(status: int, code: str, message: str):
    raise HTTPException(status_code=status, detail={"code": code, "message": message})


def _compute_health_score(
    *,
    critical_open: int,
    high_open: int,
    medium_open: int,
    failed_workflows_7d: int,
    is_archived: bool,
) -> int:
    if is_archived:
        return 100
    score = 100
    score -= min(50, critical_open * 25)
    score -= min(30, high_open * 15)
    score -= min(15, medium_open * 5)
    score -= min(20, failed_workflows_7d * 5)
    return max(0, score)


def fetch_all_account_repos(
    client: httpx.Client,
    account_login: str,
    account_type: str,
    *,
    token: str | None = None,
    api_base: str = "https://api.github.com",
    max_pages: int = 20,
) -> list[dict[str, Any]]:
    """Paginate through ALL accessible repos for a GitHub account or organization."""
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "SOCMind-AI-6.3"}
    if token:
        headers["Authorization"] = f"Bearer {token.strip()}"
        if account_type == "Organization":
            url: str | None = f"{api_base.rstrip('/')}/orgs/{account_login}/repos?per_page=100&type=all"
        else:
            url = f"{api_base.rstrip('/')}/user/repos?per_page=100&affiliation=owner,collaborator,organization_member"
    else:
        path = "orgs" if account_type == "Organization" else "users"
        url = f"{api_base.rstrip('/')}/{path}/{account_login}/repos?per_page=100&type=all"

    repos: list[dict[str, Any]] = []
    pages = 0
    while url and pages < max_pages:
        r = client.get(url, headers=headers, timeout=15)
        r.raise_for_status()
        batch = r.json()
        if not isinstance(batch, list):
            break
        repos.extend(batch)
        pages += 1
        m = NEXT_LINK_RE.search(r.headers.get("Link", ""))
        url = m.group(1) if m else None
    return repos


def upsert_discovered_repos(
    db: Session,
    *,
    installation: GitHubInstallation | None,
    repos: list[dict[str, Any]],
    data_mode: str = "live",
) -> dict[str, int]:
    now = _now()
    created = updated = archived = forks = templates = 0
    for item in repos:
        full_name = str(item.get("full_name") or "").strip()
        if not full_name or "/" not in full_name:
            continue
        is_archived = bool(item.get("archived", False))
        is_fork = bool(item.get("fork", False))
        is_template = bool(item.get("is_template", False))
        visibility = "private" if item.get("private") else "public"
        if is_archived:
            archived += 1
        if is_fork:
            forks += 1
        if is_template:
            templates += 1

        asset = db.scalar(
            select(InfraAsset).where(
                InfraAsset.asset_type == "github_repo",
                InfraAsset.target == full_name,
                InfraAsset.data_mode == data_mode,
            )
        )
        if asset is None:
            asset = InfraAsset(
                name=full_name[:120],
                asset_type="github_repo",
                target=full_name,
                data_mode=data_mode,
                enabled=True,
            )
            db.add(asset)
            db.flush()
            created += 1
        else:
            updated += 1

        ctrl = db.get(GitHubRepoControl, asset.id)
        caps = {
            "can_monitor": True,
            "can_write": not is_archived,
            "is_archived": is_archived,
            "is_fork": is_fork,
            "is_template": is_template,
            "permissions": item.get("permissions") or {},
        }
        if ctrl is None:
            ctrl = GitHubRepoControl(
                asset_id=asset.id,
                installation_id=installation.id if installation else None,
                repo_full_name=full_name,
                excluded=False,
                read_only=is_archived,
                is_archived=is_archived,
                is_fork=is_fork,
                is_template=is_template,
                is_production=False,
                health_score=100,
                capabilities_json=caps,
                updated_at=now,
            )
            db.add(ctrl)
        else:
            ctrl.is_archived = is_archived
            ctrl.is_fork = is_fork
            ctrl.is_template = is_template
            if is_archived:
                ctrl.read_only = True
            ctrl.capabilities_json = caps
            ctrl.updated_at = now

        cp = db.get(GitHubSyncCheckpoint, asset.id)
        if cp is None:
            db.add(
                GitHubSyncCheckpoint(
                    asset_id=asset.id,
                    repo_full_name=full_name,
                    visibility=visibility,
                    auth_status="ok" if get_settings().github_token.strip() else "public_only",
                    cursor_json={},
                    permission_matrix_json=item.get("permissions") or {},
                    last_synced_at=now,
                    updated_at=now,
                )
            )
        else:
            cp.visibility = visibility
            cp.permission_matrix_json = item.get("permissions") or {}
            cp.last_synced_at = now
            cp.updated_at = now

    if installation:
        installation.last_synced_at = now
    db.flush()
    return {
        "discovered": len(repos),
        "created": created,
        "updated": updated,
        "archived": archived,
        "forks": forks,
        "templates": templates,
    }


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class InstallationCreate(StrictModel):
    account_login: str = Field(min_length=1, max_length=120)
    account_type: Literal["User", "Organization"] = "User"
    installation_id: int | None = None
    access_scope: Literal["all", "selected"] = "all"


class RepoControlPatch(StrictModel):
    excluded: bool | None = None
    read_only: bool | None = None
    is_production: bool | None = None


class BulkPlanRequest(StrictModel):
    asset_ids: list[uuid.UUID] = Field(min_length=1, max_length=100)
    action: ManagementAction
    target_ref: str | None = Field(default=None, max_length=160)
    diff_preview: str | None = Field(default=None, max_length=2000)
    dry_run: bool = True


@router_github_account.get("/installations")
def list_installations(_ctx: AuthContext = Depends(require_staff), db: Session = Depends(get_db)):
    rows = list(db.scalars(select(GitHubInstallation).order_by(GitHubInstallation.account_login)))
    return {
        "items": [
            {
                "id": str(r.id),
                "installation_id": r.installation_id,
                "account_login": r.account_login,
                "account_type": r.account_type,
                "access_scope": r.access_scope,
                "status": r.status,
                "last_synced_at": r.last_synced_at.isoformat() if r.last_synced_at else None,
            }
            for r in rows
        ]
    }


@router_github_account.post("/installations", status_code=201, dependencies=[Depends(require_csrf)])
def register_installation(
    body: InstallationCreate,
    request: Request,
    ctx: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    login = body.account_login.strip()
    if not ACCOUNT_RE.fullmatch(login):
        _err(422, "INVALID_ACCOUNT", "Invalid GitHub account or organization login.")
    if db.scalar(select(GitHubInstallation).where(GitHubInstallation.account_login == login)):
        _err(409, "INSTALLATION_EXISTS", f"Account '{login}' is already registered.")
    inst = GitHubInstallation(
        account_login=login,
        account_type=body.account_type,
        installation_id=body.installation_id,
        access_scope=body.access_scope,
        status="active",
        created_at=_now(),
    )
    db.add(inst)
    db.flush()
    record_audit(
        db,
        actor_id=ctx.user.id,
        action="github.installation_registered",
        target_type="github_installation",
        target_id=str(inst.id),
        request_id=get_request_id(request),
        outcome="success",
        change_summary={"account": login, "type": body.account_type, "scope": body.access_scope},
    )
    db.commit()
    return {"id": str(inst.id), "account_login": login, "account_type": body.account_type, "access_scope": body.access_scope}


@router_github_account.post("/{account_login}/discover", dependencies=[Depends(require_csrf)])
def discover_account_repos(
    account_login: str,
    request: Request,
    data_mode: Literal["demo", "live"] = Query(default="live"),
    ctx: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    if not ACCOUNT_RE.fullmatch(account_login):
        _err(422, "INVALID_ACCOUNT", "Invalid GitHub account login.")
    inst = db.scalar(select(GitHubInstallation).where(GitHubInstallation.account_login == account_login))
    if not inst:
        inst = GitHubInstallation(account_login=account_login, account_type="User", access_scope="all", status="active", created_at=_now())
        db.add(inst)
        db.flush()

    s = get_settings()
    token = s.github_token.strip() or None
    try:
        with httpx.Client(verify=True, trust_env=False, follow_redirects=False) as client:
            repos = fetch_all_account_repos(client, inst.account_login, inst.account_type, token=token, api_base=s.github_api_base)
    except httpx.HTTPStatusError as exc:
        _err(exc.response.status_code if exc.response.status_code in (401, 403, 404, 429) else 502, "DISCOVERY_FAILED", f"GitHub API returned HTTP {exc.response.status_code}.")
    except httpx.HTTPError as exc:
        _err(502, "DISCOVERY_FAILED", str(exc)[:240])

    summary = upsert_discovered_repos(db, installation=inst, repos=repos, data_mode=data_mode)
    record_audit(
        db,
        actor_id=ctx.user.id,
        action="github.account_discovered",
        target_type="github_installation",
        target_id=str(inst.id),
        request_id=get_request_id(request),
        outcome="success",
        change_summary=summary,
    )
    db.commit()
    return {"account_login": inst.account_login, **summary}


@router_github_account.patch("/repos/{asset_id}/control", dependencies=[Depends(require_csrf)])
def update_repo_control(
    asset_id: uuid.UUID,
    body: RepoControlPatch,
    request: Request,
    ctx: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    asset = db.get(InfraAsset, asset_id)
    if not asset or asset.asset_type != "github_repo":
        _err(404, "REPO_NOT_FOUND", "Repository asset not found.")
    ctrl = db.get(GitHubRepoControl, asset.id)
    if ctrl is None:
        ctrl = GitHubRepoControl(asset_id=asset.id, repo_full_name=asset.target, capabilities_json={}, updated_at=_now())
        db.add(ctrl)
    if body.excluded is not None:
        ctrl.excluded = body.excluded
    if body.read_only is not None:
        if not body.read_only and ctrl.is_archived:
            _err(409, "ARCHIVED_REPO_READ_ONLY", "Archived repositories must remain read-only.")
        ctrl.read_only = body.read_only
    if body.is_production is not None:
        ctrl.is_production = body.is_production
    ctrl.updated_at = _now()
    record_audit(
        db,
        actor_id=ctx.user.id,
        action="github.repo_control_updated",
        target_type="infra_asset",
        target_id=str(asset.id),
        request_id=get_request_id(request),
        outcome="success",
        change_summary={"excluded": ctrl.excluded, "read_only": ctrl.read_only, "is_production": ctrl.is_production},
    )
    db.commit()
    return {
        "asset_id": str(asset.id),
        "excluded": ctrl.excluded,
        "read_only": ctrl.read_only,
        "is_archived": ctrl.is_archived,
        "is_production": ctrl.is_production,
    }


@router_github_account.get("/overview")
def account_overview(
    data_mode: Literal["demo", "live"] = Query(default="live"),
    q: str | None = Query(default=None, max_length=120),
    ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
):
    if data_mode == "live" and ctx.user.role == "viewer":
        _err(403, "FORBIDDEN", "Viewers cannot access live account overview.")
    assets = list(
        db.scalars(
            select(InfraAsset)
            .where(InfraAsset.asset_type == "github_repo", InfraAsset.data_mode == data_mode)
            .order_by(InfraAsset.target)
        )
    )
    since_7d = _now() - timedelta(days=7)
    items = []
    totals = {"total": 0, "excluded": 0, "read_only": 0, "archived": 0, "forks": 0, "templates": 0, "production": 0}
    for a in assets:
        if q and q.strip().lower() not in a.target.lower():
            continue
        ctrl = db.get(GitHubRepoControl, a.id)
        cp = db.get(GitHubSyncCheckpoint, a.id)
        alerts = list(db.scalars(select(GitHubSecurityAlert).where(GitHubSecurityAlert.asset_id == a.id, GitHubSecurityAlert.state == "open")))
        crit = sum(1 for x in alerts if x.severity == "critical")
        high = sum(1 for x in alerts if x.severity == "high")
        med = sum(1 for x in alerts if x.severity == "medium")
        fails = db.scalar(
            select(func.count()).select_from(GitHubEvent).where(
                GitHubEvent.asset_id == a.id,
                GitHubEvent.event_type == "workflow_run_failure",
                GitHubEvent.occurred_at >= since_7d,
            )
        ) or 0
        is_arch = bool(ctrl.is_archived) if ctrl else False
        score = _compute_health_score(critical_open=crit, high_open=high, medium_open=med, failed_workflows_7d=fails, is_archived=is_arch)
        if ctrl:
            ctrl.health_score = score
        totals["total"] += 1
        if ctrl and ctrl.excluded: totals["excluded"] += 1
        if ctrl and ctrl.read_only: totals["read_only"] += 1
        if is_arch: totals["archived"] += 1
        if ctrl and ctrl.is_fork: totals["forks"] += 1
        if ctrl and ctrl.is_template: totals["templates"] += 1
        if ctrl and ctrl.is_production: totals["production"] += 1
        items.append(
            {
                "asset_id": str(a.id),
                "repo_full_name": a.target,
                "visibility": cp.visibility if cp else None,
                "auth_status": cp.auth_status if cp else "unconfigured",
                "excluded": bool(ctrl.excluded) if ctrl else False,
                "read_only": bool(ctrl.read_only) if ctrl else False,
                "is_archived": is_arch,
                "is_fork": bool(ctrl.is_fork) if ctrl else False,
                "is_template": bool(ctrl.is_template) if ctrl else False,
                "is_production": bool(ctrl.is_production) if ctrl else False,
                "health_score": score,
                "open_alerts": len(alerts),
            }
        )
    timeline = list(
        db.scalars(
            select(GitHubEvent).where(GitHubEvent.data_mode == data_mode).order_by(GitHubEvent.occurred_at.desc()).limit(30)
        )
    )
    db.commit()
    return {
        "totals": totals,
        "repositories": items,
        "timeline": [
            {"id": str(e.id), "repo_full_name": e.repo_full_name, "event_type": e.event_type, "severity": e.severity, "summary": e.summary, "occurred_at": e.occurred_at.isoformat()}
            for e in timeline
        ],
    }


@router_github_account.post("/bulk/plan", status_code=201, dependencies=[Depends(require_csrf)])
def bulk_plan_operations(
    body: BulkPlanRequest,
    request: Request,
    ctx: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    now = _now()
    planned = []
    skipped = []
    ref = body.target_ref or (f"review/bulk-{now.strftime('%Y%m%d-%H%M%S')}" if body.action in ("file_write", "pr_create", "branch_create") else None)
    for aid in body.asset_ids:
        asset = db.get(InfraAsset, aid)
        if not asset or asset.asset_type != "github_repo":
            skipped.append({"asset_id": str(aid), "reason": "Repository not found"})
            continue
        ctrl = db.get(GitHubRepoControl, asset.id)
        if ctrl and ctrl.excluded:
            skipped.append({"repo": asset.target, "reason": "Repository is excluded from management"})
            continue
        if ctrl and (ctrl.read_only or ctrl.is_archived):
            skipped.append({"repo": asset.target, "reason": "Repository is read-only or archived"})
            continue
        sensitive = body.action in SENSITIVE_ACTIONS or bool(ctrl and ctrl.is_production and body.action in ("file_delete", "merge_main", "production_deploy"))
        entry = {
            "asset_id": str(asset.id),
            "repo": asset.target,
            "action": body.action,
            "target_ref": ref,
            "sensitive": sensitive,
            "reversible": body.action not in IRREVERSIBLE_ACTIONS,
            "expected_impact": ACTION_IMPACT[body.action],
        }
        if not body.dry_run:
            op = GitHubMgmtOperation(
                repo_full_name=asset.target,
                action=body.action,
                target_ref=ref,
                sensitive=sensitive,
                requires_owner_approval=sensitive,
                owner_approved=False,
                reversible=body.action not in IRREVERSIBLE_ACTIONS,
                nonce=secrets.token_hex(24),
                expires_at=now + timedelta(minutes=10),
                diff_preview=body.diff_preview,
                expected_impact=ACTION_IMPACT[body.action],
                payload_json={},
                previous_state_json={},
                status="awaiting_approval" if sensitive else "planned",
                requested_by=ctx.user.id,
                created_at=now,
            )
            db.add(op)
            db.flush()
            entry["operation_id"] = str(op.id)
        planned.append(entry)

    if not body.dry_run:
        record_audit(
            db,
            actor_id=ctx.user.id,
            action="github_mgmt.bulk_planned",
            target_type="github_bulk",
            target_id=f"{len(planned)}-repos",
            request_id=get_request_id(request),
            outcome="success",
            change_summary={"action": body.action, "planned": len(planned), "skipped": len(skipped)},
        )
        db.commit()
    return {"dry_run": body.dry_run, "planned_count": len(planned), "skipped_count": len(skipped), "planned": planned, "skipped": skipped}
