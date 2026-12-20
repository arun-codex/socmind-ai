"""SOCMind AI 6.3 — Authorized GitHub Read/Write Management API.

Enforces:
- Separate read-only (GITHUB_TOKEN) vs privileged management (GITHUB_MGMT_TOKEN) credentials.
- Admin-only + CSRF + explicit confirmation + expiry + replay-proof nonce.
- Ordinary writes default to review/* branches.
- Explicit owner_approved=true required for sensitive actions:
  main merges, production deployments, destructive deletes, workflow edits,
  branch protection edits, secret updates, and collaborator changes.
- Secret values are NEVER stored, logged, or returned.
- Never simulates success when management credentials are absent.
"""
from __future__ import annotations

import os
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from socmind_service.audit import record_audit
from socmind_service.config import get_settings
from socmind_service.db import get_db
from socmind_service.models import GitHubMgmtOperation, GitHubRepoControl, InfraAsset
from socmind_service.security import (
    AuthContext,
    get_request_id,
    require_admin,
    require_csrf,
    require_staff,
)

router_github_mgmt = APIRouter(prefix="/api/v1/github/mgmt", tags=["github-management"])

REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")

SENSITIVE_ACTIONS = {
    "merge_main",
    "production_deploy",
    "repo_delete",
    "file_delete",
    "workflow_edit",
    "branch_protection_edit",
    "secret_update",
    "collaborator_change",
}

IRREVERSIBLE_ACTIONS = {"repo_delete", "secret_update"}

ACTION_IMPACT = {
    "repo_create": "Creates a new authorized repository.",
    "repo_configure": "Updates repository settings/description/topics.",
    "file_write": "Creates or updates a file on a review branch.",
    "file_delete": "Deletes a file from the target branch.",
    "branch_create": "Creates a new branch.",
    "pr_create": "Opens a pull request for review.",
    "pr_merge_review": "Merges a pull request into a non-protected review branch.",
    "merge_main": "Merges changes into main (requires explicit owner approval).",
    "issue_manage": "Creates, edits, labels, or closes an issue.",
    "workflow_dispatch": "Triggers a GitHub Actions workflow run.",
    "workflow_cancel": "Cancels an in-progress workflow run.",
    "workflow_edit": "Modifies a workflow YAML file (requires explicit owner approval).",
    "release_create": "Creates a release/tag.",
    "production_deploy": "Triggers a production deployment (requires explicit owner approval).",
    "security_alert_update": "Updates Dependabot/Code Scanning alert disposition.",
    "collaborator_change": "Modifies collaborator access (requires explicit owner approval).",
    "branch_protection_edit": "Modifies branch protection/rulesets (requires explicit owner approval).",
    "secret_update": "Updates secret/variable metadata (value never stored; irreversible).",
    "repo_delete": "Permanently deletes repository (irreversible; requires explicit owner approval).",
}

ManagementAction = Literal[
    "repo_create",
    "repo_configure",
    "file_write",
    "file_delete",
    "branch_create",
    "pr_create",
    "pr_merge_review",
    "merge_main",
    "issue_manage",
    "workflow_dispatch",
    "workflow_cancel",
    "workflow_edit",
    "release_create",
    "production_deploy",
    "security_alert_update",
    "collaborator_change",
    "branch_protection_edit",
    "secret_update",
    "repo_delete",
]


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _err(status: int, code: str, message: str):
    raise HTTPException(status_code=status, detail={"code": code, "message": message})


def _mgmt_token() -> str:
    return os.getenv("GITHUB_MGMT_TOKEN", "").strip()


def _op_to_dict(op: GitHubMgmtOperation) -> dict:
    return {
        "id": str(op.id),
        "repo_full_name": op.repo_full_name,
        "action": op.action,
        "target_ref": op.target_ref,
        "sensitive": op.sensitive,
        "requires_owner_approval": op.requires_owner_approval,
        "owner_approved": op.owner_approved,
        "reversible": op.reversible,
        "nonce": op.nonce,
        "expires_at": op.expires_at.isoformat(),
        "diff_preview": op.diff_preview,
        "expected_impact": op.expected_impact,
        "status": op.status,
        "verification_note": op.verification_note,
        "created_at": op.created_at.isoformat(),
        "completed_at": op.completed_at.isoformat() if op.completed_at else None,
    }


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PlanOperationRequest(StrictModel):
    repo_full_name: str = Field(min_length=3, max_length=180)
    action: ManagementAction
    target_ref: str | None = Field(default=None, max_length=160)
    diff_preview: str | None = Field(default=None, max_length=2000)
    expires_in_seconds: int = Field(default=600, ge=60, le=1800)
    metadata: dict = Field(default_factory=dict)


class ExecuteOperationRequest(StrictModel):
    confirm: bool = False
    owner_approved: bool = False
    nonce: str = Field(min_length=16, max_length=64)


@router_github_mgmt.get("/status")
def mgmt_status(_ctx: AuthContext = Depends(require_staff)):
    s = get_settings()
    return {
        "readonly_token_configured": bool(s.github_token.strip()),
        "mgmt_token_configured": bool(_mgmt_token()),
        "github_app_configured": bool(os.getenv("GITHUB_APP_ID", "").strip() and os.getenv("GITHUB_APP_PRIVATE_KEY_PATH", "").strip()),
        "default_write_branch_policy": "review/*",
        "branch_protection_bypass_allowed": False,
        "sensitive_actions": sorted(SENSITIVE_ACTIONS),
        "irreversible_actions": sorted(IRREVERSIBLE_ACTIONS),
    }


@router_github_mgmt.get("/operations")
def list_operations(
    repo: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    ctx: AuthContext = Depends(require_staff),
    db: Session = Depends(get_db),
):
    if ctx.user.role == "viewer":
        _err(403, "FORBIDDEN", "Viewers cannot access GitHub management operations.")
    stmt = select(GitHubMgmtOperation)
    if repo:
        stmt = stmt.where(GitHubMgmtOperation.repo_full_name == repo)
    rows = list(db.scalars(stmt.order_by(GitHubMgmtOperation.created_at.desc()).limit(limit)))
    return {"items": [_op_to_dict(r) for r in rows]}


@router_github_mgmt.post("/operations/plan", status_code=201, dependencies=[Depends(require_csrf)])
def plan_operation(
    body: PlanOperationRequest,
    request: Request,
    ctx: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    repo = body.repo_full_name.strip()
    if not REPO_RE.fullmatch(repo):
        _err(422, "INVALID_REPO_NAME", "Repository must match 'owner/repo'.")

    # Enforce per-repo read-only / archived restrictions
    repo_asset = db.scalar(select(InfraAsset).where(InfraAsset.asset_type == "github_repo", InfraAsset.target == repo))
    if repo_asset:
        ctrl = db.get(GitHubRepoControl, repo_asset.id)
        if ctrl and (ctrl.read_only or ctrl.is_archived):
            _err(403, "REPO_READ_ONLY", f"Repository '{repo}' is read-only or archived; write operation refused.")

    # Never allow secret values in metadata!
    forbidden_keys = {"secret", "secret_value", "token", "password", "private_key"}
    if any(k.lower() in forbidden_keys for k in body.metadata.keys()):
        _err(422, "SECRET_VALUE_FORBIDDEN", "Secret values must never be submitted in operation metadata.")

    # Default ordinary writes to review/* branch
    ref = body.target_ref
    if body.action in ("file_write", "pr_create", "branch_create") and not ref:
        ref = f"review/{_now().strftime('%Y%m%d-%H%M%S')}"
    sensitive = body.action in SENSITIVE_ACTIONS or (ref in ("main", "master") and body.action in ("file_write", "file_delete", "pr_merge_review"))
    reversible = body.action not in IRREVERSIBLE_ACTIONS
    now = _now()
    op = GitHubMgmtOperation(
        repo_full_name=repo,
        action=body.action,
        target_ref=ref,
        sensitive=sensitive,
        requires_owner_approval=sensitive,
        owner_approved=False,
        reversible=reversible,
        nonce=secrets.token_hex(24),
        expires_at=now + timedelta(seconds=body.expires_in_seconds),
        diff_preview=body.diff_preview[:2000] if body.diff_preview else None,
        expected_impact=ACTION_IMPACT[body.action],
        payload_json=body.metadata,
        previous_state_json={},
        status="awaiting_approval" if sensitive else "planned",
        requested_by=ctx.user.id,
        created_at=now,
    )
    db.add(op)
    db.flush()
    record_audit(
        db,
        actor_id=ctx.user.id,
        action="github_mgmt.operation_planned",
        target_type="github_mgmt_operation",
        target_id=str(op.id),
        request_id=get_request_id(request),
        outcome="success",
        change_summary={"repo": repo, "action": body.action, "sensitive": sensitive, "ref": ref},
    )
    db.commit()
    return _op_to_dict(op)


@router_github_mgmt.post("/operations/{op_id}/execute", dependencies=[Depends(require_csrf)])
def execute_operation(
    op_id: uuid.UUID,
    body: ExecuteOperationRequest,
    request: Request,
    ctx: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    if not body.confirm:
        _err(422, "CONFIRMATION_REQUIRED", "Explicit confirm=true is required.")
    op = db.scalar(select(GitHubMgmtOperation).where(GitHubMgmtOperation.id == op_id).with_for_update())
    if not op:
        _err(404, "OPERATION_NOT_FOUND", "Operation not found.")
    if not secrets.compare_digest(op.nonce, body.nonce):
        _err(403, "NONCE_MISMATCH", "Operation nonce mismatch (replay protection).")
    if op.status not in ("planned", "awaiting_approval"):
        _err(409, "INVALID_OPERATION_STATE", f"Cannot execute operation in status '{op.status}'.")
    now = _now()
    if op.expires_at < now:
        op.status = "expired"
        op.completed_at = now
        db.commit()
        _err(409, "OPERATION_EXPIRED", "Operation expired before execution.")
    if op.requires_owner_approval and not body.owner_approved:
        _err(403, "OWNER_APPROVAL_REQUIRED", f"Sensitive action '{op.action}' requires explicit owner_approved=true.")

    op.owner_approved = body.owner_approved
    if not _mgmt_token():
        op.status = "unsupported"
        op.completed_at = now
        op.verification_note = "GITHUB_MGMT_TOKEN is not configured on backend; live write refused (never simulated)."
        record_audit(
            db,
            actor_id=ctx.user.id,
            action="github_mgmt.execute_refused_no_creds",
            target_type="github_mgmt_operation",
            target_id=str(op.id),
            request_id=get_request_id(request),
            outcome="failure",
        )
        db.commit()
        _err(409, "MGMT_CREDENTIAL_NOT_CONFIGURED", op.verification_note)

    # Actual live writes remain explicitly gated behind dedicated disposable-repo verification.
    op.status = "unsupported"
    op.completed_at = now
    op.verification_note = "Live GitHub write adapter awaits owner-authorized disposable test repository verification."
    db.commit()
    _err(409, "DISPOSABLE_TEST_REQUIRED", op.verification_note)


@router_github_mgmt.post("/operations/{op_id}/cancel", dependencies=[Depends(require_csrf)])
def cancel_operation(
    op_id: uuid.UUID,
    request: Request,
    ctx: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    op = db.get(GitHubMgmtOperation, op_id)
    if not op:
        _err(404, "OPERATION_NOT_FOUND", "Operation not found.")
    if op.status not in ("planned", "awaiting_approval"):
        _err(409, "CANNOT_CANCEL", f"Cannot cancel operation in status '{op.status}'.")
    op.status = "cancelled"
    op.completed_at = _now()
    op.verification_note = "Cancelled by admin."
    record_audit(
        db,
        actor_id=ctx.user.id,
        action="github_mgmt.operation_cancelled",
        target_type="github_mgmt_operation",
        target_id=str(op.id),
        request_id=get_request_id(request),
        outcome="success",
    )
    db.commit()
    return _op_to_dict(op)


@router_github_mgmt.post("/operations/{op_id}/rollback", dependencies=[Depends(require_csrf)])
def rollback_operation(
    op_id: uuid.UUID,
    request: Request,
    ctx: AuthContext = Depends(require_admin),
    db: Session = Depends(get_db),
):
    op = db.get(GitHubMgmtOperation, op_id)
    if not op:
        _err(404, "OPERATION_NOT_FOUND", "Operation not found.")
    if not op.reversible:
        _err(409, "IRREVERSIBLE_OPERATION", f"Action '{op.action}' is irreversible and cannot be rolled back.")
    if op.status != "executed_verified":
        _err(409, "CANNOT_ROLLBACK", f"Only executed_verified operations can be rolled back (current: '{op.status}').")
    op.status = "rolled_back"
    op.completed_at = _now()
    record_audit(
        db,
        actor_id=ctx.user.id,
        action="github_mgmt.operation_rolled_back",
        target_type="github_mgmt_operation",
        target_id=str(op.id),
        request_id=get_request_id(request),
        outcome="success",
    )
    db.commit()
    return _op_to_dict(op)
