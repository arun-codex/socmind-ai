"""Append-only audit logging helper (never logs credentials, tokens, or note bodies)."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.orm import Session

from socmind_service.models import AuditLog


def record_audit(
    db: Session,
    *,
    actor_id: uuid.UUID | None,
    action: str,
    target_type: str,
    target_id: str,
    request_id: uuid.UUID,
    outcome: str,
    change_summary: dict[str, Any] | None = None,
) -> None:
    entry = AuditLog(
        id=uuid.uuid4(),
        actor_id=actor_id,
        action=action,
        target_type=target_type,
        target_id=str(target_id)[:80],
        request_id=request_id,
        outcome=outcome,
        change_summary=change_summary or {},
    )
    db.add(entry)
