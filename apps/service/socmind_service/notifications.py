"""Centralized notification emitter with deduplication and cooldown enforcement."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from socmind_service.models import Notification


def emit_notification(
    db: Session,
    *,
    ntype: str,
    severity: str,
    title: str,
    summary: str,
    data_mode: str = "demo",
    target_type: str | None = None,
    target_id: str | None = None,
    dedupe_key: str | None = None,
    cooldown_seconds: int = 60,
    user_id: uuid.UUID | None = None,
) -> Notification | None:
    """Create a notification unless a matching dedupe_key fired within cooldown_seconds."""
    now = datetime.now(timezone.utc)
    if dedupe_key:
        cutoff = now - timedelta(seconds=cooldown_seconds)
        recent = db.scalar(
            select(Notification).where(
                Notification.dedupe_key == dedupe_key,
                Notification.data_mode == data_mode,
                Notification.created_at >= cutoff,
            )
        )
        if recent is not None:
            return None

    notif = Notification(
        id=uuid.uuid4(),
        user_id=user_id,
        ntype=ntype[:64],
        severity=severity[:24],
        title=title[:160],
        summary=summary[:400],
        target_type=target_type[:32] if target_type else None,
        target_id=str(target_id)[:80] if target_id else None,
        data_mode=data_mode,
        dedupe_key=dedupe_key[:120] if dedupe_key else None,
        read=False,
        created_at=now,
    )
    db.add(notif)
    return notif
