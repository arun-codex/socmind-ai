"""Real-time SSE event broker and continuous live alert correlation engine."""

from __future__ import annotations

import asyncio
import json
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any

from sqlalchemy import and_, select
from sqlalchemy.orm import Session

from socmind_service.config import get_settings
from socmind_service.detection import EventInput, detect_and_score_events, floor_five_minutes_utc
from socmind_service.geoip import resolve_ip_location
from socmind_service.models import Alert, AlertEvent, Asset, Event, StreamCheckpoint
from socmind_service.notifications import emit_notification


class SSEBroker:
    """Bounded in-memory fan-out broker for committed events and alerts."""

    def __init__(self) -> None:
        self._event_subs: set[asyncio.Queue[str]] = set()
        self._alert_subs: set[asyncio.Queue[str]] = set()

    def subscribe_events(self) -> asyncio.Queue[str]:
        q: asyncio.Queue[str] = asyncio.Queue(maxsize=200)
        self._event_subs.add(q)
        return q

    def unsubscribe_events(self, q: asyncio.Queue[str]) -> None:
        self._event_subs.discard(q)

    def subscribe_alerts(self) -> asyncio.Queue[str]:
        q: asyncio.Queue[str] = asyncio.Queue(maxsize=200)
        self._alert_subs.add(q)
        return q

    def unsubscribe_alerts(self, q: asyncio.Queue[str]) -> None:
        self._alert_subs.discard(q)

    def publish_event(self, payload: dict[str, Any]) -> None:
        msg = json.dumps(payload, default=str)
        for q in list(self._event_subs):
            if q.full():
                try:
                    q.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                q.put_nowait(msg)
            except asyncio.QueueFull:
                pass

    def publish_alert(self, payload: dict[str, Any]) -> None:
        msg = json.dumps(payload, default=str)
        for q in list(self._alert_subs):
            if q.full():
                try:
                    q.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                q.put_nowait(msg)
            except asyncio.QueueFull:
                pass


sse_broker = SSEBroker()


def correlate_source_events(
    db: Session,
    *,
    source_id: uuid.UUID,
    new_events: list[Event],
    data_mode: str,
    use_ml: bool = True,
) -> list[Alert]:
    """Correlate newly ingested live/demo stream events continuously into existing or new alerts.

    Preserves investigation state, owner, incident links, and notes when updating an active episode!
    """
    if not new_events:
        return []

    assets = db.scalars(select(Asset)).all()
    asset_map = {a.asset_ref: a.critical for a in assets}
    now = datetime.now(timezone.utc)

    # Identify distinct (source_ip, asset_ref, 5-min window) partitions touched by incoming events
    windows: set[tuple[str, str, datetime]] = set()
    for ev in new_events:
        windows.add((str(ev.source_ip), ev.asset_ref, floor_five_minutes_utc(ev.occurred_at)))

    touched_alerts: list[Alert] = []
    for source_ip, asset_ref, win_start in sorted(windows, key=lambda x: x[2]):
        win_end = datetime.fromtimestamp(win_start.timestamp() + 300, tz=timezone.utc)
        # Load all events in this (source_id, source_ip, asset_ref, window) so out-of-order/late events
        # correlate smoothly across batches
        group_rows = db.scalars(
            select(Event)
            .where(
                Event.source_id == source_id,
                Event.source_ip == source_ip,
                Event.asset_ref == asset_ref,
                Event.occurred_at >= win_start,
                Event.occurred_at < win_end,
            )
            .order_by(Event.occurred_at.asc(), Event.event_ref.asc())
        ).all()

        ev_inputs = [
            EventInput(
                id=e.id,
                event_ref=e.event_ref,
                occurred_at=e.occurred_at,
                source_ip=str(e.source_ip),
                user_ref=e.user_ref,
                asset_ref=e.asset_ref,
                outcome=e.outcome,
            )
            for e in group_rows
        ]
        res = detect_and_score_events(ev_inputs, asset_map, use_ml=use_ml)
        if not res.alerts:
            for e in group_rows:
                e.processing_status = "processed"
            continue

        cand = res.alerts[0]
        geo = resolve_ip_location(db, source_ip, data_mode=data_mode)
        for e in group_rows:
            e.processing_status = "processed"
            e.rule_refs = list(cand.rule_ids)
            e.country_code = geo.country_code
            e.severity = "critical" if cand.risk >= 90 else "high" if cand.risk >= 70 else "medium"

        # Check if an alert already exists for this exact episode (import_id IS NULL & source_id matches)
        existing_alert = db.scalar(
            select(Alert)
            .where(
                Alert.import_id.is_(None),
                Alert.source_id == source_id,
                Alert.source_ip == source_ip,
                Alert.asset_ref == asset_ref,
                Alert.window_start == win_start,
            )
            .with_for_update()
        )

        if existing_alert is not None:
            # Update facts/rules/score while preserving analyst state, owner, incident_id, and disposition!
            existing_alert.rule_ids = cand.rule_ids
            existing_alert.facts = cand.facts
            existing_alert.rule_points = cand.rule_points
            existing_alert.model_version = cand.model_version
            existing_alert.model_score = cand.model_score
            existing_alert.risk = cand.risk
            existing_alert.country_code = geo.country_code
            existing_alert.version += 1
            existing_alert.updated_at = now
            alert_obj = existing_alert
        else:
            alert_obj = Alert(
                id=uuid.uuid4(),
                import_id=None,
                source_id=source_id,
                source_ip=source_ip,
                asset_ref=asset_ref,
                window_start=win_start,
                rule_ids=cand.rule_ids,
                rule_version=cand.rule_version,
                facts=cand.facts,
                critical_snapshot=cand.critical_snapshot,
                rule_points=cand.rule_points,
                model_version=cand.model_version,
                model_score=cand.model_score,
                risk=cand.risk,
                state="new",
                version=1,
                data_mode=data_mode,
                country_code=geo.country_code,
                created_at=now,
                updated_at=now,
            )
            db.add(alert_obj)
            db.flush()

            if cand.risk >= 70:
                sev_label = "critical" if cand.risk >= 90 else "high"
                emit_notification(
                    db,
                    ntype=f"{sev_label}_alert",
                    severity=sev_label,
                    title=f"New {sev_label} alert on {asset_ref}",
                    summary=f"Rules {', '.join(cand.rule_ids)} triggered (risk {cand.risk}/100).",
                    data_mode=data_mode,
                    target_type="alert",
                    target_id=str(alert_obj.id),
                    dedupe_key=f"alert:{alert_obj.id}",
                )

        # Link any unlinked events in this group via alert_events
        existing_links = set(
            db.scalars(select(AlertEvent.event_id).where(AlertEvent.alert_id == alert_obj.id)).all()
        )
        for ev in group_rows:
            if ev.id not in existing_links:
                db.add(AlertEvent(import_id=None, alert_id=alert_obj.id, event_id=ev.id))

        db.flush()
        db.refresh(alert_obj)
        touched_alerts.append(alert_obj)

    # Update durable stream checkpoint
    last_ev = max(new_events, key=lambda e: e.ingested_at)
    cp_name = f"ingest_{data_mode}"
    cp = db.get(StreamCheckpoint, cp_name)
    if cp is None:
        db.add(
            StreamCheckpoint(
                stream_name=cp_name,
                last_event_time=last_ev.ingested_at,
                last_event_id=last_ev.id,
                events_processed=len(new_events),
                updated_at=now,
            )
        )
    else:
        cp.last_event_time = last_ev.ingested_at
        cp.last_event_id = last_ev.id
        cp.events_processed += len(new_events)
        cp.updated_at = now

    return touched_alerts
