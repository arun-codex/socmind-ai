"""Real-time SSE event broker and continuous live alert correlation engine."""

from __future__ import annotations

import asyncio
import json
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any

from sqlalchemy import and_, select
from sqlalchemy.exc import IntegrityError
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
        self._infra_subs: dict[asyncio.Queue[str], asyncio.AbstractEventLoop] = {}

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

    def subscribe_infra(self) -> asyncio.Queue[str]:
        q: asyncio.Queue[str] = asyncio.Queue(maxsize=200)
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = asyncio.get_event_loop()
        self._infra_subs[q] = loop
        return q

    def unsubscribe_infra(self, q: asyncio.Queue[str]) -> None:
        self._infra_subs.pop(q, None)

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

    def publish_infra(self, payload: dict[str, Any]) -> None:
        msg = json.dumps(payload, default=str)

        def _enqueue(queue: asyncio.Queue[str], data: str) -> None:
            if queue.full():
                try:
                    queue.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                queue.put_nowait(data)
            except asyncio.QueueFull:
                pass

        for q, loop in list(self._infra_subs.items()):
            try:
                loop.call_soon_threadsafe(_enqueue, q, msg)
            except RuntimeError:
                self._infra_subs.pop(q, None)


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
    settings = get_settings()
    cp_name = f"ingest_{data_mode}_{source_id}"
    cp = db.get(StreamCheckpoint, cp_name)
    watermark_ts = cp.last_event_time.astimezone(timezone.utc) if cp and cp.last_event_time else None

    # Identify distinct (source_ip, asset_ref, 5-min window) partitions touched by incoming events
    windows: set[tuple[str, str, datetime]] = set()
    for ev in new_events:
        windows.add((str(ev.source_ip), ev.asset_ref, floor_five_minutes_utc(ev.occurred_at)))

    min_win = min(w[2] for w in windows)
    max_win = max(w[2] for w in windows)
    max_win_end = datetime.fromtimestamp(max_win.timestamp() + 300, tz=timezone.utc)

    # Single batch prefetch of all events & existing alerts across touched windows
    all_window_events = db.scalars(
        select(Event)
        .where(
            Event.source_id == source_id,
            Event.occurred_at >= min_win,
            Event.occurred_at < max_win_end,
        )
        .order_by(Event.occurred_at.asc(), Event.event_ref.asc())
    ).all()
    grouped_rows: dict[tuple[str, str, datetime], list[Event]] = defaultdict(list)
    for e in all_window_events:
        key = (str(e.source_ip), e.asset_ref, floor_five_minutes_utc(e.occurred_at))
        if key in windows:
            grouped_rows[key].append(e)

    existing_alerts_map: dict[tuple[str, str, datetime], Alert] = {
        (str(a.source_ip), a.asset_ref, a.window_start.astimezone(timezone.utc)): a
        for a in db.scalars(
            select(Alert)
            .where(
                Alert.import_id.is_(None),
                Alert.source_id == source_id,
                Alert.window_start >= min_win,
                Alert.window_start <= max_win,
            )
            .with_for_update()
        ).all()
    }

    touched_alerts: list[Alert] = []
    for source_ip, asset_ref, win_start in sorted(windows, key=lambda x: x[2]):
        win_end = datetime.fromtimestamp(win_start.timestamp() + 300, tz=timezone.utc)
        group_rows = grouped_rows.get((source_ip, asset_ref, win_start), [])
        existing_alert = existing_alerts_map.get((source_ip, asset_ref, win_start))

        # Enforce configurable allowed lateness against event-time watermark when updating an existing window
        if (
            existing_alert is not None
            and watermark_ts is not None
            and win_end < (watermark_ts - timedelta(seconds=settings.allowed_lateness_seconds))
        ):
            for ev in new_events:
                if (
                    str(ev.source_ip) == source_ip
                    and ev.asset_ref == asset_ref
                    and floor_five_minutes_utc(ev.occurred_at) == win_start
                ):
                    ev.processing_status = "processed"
                    meta = dict(ev.metadata_json or {})
                    meta["late_outside_window"] = True
                    ev.metadata_json = meta
            continue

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

        if existing_alert is not None:
            if existing_alert.state in ("resolved", "false_positive"):
                # Closed investigation policy: preserve verdict, disposition, and score; link new evidence & notify
                facts_copy = dict(existing_alert.facts or {})
                facts_copy["late_evidence_after_close"] = int(facts_copy.get("late_evidence_after_close", 0)) + 1
                facts_copy["last_late_event_at"] = now.isoformat()
                existing_alert.facts = facts_copy
                existing_alert.version += 1
                existing_alert.updated_at = now
                emit_notification(
                    db,
                    ntype="late_evidence_closed",
                    severity="medium",
                    title=f"Late evidence arrived on closed alert ({asset_ref})",
                    summary="New events matched a resolved/false-positive window; verdict preserved and evidence linked.",
                    data_mode=data_mode,
                    target_type="alert",
                    target_id=str(existing_alert.id),
                    dedupe_key=f"late:{existing_alert.id}:{len(group_rows)}",
                )
            else:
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
            created = Alert(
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
            try:
                with db.begin_nested():
                    db.add(created)
                    db.flush()
                alert_obj = created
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
            except IntegrityError:
                # Concurrent insert won the race on uq_alerts_live_group; reload and attach links
                alert_obj = db.scalar(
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
                assert alert_obj is not None
                if alert_obj.state not in ("resolved", "false_positive"):
                    alert_obj.rule_ids = cand.rule_ids
                    alert_obj.facts = cand.facts
                    alert_obj.rule_points = cand.rule_points
                    alert_obj.model_version = cand.model_version
                    alert_obj.model_score = cand.model_score
                    alert_obj.risk = cand.risk
                    alert_obj.version += 1
                    alert_obj.updated_at = now

        # Link any unlinked events in this group via alert_events
        existing_links = set(
            db.scalars(select(AlertEvent.event_id).where(AlertEvent.alert_id == alert_obj.id)).all()
        )
        for ev in group_rows:
            if ev.id not in existing_links:
                try:
                    with db.begin_nested():
                        db.add(AlertEvent(import_id=None, alert_id=alert_obj.id, event_id=ev.id))
                        db.flush()
                except IntegrityError:
                    pass

        db.flush()
        db.refresh(alert_obj)
        touched_alerts.append(alert_obj)

    # Advance monotonic event-time watermark + durable stream checkpoint
    last_ev = max(new_events, key=lambda e: (e.occurred_at, e.ingested_at))
    ev_time_utc = last_ev.occurred_at.astimezone(timezone.utc)
    if cp is None:
        try:
            with db.begin_nested():
                db.add(
                    StreamCheckpoint(
                        stream_name=cp_name,
                        last_event_time=ev_time_utc,
                        last_event_id=last_ev.id,
                        events_processed=len(new_events),
                        updated_at=now,
                    )
                )
                db.flush()
        except IntegrityError:
            pass
    else:
        if cp.last_event_time is None or ev_time_utc > cp.last_event_time.astimezone(timezone.utc):
            cp.last_event_time = ev_time_utc
            cp.last_event_id = last_ev.id
        cp.events_processed += len(new_events)
        cp.updated_at = now

    return touched_alerts
