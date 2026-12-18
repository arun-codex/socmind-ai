"""Database-backed background worker with lease claim, renewal, and crash recovery."""

from __future__ import annotations

import logging
import signal
import sys
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from socmind_service.audit import record_audit
from socmind_service.config import get_settings
from socmind_service.db import get_session_factory, session_scope
from socmind_service.detection import EventInput, detect_and_score_events
from socmind_service.models import Alert, AlertEvent, Asset, Event, ImportJob, ModelRegistry, compute_severity

logger = logging.getLogger("socmind.worker")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s [%(name)s] %(message)s")


def claim_next_import(db: Session, now: datetime | None = None) -> tuple[uuid.UUID, uuid.UUID, int] | None:
    """Atomically claim one queued or lease-expired import job using FOR UPDATE SKIP LOCKED."""
    settings = get_settings()
    current = now or datetime.now(timezone.utc)
    lease_until = current + timedelta(seconds=settings.lease_seconds)

    # First mark jobs whose attempts are exhausted and lease has expired as failed
    exhausted = db.scalars(
        select(ImportJob).where(
            ImportJob.state == "running",
            ImportJob.lease_until < current,
            ImportJob.attempts >= settings.max_import_attempts,
        )
    ).all()
    for job in exhausted:
        job.state = "failed"
        job.lease_token = None
        job.lease_until = None
        job.error_code = "MAX_ATTEMPTS_EXHAUSTED"
        job.finished_at = current
        record_audit(
            db,
            actor_id=None,
            action="import.failed",
            target_type="import",
            target_id=str(job.id),
            request_id=uuid.uuid4(),
            outcome="failure",
            change_summary={"reason": "MAX_ATTEMPTS_EXHAUSTED", "attempts": job.attempts},
        )
    if exhausted:
        db.flush()

    stmt = (
        select(ImportJob)
        .where(
            ImportJob.attempts < settings.max_import_attempts,
            or_(
                ImportJob.state == "queued",
                and_(ImportJob.state == "running", ImportJob.lease_until < current),
            ),
        )
        .order_by(ImportJob.created_at.asc())
        .limit(1)
        .with_for_update(skip_locked=True)
    )
    job = db.scalar(stmt)
    if job is None:
        return None

    token = uuid.uuid4()
    job.state = "running"
    job.attempts = job.attempts + 1
    job.lease_token = token
    job.lease_until = lease_until
    db.flush()
    return job.id, token, job.attempts


def renew_lease(import_id: uuid.UUID, lease_token: uuid.UUID) -> bool:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    with session_scope() as db:
        job = db.scalar(
            select(ImportJob)
            .where(
                ImportJob.id == import_id,
                ImportJob.state == "running",
                ImportJob.lease_token == lease_token,
            )
            .with_for_update()
        )
        if job is None or (job.lease_until and job.lease_until < now):
            return False
        job.lease_until = now + timedelta(seconds=settings.lease_seconds)
        return True


def process_claimed_job(import_id: uuid.UUID, lease_token: uuid.UUID, use_ml: bool = True) -> bool:
    """Compute detection & scoring outside transaction, then verify lease and commit atomically."""
    # Step 1: Load normalized events and asset criticality (read-only)
    with session_scope() as db:
        raw_events = db.scalars(
            select(Event)
            .where(Event.import_id == import_id)
            .order_by(Event.occurred_at.asc(), Event.event_ref.asc())
        ).all()
        assets = db.scalars(select(Asset)).all()
        asset_map = {a.asset_ref: a.critical for a in assets}
        event_inputs = [
            EventInput(
                id=e.id,
                event_ref=e.event_ref,
                occurred_at=e.occurred_at,
                source_ip=str(e.source_ip),
                user_ref=e.user_ref,
                asset_ref=e.asset_ref,
                outcome=e.outcome,
            )
            for e in raw_events
        ]

    # Step 2: Run detection & scoring outside DB lock
    batch_result = detect_and_score_events(event_inputs, asset_map, use_ml=use_ml)

    # Step 3: Re-lock job, verify lease ownership & expiry, commit alerts + evidence links + completion
    now = datetime.now(timezone.utc)
    with session_scope() as db:
        job = db.scalar(
            select(ImportJob)
            .where(ImportJob.id == import_id)
            .with_for_update()
        )
        if (
            job is None
            or job.state != "running"
            or job.lease_token != lease_token
            or job.lease_until is None
            or job.lease_until < now
        ):
            logger.warning("Lease lost before commit for import %s", import_id)
            return False

        # Ensure any referenced model_version exists in models registry if ML ran
        for cand in batch_result.alerts:
            if cand.model_version is not None:
                existing_model = db.get(ModelRegistry, cand.model_version)
                if existing_model is None:
                    # Safety fallback if model registry row is absent
                    raise RuntimeError("Unregistered model version")

        for cand in batch_result.alerts:
            alert_id = uuid.uuid4()
            facts_with_groups = dict(cand.facts)
            facts_with_groups["batch_group_count"] = batch_result.group_count
            alert = Alert(
                id=alert_id,
                import_id=import_id,
                source_ip=cand.source_ip,
                asset_ref=cand.asset_ref,
                window_start=cand.window_start,
                rule_ids=cand.rule_ids,
                rule_version=cand.rule_version,
                facts=facts_with_groups,
                critical_snapshot=cand.critical_snapshot,
                rule_points=cand.rule_points,
                model_version=cand.model_version,
                model_score=cand.model_score,
                risk=cand.risk,
                state="new",
                version=1,
            )
            db.add(alert)
            db.flush()
            for ev_id in cand.event_ids:
                db.add(
                    AlertEvent(
                        import_id=import_id,
                        alert_id=alert_id,
                        event_id=ev_id,
                    )
                )

        job.state = "complete"
        job.lease_token = None
        job.lease_until = None
        job.error_code = None
        job.finished_at = now
        record_audit(
            db,
            actor_id=None,
            action="import.completed",
            target_type="import",
            target_id=str(import_id),
            request_id=uuid.uuid4(),
            outcome="success",
            change_summary={
                "groups": batch_result.group_count,
                "alerts": len(batch_result.alerts),
            },
        )
    return True


def run_once(use_ml: bool = True) -> bool:
    """Claim and process a single queued/expired job if available. Returns True if a job was processed."""
    with session_scope() as db:
        claimed = claim_next_import(db)
    if claimed is None:
        return False

    import_id, lease_token, attempt = claimed
    logger.info("Claimed import %s (attempt %s)", import_id, attempt)

    stop_renew = threading.Event()
    settings = get_settings()

    def _renew_loop() -> None:
        while not stop_renew.wait(settings.lease_renew_seconds):
            try:
                if not renew_lease(import_id, lease_token):
                    break
            except Exception:  # noqa: BLE001
                break

    renew_thread = threading.Thread(target=_renew_loop, daemon=True)
    renew_thread.start()
    try:
        return process_claimed_job(import_id, lease_token, use_ml=use_ml)
    except Exception as exc:  # noqa: BLE001
        logger.exception("Processing failed for import %s: %s", import_id, type(exc).__name__)
        now = datetime.now(timezone.utc)
        with session_scope() as db:
            job = db.scalar(
                select(ImportJob)
                .where(ImportJob.id == import_id, ImportJob.lease_token == lease_token)
                .with_for_update()
            )
            if job is not None:
                if job.attempts >= settings.max_import_attempts:
                    job.state = "failed"
                    job.error_code = "PROCESSING_ERROR"
                    job.finished_at = now
                else:
                    job.state = "queued"
                    job.error_code = "RETRY_SCHEDULED"
                job.lease_token = None
                job.lease_until = None
        return False
    finally:
        stop_renew.set()
        renew_thread.join(timeout=1.0)


def main() -> None:
    settings = get_settings()
    running = True

    def _handle_sig(_signum, _frame):
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    logger.info("SOCMind AI worker started (poll=%ss)", settings.worker_poll_seconds)
    while running:
        try:
            did_work = run_once(use_ml=True)
            if not did_work:
                time.sleep(settings.worker_poll_seconds)
        except Exception as exc:  # noqa: BLE001
            logger.error("Worker loop error: %s", type(exc).__name__)
            time.sleep(settings.worker_poll_seconds)
    logger.info("SOCMind AI worker stopped cleanly.")


if __name__ == "__main__":
    main()
