"""Shared detection rules (R1, R2, R3) and version 1 risk scoring engine."""

from __future__ import annotations

import uuid
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal, ROUND_HALF_UP
from typing import Any, Sequence

from socmind_service.ml_runtime import MLInferenceResult, model_runtime

RULE_VERSION = "v1"
WINDOW_SECONDS = 300
R1_SPAN_SECONDS = 120
R1_FAILURE_THRESHOLD = 5
R2_ACCOUNT_THRESHOLD = 5
VOLUME_BONUS_THRESHOLD = 10


@dataclass(frozen=True)
class EventInput:
    id: uuid.UUID
    event_ref: str
    occurred_at: datetime
    source_ip: str
    user_ref: str
    asset_ref: str
    outcome: str


@dataclass(frozen=True)
class CandidateAlert:
    source_ip: str
    asset_ref: str
    window_start: datetime
    rule_ids: list[str]
    rule_version: str
    facts: dict[str, Any]
    critical_snapshot: bool
    rule_points: int
    model_version: str | None
    model_score: Decimal | None
    risk: int
    event_ids: list[uuid.UUID]


@dataclass(frozen=True)
class DetectionBatchResult:
    group_count: int
    alerts: list[CandidateAlert]


def floor_five_minutes_utc(dt: datetime) -> datetime:
    utc = dt.astimezone(timezone.utc)
    epoch = int(utc.timestamp())
    floored = epoch - (epoch % WINDOW_SECONDS)
    return datetime.fromtimestamp(floored, tz=timezone.utc)


def _round_half_up_ml_points(model_score: Decimal) -> int:
    return int((model_score * Decimal("10")).quantize(Decimal("1"), rounding=ROUND_HALF_UP))


def detect_and_score_events(
    events: Sequence[EventInput],
    asset_critical_map: dict[str, bool],
    use_ml: bool = True,
) -> DetectionBatchResult:
    """Group events by (source_ip, asset_ref, 5-min UTC window), apply R1/R2/R3, and score."""
    groups: dict[tuple[str, str, datetime], list[EventInput]] = defaultdict(list)
    for ev in events:
        win = floor_five_minutes_utc(ev.occurred_at)
        groups[(ev.source_ip, ev.asset_ref, win)].append(ev)

    candidates: list[CandidateAlert] = []
    for (source_ip, asset_ref, window_start), group_events in groups.items():
        sorted_events = sorted(group_events, key=lambda e: (e.occurred_at, e.event_ref))

        per_account_failures: dict[str, deque[datetime]] = defaultdict(deque)
        per_account_total_failures: dict[str, int] = defaultdict(int)
        r1_threshold_times: dict[str, datetime] = {}
        failed_accounts: set[str] = set()
        failure_timestamps: list[datetime] = []
        success_count = 0
        r3_matched = False
        first_r3_delay: float | None = None

        for ev in sorted_events:
            ts = ev.occurred_at.astimezone(timezone.utc)
            if ev.outcome == "failure":
                failure_timestamps.append(ts)
                failed_accounts.add(ev.user_ref)
                per_account_total_failures[ev.user_ref] += 1

                q = per_account_failures[ev.user_ref]
                while q and (ts - q[0]).total_seconds() > R1_SPAN_SECONDS:
                    q.popleft()
                q.append(ts)

                if len(q) >= R1_FAILURE_THRESHOLD and ev.user_ref not in r1_threshold_times:
                    r1_threshold_times[ev.user_ref] = ts
            else:
                success_count += 1
                if ev.user_ref in r1_threshold_times and ts > r1_threshold_times[ev.user_ref]:
                    r3_matched = True
                    delay = (ts - r1_threshold_times[ev.user_ref]).total_seconds()
                    if first_r3_delay is None or delay < first_r3_delay:
                        first_r3_delay = delay

        r1 = len(r1_threshold_times) > 0
        r2 = len(failed_accounts) >= R2_ACCOUNT_THRESHOLD
        r3 = r3_matched

        if not (r1 or r2 or r3):
            continue

        rule_ids: list[str] = []
        if r1:
            rule_ids.append("R1")
        if r2:
            rule_ids.append("R2")
        if r3:
            rule_ids.append("R3")

        failure_count = len(failure_timestamps)
        total_events = len(sorted_events)
        critical = bool(asset_critical_map.get(asset_ref, False))

        strongest_points = 75 if r3 else (55 if r2 else 45)
        breadth_bonus = 10 if (r1 and r2) else 0
        asset_bonus = 10 if critical else 0
        volume_bonus = 5 if failure_count >= VOLUME_BONUS_THRESHOLD else 0
        rule_points = strongest_points + breadth_bonus + asset_bonus + volume_bonus

        max_account_failures = max(per_account_total_failures.values(), default=0)
        shortest_gap: float | None = None
        if len(failure_timestamps) >= 2:
            gaps = [
                (failure_timestamps[i] - failure_timestamps[i - 1]).total_seconds()
                for i in range(1, len(failure_timestamps))
            ]
            shortest_gap = min(gaps)

        window_span = (
            sorted_events[-1].occurred_at - sorted_events[0].occurred_at
        ).total_seconds()
        concentration_ratio = round(max_account_failures / failure_count, 6) if failure_count else 0.0
        success_ratio = round(success_count / total_events, 6) if total_events else 0.0

        facts: dict[str, Any] = {
            "failure_count": failure_count,
            "success_count": success_count,
            "total_events": total_events,
            "distinct_failed_accounts": len(failed_accounts),
            "max_account_failures": max_account_failures,
            "window_span_seconds": round(window_span, 3),
            "shortest_failure_gap_seconds": round(shortest_gap, 3) if shortest_gap is not None else 0.0,
            "missing_shortest_gap": 1 if shortest_gap is None else 0,
            "success_delay_seconds": round(first_r3_delay, 3) if first_r3_delay is not None else 0.0,
            "missing_success_delay": 1 if first_r3_delay is None else 0,
            "failure_concentration_ratio": concentration_ratio,
            "success_ratio": success_ratio,
            "asset_critical": 1 if critical else 0,
            "success_after_r1": 1 if r3 else 0,
            "first_event_at": sorted_events[0].occurred_at.astimezone(timezone.utc).isoformat(),
            "last_event_at": sorted_events[-1].occurred_at.astimezone(timezone.utc).isoformat(),
            "r1_threshold_accounts": sorted(r1_threshold_times.keys()),
            "mitre_attack": ["T1110"],
            "score_breakdown": {
                "strongest_rule": rule_ids[-1],
                "strongest_points": strongest_points,
                "breadth_bonus": breadth_bonus,
                "asset_bonus": asset_bonus,
                "volume_bonus": volume_bonus,
                "ml_adjustment": 0,
            },
            "ml_status": "rules_only",
        }

        ml_res: MLInferenceResult
        if use_ml:
            ml_res = model_runtime.score(facts)
        else:
            ml_res = MLInferenceResult(model_version=None, model_score=None, status="rules_only")

        model_score_dec: Decimal | None = None
        ml_adj = 0
        if ml_res.model_version is not None and ml_res.model_score is not None:
            model_score_dec = Decimal(f"{ml_res.model_score:.6f}")
            ml_adj = _round_half_up_ml_points(model_score_dec)

        facts["score_breakdown"]["ml_adjustment"] = ml_adj
        facts["ml_status"] = ml_res.status
        if ml_res.reason:
            facts["ml_reason"] = ml_res.reason

        final_risk = min(100, rule_points + ml_adj)

        candidates.append(
            CandidateAlert(
                source_ip=source_ip,
                asset_ref=asset_ref,
                window_start=window_start,
                rule_ids=rule_ids,
                rule_version=RULE_VERSION,
                facts=facts,
                critical_snapshot=critical,
                rule_points=rule_points,
                model_version=ml_res.model_version if model_score_dec is not None else None,
                model_score=model_score_dec,
                risk=final_risk,
                event_ids=[ev.id for ev in sorted_events],
            )
        )

    candidates.sort(key=lambda c: (-c.risk, -c.window_start.timestamp(), c.source_ip, c.asset_ref))
    return DetectionBatchResult(group_count=len(groups), alerts=candidates)
