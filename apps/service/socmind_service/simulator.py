"""Deterministic synthetic event simulator for Demo Mode (strictly isolated from Live Mode)."""

from __future__ import annotations

import hashlib
import random
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import delete, select

from socmind_service.db import session_scope
from socmind_service.geoip import SIMULATED_DEMO_GEO, resolve_ip_location
from socmind_service.models import Alert, AlertEvent, Event, Incident, LogSource, Notification, SourceHealth
from socmind_service.notifications import emit_notification
from socmind_service.realtime import correlate_source_events, sse_broker

REGION_IPS: dict[str, list[str]] = {
    "global": list(SIMULATED_DEMO_GEO.keys()),
    "eu": ["192.0.2.10", "192.0.2.50", "192.0.2.60"],
    "apac": ["192.0.2.20", "192.0.2.40", "192.0.2.70"],
    "na": ["192.0.2.30", "192.0.2.80"],
}

SCENARIO_CATALOG = [
    {"id": "normal_activity", "label": "Normal authentication activity", "description": "Ordinary successful logins across portal and payroll."},
    {"id": "repeated_failures", "label": "Repeated failed authentication (R1)", "description": "Single account fails 6 times within 60 seconds."},
    {"id": "multi_account_spray", "label": "Multiple affected accounts (R2)", "description": "Password spraying across 6 distinct synthetic aliases."},
    {"id": "success_after_failures", "label": "Success after repeated failures (R3)", "description": "Five rapid failures on payroll followed by a successful login."},
    {"id": "unusual_timing", "label": "Unusual login timing burst", "description": "Rapid off-hours failure burst against VPN gateway."},
    {"id": "high_volume", "label": "High-volume credential attack (R1+R2+R3)", "description": "12 failures across 6 accounts with follow-up success on payroll."},
    {"id": "benign_false_positive", "label": "Benign classroom gateway false positive", "description": "Shared classroom IP triggers R2 with mixed successes."},
    {"id": "source_connectivity_failure", "label": "Log source connectivity degradation", "description": "Simulates a log source entering degraded/error state and alerting."},
    {"id": "worker_recovery", "label": "Worker checkpoint recovery", "description": "Simulates delayed processing and recovery without duplicate alerts."},
    {"id": "ai_unavailable", "label": "AI provider unavailable fallback", "description": "Emits an AI fallback notice while rules continue normally."},
]


@dataclass
class SimulatorState:
    status: str = "stopped"  # stopped | running | paused
    scenario: str = "success_after_failures"
    seed: int = 2026
    frequency_eps: float = 2.0
    duration_seconds: int = 30
    region: str = "global"
    events_emitted: int = 0
    alerts_triggered: int = 0
    started_at: str | None = None
    remaining_seconds: int = 0
    guided_step: int = 0


class DemoSimulatorManager:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._state = SimulatorState()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._rng = random.Random(2026)

    def get_state(self) -> dict[str, Any]:
        with self._lock:
            return {
                "status": self._state.status,
                "scenario": self._state.scenario,
                "seed": self._state.seed,
                "frequency_eps": self._state.frequency_eps,
                "duration_seconds": self._state.duration_seconds,
                "region": self._state.region,
                "events_emitted": self._state.events_emitted,
                "alerts_triggered": self._state.alerts_triggered,
                "started_at": self._state.started_at,
                "remaining_seconds": self._state.remaining_seconds,
                "scenarios": SCENARIO_CATALOG,
            }

    def start(
        self,
        *,
        scenario: str,
        seed: int = 2026,
        frequency_eps: float = 2.0,
        duration_seconds: int = 30,
        region: str = "global",
    ) -> dict[str, Any]:
        self.stop()
        with self._lock:
            self._state = SimulatorState(
                status="running",
                scenario=scenario,
                seed=seed,
                frequency_eps=max(0.5, min(20.0, frequency_eps)),
                duration_seconds=max(5, min(300, duration_seconds)),
                region=region if region in REGION_IPS else "global",
                events_emitted=0,
                alerts_triggered=0,
                started_at=datetime.now(timezone.utc).isoformat(),
                remaining_seconds=max(5, min(300, duration_seconds)),
            )
            self._rng = random.Random(seed)
            self._stop_event.clear()
            self._thread = threading.Thread(target=self._run_loop, daemon=True)
            self._thread.start()
        return self.get_state()

    def pause(self) -> dict[str, Any]:
        with self._lock:
            if self._state.status == "running":
                self._state.status = "paused"
        return self.get_state()

    def resume(self) -> dict[str, Any]:
        with self._lock:
            if self._state.status == "paused":
                self._state.status = "running"
        return self.get_state()

    def stop(self) -> dict[str, Any]:
        self._stop_event.set()
        t = None
        with self._lock:
            t = self._thread
            self._state.status = "stopped"
            self._state.remaining_seconds = 0
        if t is not None and t.is_alive():
            t.join(timeout=2.0)
        return self.get_state()

    def reset_demo_session(self) -> dict[str, Any]:
        """Clear simulated stream events/alerts while preserving imported fixtures if any."""
        self.stop()
        with session_scope() as db:
            demo_src = db.scalar(select(LogSource).where(LogSource.data_mode == "demo"))
            if demo_src is not None:
                demo_src.status = "connected"
                health = db.get(SourceHealth, demo_src.id)
                if health is not None:
                    health.events_received = 0
                    health.parsing_errors = 0
                    health.last_error = None
                # Remove stream-only simulated events/alerts (where import_id IS NULL)
                db.execute(
                    delete(Alert).where(Alert.import_id.is_(None), Alert.source_id == demo_src.id)
                )
                db.execute(
                    delete(Event).where(Event.import_id.is_(None), Event.source_id == demo_src.id)
                )
            db.execute(delete(Notification).where(Notification.data_mode == "demo"))
        with self._lock:
            self._state.events_emitted = 0
            self._state.alerts_triggered = 0
        return self.get_state()

    def _emit_step(self, step_idx: int) -> None:
        with self._lock:
            scenario = self._state.scenario
            region = self._state.region
        ips = REGION_IPS.get(region, REGION_IPS["global"])
        ip = ips[step_idx % len(ips)]
        now = datetime.now(timezone.utc)

        with session_scope() as db:
            demo_src = db.scalar(select(LogSource).where(LogSource.data_mode == "demo"))
            if demo_src is None:
                return

            if scenario == "source_connectivity_failure":
                demo_src.status = "degraded" if step_idx % 2 == 0 else "connected"
                emit_notification(
                    db,
                    ntype="source_disconnected" if demo_src.status == "degraded" else "source_restored",
                    severity="high" if demo_src.status == "degraded" else "info",
                    title=f"Demo source {demo_src.status}",
                    summary="Simulated source connectivity state change for resilience verification.",
                    data_mode="demo",
                    target_type="source",
                    target_id=str(demo_src.id),
                    dedupe_key=f"demo-src-{demo_src.status}",
                    cooldown_seconds=5,
                )
                return

            if scenario == "ai_unavailable":
                emit_notification(
                    db,
                    ntype="ai_unavailable",
                    severity="medium",
                    title="AI provider unavailable (simulated fallback)",
                    summary="Copilot switched to deterministic rules-based explanations.",
                    data_mode="demo",
                    dedupe_key="demo-ai-unavailable",
                    cooldown_seconds=10,
                )

            batch_specs: list[tuple[str, str, str, str]] = []  # (ip, user_ref, asset_ref, outcome)
            if scenario == "normal_activity":
                batch_specs.append((ip, f"demo_u{step_idx % 8}", "portal", "success"))
            elif scenario == "repeated_failures":
                batch_specs.append((ips[0], "demo_u10", "portal", "failure"))
            elif scenario == "multi_account_spray":
                batch_specs.append((ips[0], f"spray_u{step_idx % 6}", "portal", "failure"))
            elif scenario == "success_after_failures":
                u = "demo_payroll_u1"
                outcome = "success" if (step_idx % 7 == 6) else "failure"
                batch_specs.append((ips[0], u, "payroll", outcome))
            elif scenario == "unusual_timing":
                batch_specs.append((ips[0], "vpn_ops_u1", "vpn-gateway", "failure"))
            elif scenario == "high_volume":
                u = f"hv_u{step_idx % 6}" if step_idx % 2 == 0 else "hv_u0"
                outcome = "success" if (step_idx >= 10 and step_idx % 11 == 0) else "failure"
                batch_specs.append((ips[0], u, "payroll", outcome))
            elif scenario == "benign_false_positive":
                u = f"class_u{step_idx % 6}"
                outcome = "success" if step_idx % 4 == 3 else "failure"
                batch_specs.append((ips[0], u, "portal", outcome))
            else:
                batch_specs.append((ip, f"demo_u{step_idx % 5}", "portal", "failure" if step_idx % 3 else "success"))

            created_events: list[Event] = []
            for idx, (ev_ip, ev_user, ev_asset, ev_outcome) in enumerate(batch_specs):
                geo = resolve_ip_location(db, ev_ip, data_mode="demo")
                ev = Event(
                    id=uuid.uuid4(),
                    import_id=None,
                    source_id=demo_src.id,
                    event_ref=f"sim-{int(now.timestamp()*1000)}-{step_idx}-{idx}",
                    occurred_at=now,
                    ingested_at=now,
                    source_ip=ev_ip,
                    protocol="https",
                    category="authentication",
                    action="login",
                    user_ref=ev_user,
                    asset_ref=ev_asset,
                    outcome=ev_outcome,
                    severity="medium" if ev_outcome == "failure" else "informational",
                    country_code=geo.country_code,
                    rule_refs=[],
                    metadata_json={"simulated": True, "scenario": scenario},
                    data_mode="demo",
                    processing_status="queued",
                )
                db.add(ev)
                created_events.append(ev)

            health = db.get(SourceHealth, demo_src.id)
            if health is not None:
                health.events_received += len(created_events)
                health.last_event_at = now
                health.last_heartbeat_at = now
                health.updated_at = now

            db.flush()
            touched_alerts = correlate_source_events(
                db,
                source_id=demo_src.id,
                new_events=created_events,
                data_mode="demo",
                use_ml=True,
            )
            db.flush()

            # Publish committed records to SSE stream
            for ev in created_events:
                sse_broker.publish_event(
                    {
                        "id": str(ev.id),
                        "event_ref": ev.event_ref,
                        "occurred_at": ev.occurred_at.isoformat(),
                        "ingested_at": ev.ingested_at.isoformat(),
                        "source_ip": str(ev.source_ip),
                        "user_ref": ev.user_ref,
                        "asset_ref": ev.asset_ref,
                        "outcome": ev.outcome,
                        "category": ev.category,
                        "action": ev.action,
                        "severity": ev.severity,
                        "country_code": ev.country_code,
                        "data_mode": ev.data_mode,
                        "source_name": demo_src.name,
                    }
                )
            for al in touched_alerts:
                sse_broker.publish_alert(
                    {
                        "id": str(al.id),
                        "source_ip": str(al.source_ip),
                        "asset_ref": al.asset_ref,
                        "risk": al.risk,
                        "severity": al.severity,
                        "rule_ids": list(al.rule_ids),
                        "state": al.state,
                        "data_mode": al.data_mode,
                        "window_start": al.window_start.isoformat(),
                    }
                )
            with self._lock:
                self._state.events_emitted += len(created_events)
                self._state.alerts_triggered += len(touched_alerts)

    def _run_loop(self) -> None:
        start_mono = time.monotonic()
        step_idx = 0
        while not self._stop_event.is_set():
            with self._lock:
                status = self._state.status
                freq = self._state.frequency_eps
                dur = self._state.duration_seconds
                elapsed = time.monotonic() - start_mono
                rem = max(0, int(dur - elapsed))
                self._state.remaining_seconds = rem
                if elapsed >= dur:
                    self._state.status = "stopped"
                    self._state.remaining_seconds = 0
                    break
            if status == "paused":
                time.sleep(0.25)
                continue
            try:
                self._emit_step(step_idx)
                step_idx += 1
            except Exception:  # noqa: BLE001
                pass
            time.sleep(max(0.05, 1.0 / freq))


demo_simulator = DemoSimulatorManager()
