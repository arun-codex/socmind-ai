"""SOCMind AI 6.1 — Durable SIEM outbox and native NAC adapter verification tests."""
from __future__ import annotations

import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "collector"))
from airtel_nac_adapter import (
    AirtelAAP4221ZYPolicyAdapter,
    PauseTracker,
    PolicyState,
    normalize_sha256_pin,
)
from edge_siem_publish import enqueue_findings, flush_outbox, open_outbox


class MockRouterTransport:
    """In-memory mock transport implementing RouterWriteTransport."""

    def __init__(self, *, fail_verify: bool = False):
        self.blocked: set[str] = set()
        self.quarantined: set[str] = set()
        self.schedules: dict[str, dict] = {}
        self.limits: dict[str, int] = {}
        self.fail_verify = fail_verify

    def read_policy_state(self) -> PolicyState:
        return PolicyState(
            blocked_macs=frozenset(self.blocked),
            quarantined_macs=frozenset(self.quarantined),
            schedules=dict(self.schedules),
            bandwidth_limits_kbps=dict(self.limits),
        )

    def set_mac_blocked(self, mac: str, blocked: bool) -> None:
        if self.fail_verify:
            return
        if blocked:
            self.blocked.add(mac)
        else:
            self.blocked.discard(mac)

    def set_mac_quarantined(self, mac: str, quarantined: bool) -> None:
        if quarantined:
            self.quarantined.add(mac)
        else:
            self.quarantined.discard(mac)

    def set_mac_schedule(self, mac: str, schedule: dict | None) -> None:
        if schedule is None:
            self.schedules.pop(mac, None)
        else:
            self.schedules[mac] = schedule

    def set_mac_bandwidth_limit(self, mac: str, limit_kbps: int | None) -> None:
        if limit_kbps is None:
            self.limits.pop(mac, None)
        else:
            self.limits[mac] = limit_kbps


def test_siem_outbox_persists_short_lived_findings_across_outage(tmp_path):
    db_path = tmp_path / "outbox.sqlite3"
    msg = {
        "asset_id": str(uuid.uuid4()),
        "rule": "security_activity",
        "opened_at": "2026-12-20T19:00:00+00:00",
        "observed_at": "2026-12-20T19:01:00+00:00",
        "evidence": {"distinct_events": 3, "window_seconds": 300, "categories": {"firewall": 3}},
    }
    db = open_outbox(db_path)
    assert enqueue_findings(db, [msg]) == 1
    # Duplicate is ignored
    assert enqueue_findings(db, [msg]) == 0
    db.close()

    # Reopen after outage / process restart (finding no longer open locally)
    db = open_outbox(db_path)
    with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(503))) as c:
        sent, statuses = flush_outbox(db, c, "https://example.test/ingest", "sme_" + "a" * 43)
    assert sent == 0 and statuses == [503]
    assert db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0] == 1

    # 401 retains queued item for credential replacement
    with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(401))) as c:
        sent, statuses = flush_outbox(db, c, "https://example.test/ingest", "sme_" + "a" * 43)
    assert sent == 0 and statuses == [401]
    assert db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0] == 1

    # Recovery delivers queued finding cleanly
    with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(200))) as c:
        sent, statuses = flush_outbox(db, c, "https://example.test/ingest", "sme_" + "a" * 43)
    assert sent == 1 and statuses == [200]
    assert db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0] == 0
    db.close()


def test_adapter_before_after_verification_and_rollback():
    transport = MockRouterTransport()
    adapter = AirtelAAP4221ZYPolicyAdapter(
        transport=transport,
        protected_macs={"aa:bb:cc:00:00:01"},
        supported_capabilities={"device_block", "internet_pause", "access_schedule", "per_device_bandwidth_limit"},
    )
    caps = {c["capability_key"]: c["status"] for c in adapter.discover_capabilities()}
    assert caps["device_block"] == "supported"
    assert caps["qos"] == "unsupported"

    # Protected gateway refused
    r_prot = adapter.execute_and_verify({"action": "block", "mac_address": "AA:BB:CC:00:00:01"}, allow_live_writes=True)
    assert r_prot.status == "rejected"

    # Block + post-change verify
    mac = "aa:bb:cc:00:00:99"
    r_blk = adapter.execute_and_verify({"action": "block", "mac_address": mac}, allow_live_writes=True)
    assert r_blk.status == "verified"
    assert mac not in r_blk.before.blocked_macs and mac in r_blk.after.blocked_macs

    # Schedule + bandwidth limit
    sched = {"days": ["mon", "tue"], "start": "23:00", "end": "06:00"}
    assert adapter.execute_and_verify(
        {"action": "schedule", "mac_address": mac, "payload_json": {"schedule_json": sched}},
        allow_live_writes=True,
    ).status == "verified"
    assert adapter.execute_and_verify(
        {"action": "bandwidth_limit", "mac_address": mac, "payload_json": {"bandwidth_limit_kbps": 2048}},
        allow_live_writes=True,
    ).status == "verified"

    # Rollback restores allowed state
    r_rb = adapter.execute_and_verify(
        {"action": "rollback", "mac_address": mac, "payload_json": {"restore_state": {"access_state": "allowed"}}},
        allow_live_writes=True,
    )
    assert r_rb.status == "verified"
    assert mac not in transport.blocked


def test_adapter_reports_failed_when_readback_mismatch():
    transport = MockRouterTransport(fail_verify=True)
    adapter = AirtelAAP4221ZYPolicyAdapter(transport=transport, max_retries=1)
    r = adapter.execute_and_verify({"action": "block", "mac_address": "aa:bb:cc:00:00:99"}, allow_live_writes=True)
    assert r.status == "failed"


def test_pause_tracker_and_sha256_pin():
    pt = PauseTracker()
    now = datetime.now(timezone.utc)
    pt.record_pause("aa:bb:cc:00:00:99", now + timedelta(minutes=10))
    assert pt.expired_macs(now) == []
    assert pt.expired_macs(now + timedelta(minutes=11)) == ["aa:bb:cc:00:00:99"]
    pt.clear_pause("aa:bb:cc:00:00:99")
    assert pt.expired_macs(now + timedelta(minutes=11)) == []

    pin = "00:F6:A8:4E:4D:23:5D:DE:56:EE:B2:E8:E5:E2:3B:56:90:DF:08:6B:BB:7B:9D:50:31:23:FA:F9:BA:60:2A:A7"
    assert len(normalize_sha256_pin(pin)) == 64
    with pytest.raises(ValueError):
        normalize_sha256_pin("not-a-pin")
