"""SOCMind AI 5.0 — Router syslog parser, secret redaction, allowlist, and edge collector tests."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from collector.edge_collector import run_module_safe
from collector.router_syslog import (
    PerSourceRateLimiter,
    SyslogForwarder,
    is_allowed_source,
    parse_syslog_datagram,
    sanitize_syslog_message,
)


def test_syslog_redacts_secrets_and_classifies_categories():
    raw = b"<134>hostapd: wlan0 disassoc password=SuperSecret123 psk=mykey token=abc999"
    ev = parse_syslog_datagram(raw, "192.168.1.1")
    assert ev is not None
    assert ev["category"] == "wlan"
    assert "SuperSecret123" not in ev["summary"]
    assert "mykey" not in ev["summary"]
    assert "abc999" not in ev["summary"]
    assert "[REDACTED]" in ev["summary"]

    fw = parse_syslog_datagram(b"<131>kernel: iptables DROP src=203.0.113.5", "192.168.1.1")
    assert fw is not None and fw["category"] == "firewall" and fw["severity"] == "medium"

    tr = parse_syslog_datagram(b"<134>cwmp: TR-069 inform complete", "192.168.1.1")
    assert tr is not None and tr["category"] == "remote_mgmt"

    wan = parse_syslog_datagram(b"<134>pppd: PPPoE link up", "192.168.1.1")
    assert wan is not None and wan["category"] == "wan_dhcp"

    assert sanitize_syslog_message("cookie=xyz123\x00\x07ok") == "cookie=[REDACTED]  ok"


def test_syslog_allowlist_and_invalid_datagrams():
    allow = {"192.168.1.1"}
    assert is_allowed_source("192.168.1.1", allow) is True
    assert is_allowed_source("203.0.113.99", allow) is False
    assert parse_syslog_datagram(b"", "192.168.1.1") is None
    assert parse_syslog_datagram(b"x" * 9000, "192.168.1.1") is None


def test_edge_collector_fault_isolation():
    def boom() -> str:
        raise RuntimeError("router auth required")

    bad = run_module_safe("router", boom)
    good = run_module_safe("linux", lambda: "ok")
    assert bad.ok is False and "RuntimeError" in bad.detail
    assert good.ok is True and good.detail == "ok"


def test_rfc5424_cross_source_dedup_and_rate_limiter():
    ev5424 = parse_syslog_datagram(
        b"<134>1 2026-12-20T06:00:00Z router hostapd 123 ID47 wlan0 assoc ok",
        "192.168.1.1",
    )
    assert ev5424 is not None
    assert ev5424["format"] == "rfc5424"
    assert ev5424["category"] == "wlan"
    assert ev5424["timestamp"].startswith("2026-12-20T06:00:00")

    # Cross-source dedup key must match regardless of transport source IP
    ev_a = parse_syslog_datagram(b"<131>kernel: iptables DROP test", "192.168.1.1")
    ev_b = parse_syslog_datagram(b"<131>kernel: iptables DROP test", "192.168.1.8")
    assert ev_a is not None and ev_b is not None
    assert ev_a["event_key"] == ev_b["event_key"]

    limiter = PerSourceRateLimiter(max_per_sec=2)
    assert limiter.allow("192.168.1.1", now_sec=100) is True
    assert limiter.allow("192.168.1.1", now_sec=100) is True
    assert limiter.allow("192.168.1.1", now_sec=100) is False
    assert limiter.allow("192.168.1.1", now_sec=101) is True


def test_time_bucketed_dedup_and_forwarder_retries():
    from datetime import datetime, timezone
    import httpx

    t1 = datetime(2026, 12, 20, 8, 10, 5, tzinfo=timezone.utc)
    t1_dup = datetime(2026, 12, 20, 8, 10, 45, tzinfo=timezone.utc)
    t2 = datetime(2026, 12, 20, 8, 11, 5, tzinfo=timezone.utc)

    e1 = parse_syslog_datagram(b"<131>kernel: iptables DROP test", "192.168.1.1", received_at=t1)
    e1_dup = parse_syslog_datagram(b"<131>kernel: iptables DROP test", "192.168.1.1", received_at=t1_dup)
    e2 = parse_syslog_datagram(b"<131>kernel: iptables DROP test", "192.168.1.1", received_at=t2)
    assert e1 and e1_dup and e2
    assert e1["event_key"] == e1_dup["event_key"]  # same minute deduplicated
    assert e1["event_key"] != e2["event_key"]  # next minute preserved

    fwd = SyslogForwarder(api_url="http://api:8000", token="smc_test", asset_id="00000000-0000-0000-0000-000000000001", batch_size=5)
    assert fwd.enqueue(e1) is True
    assert fwd.enqueue(e1_dup) is False
    assert fwd.counters.duplicate == 1
    assert fwd.enqueue(e2) is True

    # Simulate 500 -> requeued, then 200 -> accepted
    calls = {"n": 0}
    def handler(_req: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(500 if calls["n"] == 1 else 200, json={})

    with httpx.Client(transport=httpx.MockTransport(handler)) as c:
        ok1, code1 = fwd.flush(c)
        assert ok1 is False and code1 == 500 and len(fwd.buffer) == 2
        ok2, code2 = fwd.flush(c)
        assert ok2 is True and code2 == 200 and len(fwd.buffer) == 0
    assert fwd.counters.accepted == 2
    assert fwd.counters.batches_failed == 1
    assert fwd.counters.batches_sent == 1
