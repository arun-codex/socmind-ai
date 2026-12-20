"""SOCMind AI 5.0 — Router syslog parser, secret redaction, allowlist, and edge collector tests."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from collector.edge_collector import run_module_safe
from collector.router_syslog import is_allowed_source, parse_syslog_datagram, sanitize_syslog_message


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
