#!/usr/bin/env python3
"""SOCMind AI 5.0 — Restricted Local Router Remote Syslog Receiver (UDP 5514).

Security invariants:
- Treats all UDP syslog datagrams as untrusted input.
- Drops packets from any source IP not in SOCMIND_ROUTER_ALLOWED_IPS (default: 192.168.1.1).
- Sanitizes credentials, PSKs, tokens, and cookies before buffering or forwarding.
- Never exposes a public UDP listener to Azure; forwards parsed summaries over HTTPS.
"""

from __future__ import annotations

import hashlib
import os
import re
import signal
import socket
import time
from datetime import datetime, timezone
from typing import Any

import httpx

SYSLOG_PRI_RE = re.compile(r"^<(\d{1,3})>(.*)$")
RFC5424_RE = re.compile(r"^(\d)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.*)$")
SECRET_KV_RE = re.compile(r"(?i)\b(password|passwd|pwd|psk|secret|token|apikey|api_key|cookie|auth|wpa_key)\s*[=:]\s*([^\s,;'\"]+)")


class PerSourceRateLimiter:
    """Simple fixed-window per-IP rate limiter to bound untrusted UDP syslog floods."""

    def __init__(self, max_per_sec: int = 20) -> None:
        self.max_per_sec = max(1, max_per_sec)
        self._buckets: dict[str, tuple[int, int]] = {}

    def allow(self, source_ip: str, now_sec: int | None = None) -> bool:
        sec = int(time.time()) if now_sec is None else now_sec
        prev_sec, count = self._buckets.get(source_ip, (sec, 0))
        if sec != prev_sec:
            self._buckets[source_ip] = (sec, 1)
            if len(self._buckets) > 1024:
                self._buckets.clear()
            return True
        if count >= self.max_per_sec:
            return False
        self._buckets[source_ip] = (sec, count + 1)
        return True

CATEGORY_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("firewall", re.compile(r"(?i)\b(firewall|iptables|drop|reject|blocked|dos|syn flood|intrusion)\b"), "medium"),
    ("remote_mgmt", re.compile(r"(?i)\b(remote.?mgt|ssh|telnet|tr-?069|cwmp|admin login|web login)\b"), "medium"),
    ("wan_dhcp", re.compile(r"(?i)\b(wan|dhcpc|dhcp client|ppp|pppoe|ipcp|link down|link up)\b"), "low"),
    ("dhcp_server", re.compile(r"(?i)\b(dhcpd|dhcp server|dhcpack|dhcpdiscover|lease)\b"), "low"),
    ("wlan", re.compile(r"(?i)\b(wlan|wifi|wireless|hostapd|assoc|disassoc|deauth|beacon)\b"), "low"),
    ("nat", re.compile(r"(?i)\b(nat|snat|dnat|port forward|masquerade)\b"), "low"),
    ("ntp", re.compile(r"(?i)\b(ntp|sntp|clock sync|time sync)\b"), "low"),
    ("ddns", re.compile(r"(?i)\b(ddns|dyndns)\b"), "low"),
    ("maintenance", re.compile(r"(?i)\b(reboot|restart|firmware|upgrade|maintenance|sysinit)\b"), "low"),
]


def sanitize_syslog_message(raw: str) -> str:
    cleaned = "".join(ch if (32 <= ord(ch) < 127) else " " for ch in raw).strip()
    cleaned = SECRET_KV_RE.sub(lambda m: f"{m.group(1)}=[REDACTED]", cleaned)
    return cleaned[:290]


def classify_syslog(message: str) -> tuple[str, str]:
    for cat, pat, sev in CATEGORY_PATTERNS:
        if pat.search(message):
            return cat, sev
    return "router_system", "low"


def parse_syslog_datagram(raw_bytes: bytes, source_ip: str, *, received_at: datetime | None = None) -> dict[str, Any] | None:
    if not raw_bytes or len(raw_bytes) > 8192:
        return None
    text = raw_bytes.decode("utf-8", errors="replace").strip()
    if not text:
        return None
    pri = None
    body = text
    m = SYSLOG_PRI_RE.match(text)
    if m:
        pri = int(m.group(1))
        body = m.group(2).strip()
    rfc_ver = "rfc3164"
    ts = (received_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    m5424 = RFC5424_RE.match(body)
    if m5424 and m5424.group(1) == "1":
        rfc_ver = "rfc5424"
        ts_raw = m5424.group(2)
        body = f"{m5424.group(4)}: {m5424.group(7)}"
        if ts_raw != "-":
            try:
                parsed_ts = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
                ts = parsed_ts.astimezone(timezone.utc) if parsed_ts.tzinfo else parsed_ts.replace(tzinfo=timezone.utc)
            except ValueError:
                pass
    sanitized = sanitize_syslog_message(body)
    if not sanitized:
        return None
    category, default_sev = classify_syslog(sanitized)
    sev = default_sev
    if pri is not None:
        s_code = pri & 0x07
        if s_code <= 2:
            sev = "high"
        elif s_code == 3 and sev == "low":
            sev = "medium"
    # Cross-source stable dedup key (independent of transport path: direct syslog vs edge collector)
    event_key = hashlib.sha256(f"{category}|{sanitized[:120]}".encode()).hexdigest()[:32]
    return {
        "timestamp": ts.isoformat(),
        "severity": sev,
        "category": category,
        "format": rfc_ver,
        "summary": f"[{source_ip}] {sanitized}"[:300],
        "event_key": event_key,
    }


def is_allowed_source(source_ip: str, allowlist: set[str]) -> bool:
    return source_ip in allowlist


def run_listener() -> None:
    bind_host = os.environ.get("SOCMIND_SYSLOG_BIND", "127.0.0.1")
    bind_port = int(os.environ.get("SOCMIND_SYSLOG_PORT", "5514"))
    public_enabled = os.environ.get("SYSLOG_PUBLIC_UDP_ENABLED", "false").lower() == "true"
    if bind_host == "0.0.0.0" and not public_enabled:
        raise SystemExit("Refusing to bind UDP syslog on 0.0.0.0 without explicit SYSLOG_PUBLIC_UDP_ENABLED=true (prefer VPN or LAN IP 192.168.1.8).")
    allowlist = {ip.strip() for ip in os.environ.get("SOCMIND_ROUTER_ALLOWED_IPS", "192.168.1.1").split(",") if ip.strip()}
    api_url = os.environ.get("SOCMIND_API_URL", "http://127.0.0.1:18100").rstrip("/")
    token = os.environ.get("SOCMIND_COLLECTOR_TOKEN", "")
    asset_id = os.environ.get("SOCMIND_ROUTER_ASSET_ID", "")
    max_pps = int(os.environ.get("SOCMIND_SYSLOG_MAX_PPS", "20"))
    limiter = PerSourceRateLimiter(max_per_sec=max_pps)

    if not token or not asset_id:
        raise SystemExit("SOCMIND_COLLECTOR_TOKEN and SOCMIND_ROUTER_ASSET_ID must be set in environment.")

    stop = False

    def _sig(_s: int, _f: Any) -> None:
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, _sig)
    signal.signal(signal.SIGTERM, _sig)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(1.0)
    sock.bind((bind_host, bind_port))
    print(f"[router-syslog] listening on {bind_host}:{bind_port}/udp allowlist={sorted(allowlist)}")

    try:
        with httpx.Client(timeout=10.0, verify=True) as client:
            while not stop:
                try:
                    data, addr = sock.recvfrom(4096)
                except socket.timeout:
                    continue
                src_ip = addr[0]
                if not is_allowed_source(src_ip, allowlist):
                    continue
                if not limiter.allow(src_ip):
                    continue
                ev = parse_syslog_datagram(data, src_ip)
                if not ev:
                    continue
                try:
                    client.post(
                        f"{api_url}/api/v1/infra/ingest/router",
                        headers={"X-Collector-Token": token},
                        json={
                            "asset_id": asset_id,
                            "recorded_at": ev["timestamp"],
                            "source": "router_syslog",
                            "security_events": [ev],
                        },
                    )
                except httpx.HTTPError:
                    pass
    finally:
        sock.close()


if __name__ == "__main__":
    run_listener()
