#!/usr/bin/env python3
"""SOCMind AI — Hardened Router Remote Syslog Receiver (RFC 3164 & RFC 5424).

Security & reliability invariants:
- Treats all UDP syslog datagrams as untrusted input.
- Drops packets from any source IP not in SOCMIND_ROUTER_ALLOWED_IPS.
- Refuses to bind 0.0.0.0 unless SYSLOG_PUBLIC_UDP_ENABLED=true (prefer VPN or HTTPS relay).
- Sanitizes credentials, PSKs, tokens, cookies, and API keys before buffering or forwarding.
- Time-bucketed SHA-256 deduplication (1-minute bucket) so recurring events in later minutes
  are NOT permanently discarded.
- Bounded batching, offline retry buffer, explicit HTTP response-code inspection, and counters.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import signal
import socket
import time
from collections import deque
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

import httpx

SYSLOG_PRI_RE = re.compile(r"^<(\d{1,3})>(.*)$")
RFC5424_RE = re.compile(r"^(\d)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.*)$")
SECRET_KV_RE = re.compile(r"(?i)\b(password|passwd|pwd|psk|secret|token|apikey|api_key|cookie|auth|wpa_key)\s*[=:]\s*([^\s,;'\"]+)")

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


@dataclass
class SyslogCounters:
    received: int = 0
    accepted: int = 0
    rejected: int = 0
    duplicate: int = 0
    dropped: int = 0
    batches_sent: int = 0
    batches_failed: int = 0


class PerSourceRateLimiter:
    """Capacity-aware fixed-window per-IP rate limiter to bound untrusted UDP floods."""

    def __init__(self, max_per_sec: int = 50) -> None:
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
    # 1-minute time-bucketed key: deduplicates bursts in the same minute while preserving recurring events in later minutes
    minute_bucket = ts.strftime("%Y-%m-%dT%H:%M")
    event_key = hashlib.sha256(f"{minute_bucket}|{category}|{sanitized[:120]}".encode()).hexdigest()[:32]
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


class SyslogForwarder:
    """Bounded FIFO buffer with batching, HTTP status inspection, and backoff."""

    def __init__(
        self,
        *,
        api_url: str,
        token: str,
        asset_id: str,
        max_buffer: int = 500,
        batch_size: int = 10,
        timeout: float = 10.0,
    ) -> None:
        self.api_url = api_url.rstrip("/")
        self._token = token
        self.asset_id = asset_id
        self.batch_size = max(1, min(64, batch_size))
        self.timeout = timeout
        self.buffer: deque[dict[str, Any]] = deque(maxlen=max_buffer)
        self._seen_keys: deque[str] = deque(maxlen=1000)
        self._seen_set: set[str] = set()
        self.counters = SyslogCounters()

    def enqueue(self, event: dict[str, Any]) -> bool:
        key = event["event_key"]
        if key in self._seen_set:
            self.counters.duplicate += 1
            return False
        if len(self.buffer) == self.buffer.maxlen:
            self.counters.dropped += 1
        self.buffer.append(event)
        if len(self._seen_keys) == self._seen_keys.maxlen:
            oldest = self._seen_keys.popleft()
            self._seen_set.discard(oldest)
        self._seen_keys.append(key)
        self._seen_set.add(key)
        return True

    def flush(self, client: httpx.Client, *, send_heartbeat: bool = False) -> tuple[bool, int]:
        if not self.buffer and not send_heartbeat:
            return True, 0
        batch: list[dict[str, Any]] = []
        for _ in range(min(self.batch_size, len(self.buffer))):
            batch.append(self.buffer.popleft())

        payload: dict[str, Any] = {
            "asset_id": self.asset_id,
            "recorded_at": datetime.now(timezone.utc).isoformat(),
            "source": "direct_syslog",
            "capabilities": {"syslog_udp": True},
            "security_events": [
                {
                    "timestamp": ev["timestamp"],
                    "severity": ev["severity"],
                    "category": ev["category"],
                    "summary": ev["summary"],
                    "event_key": ev["event_key"],
                }
                for ev in batch
            ],
        }
        try:
            resp = client.post(
                f"{self.api_url}/api/v1/infra/ingest/router",
                headers={"X-Collector-Token": self._token},
                json=payload,
                timeout=self.timeout,
            )
        except httpx.HTTPError as exc:
            self.counters.batches_failed += 1
            # Requeue on transient network failure (bounded by deque maxlen)
            for ev in reversed(batch):
                if len(self.buffer) < (self.buffer.maxlen or 500):
                    self.buffer.appendleft(ev)
                else:
                    self.counters.dropped += 1
            print(json.dumps({"event": "syslog_flush_error", "error": type(exc).__name__, "queued": len(self.buffer)}))
            return False, 0

        if resp.status_code in (200, 201):
            self.counters.batches_sent += 1
            self.counters.accepted += len(batch)
            return True, resp.status_code

        self.counters.batches_failed += 1
        if resp.status_code in (401, 403):
            print(json.dumps({"event": "syslog_auth_rejected", "status": resp.status_code}))
            self.counters.rejected += len(batch)
            return False, resp.status_code

        # 429 / 5xx — requeue for retry
        for ev in reversed(batch):
            if len(self.buffer) < (self.buffer.maxlen or 500):
                self.buffer.appendleft(ev)
            else:
                self.counters.dropped += 1
        print(json.dumps({"event": "syslog_flush_retry", "status": resp.status_code, "queued": len(self.buffer)}))
        return False, resp.status_code


def run_listener() -> None:
    bind_host = os.environ.get("SOCMIND_SYSLOG_BIND", "127.0.0.1")
    bind_port = int(os.environ.get("SOCMIND_SYSLOG_PORT", "5514"))
    public_enabled = os.environ.get("SYSLOG_PUBLIC_UDP_ENABLED", "false").lower() == "true"
    if bind_host == "0.0.0.0" and not public_enabled:
        raise SystemExit(
            "Refusing to bind UDP syslog on 0.0.0.0 without explicit SYSLOG_PUBLIC_UDP_ENABLED=true "
            "(prefer WireGuard/VPN or HTTPS edge relay)."
        )
    allowlist = {ip.strip() for ip in os.environ.get("SOCMIND_ROUTER_ALLOWED_IPS", "192.168.1.1").split(",") if ip.strip()}
    api_url = os.environ.get("SOCMIND_API_URL", "http://127.0.0.1:18100").rstrip("/")
    token = os.environ.get("SOCMIND_COLLECTOR_TOKEN", "")
    asset_id = os.environ.get("SOCMIND_ROUTER_ASSET_ID", "")
    max_pps = int(os.environ.get("SOCMIND_SYSLOG_MAX_PPS", "50"))
    batch_size = int(os.environ.get("SOCMIND_SYSLOG_BATCH_SIZE", "10"))
    flush_sec = float(os.environ.get("SOCMIND_SYSLOG_FLUSH_SECONDS", "2.0"))
    hb_sec = float(os.environ.get("SOCMIND_SYSLOG_HEARTBEAT_SECONDS", "60.0"))

    if not token or not asset_id:
        raise SystemExit("SOCMIND_COLLECTOR_TOKEN and SOCMIND_ROUTER_ASSET_ID must be set in environment.")

    limiter = PerSourceRateLimiter(max_per_sec=max_pps)
    fwd = SyslogForwarder(api_url=api_url, token=token, asset_id=asset_id, batch_size=batch_size)
    stop = False

    def _sig(_s: int, _f: Any) -> None:
        nonlocal stop
        stop = True

    signal.signal(signal.SIGINT, _sig)
    signal.signal(signal.SIGTERM, _sig)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(0.5)
    sock.bind((bind_host, bind_port))
    print(json.dumps({"event": "syslog_started", "bind": f"{bind_host}:{bind_port}/udp", "allowlist": sorted(allowlist), "max_pps": max_pps}))

    last_flush = time.monotonic()
    last_hb = 0.0
    backoff = 0.0
    try:
        with httpx.Client(timeout=10.0, verify=True) as client:
            while not stop:
                try:
                    data, addr = sock.recvfrom(8192)
                    fwd.counters.received += 1
                    src_ip = addr[0]
                    if not is_allowed_source(src_ip, allowlist):
                        fwd.counters.rejected += 1
                        continue
                    if not limiter.allow(src_ip):
                        fwd.counters.dropped += 1
                        continue
                    ev = parse_syslog_datagram(data, src_ip)
                    if not ev:
                        fwd.counters.rejected += 1
                        continue
                    fwd.enqueue(ev)
                except socket.timeout:
                    pass

                now = time.monotonic()
                need_hb = (now - last_hb) >= hb_sec
                need_flush = len(fwd.buffer) >= batch_size or (fwd.buffer and (now - last_flush) >= flush_sec)
                if (need_flush or need_hb) and (backoff <= 0.0 or now >= backoff):
                    ok, _ = fwd.flush(client, send_heartbeat=need_hb)
                    last_flush = now
                    if need_hb:
                        last_hb = now
                        print(json.dumps({"event": "syslog_stats", **asdict(fwd.counters), "queued": len(fwd.buffer)}))
                    backoff = 0.0 if ok else (now + 5.0)
            # Final graceful flush
            if fwd.buffer:
                fwd.flush(client)
    finally:
        sock.close()


if __name__ == "__main__":
    run_listener()
