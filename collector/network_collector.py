#!/usr/bin/env python3
"""SOCMind AI 4.0 — Phase 4.5 Lightweight Wi-Fi & Network Collector.

Collects ONLY authorized operational network metadata:
- Connected neighbor table devices (IP, MAC, status) via `ip neigh`
- Default gateway reachability & ping latency
- Interface upload/download throughput (kbps) from /proc/net/dev
Does NOT collect packet payloads, browsing history, DNS queries, or credentials.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from socmind_collector import OfflineBuffer, _post_with_retry, collect_net_bytes, utcnow_iso

COLLECTOR_VERSION = "4.0.0"
_MAC_RE = re.compile(r"([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})")
_RTT_RE = re.compile(r"time=([0-9.]+)\s*ms")


def parse_ip_neigh(output: str) -> list[dict[str, Any]]:
    devices: list[dict[str, Any]] = []
    seen: set[str] = set()
    for line in output.splitlines():
        parts = line.split()
        if not parts:
            continue
        ip = parts[0]
        if "FAILED" in parts or "INCOMPLETE" in parts:
            continue
        m = _MAC_RE.search(line)
        if not m:
            continue
        mac = m.group(1).lower()
        if mac in seen:
            continue
        seen.add(mac)
        state = "online" if any(s in parts for s in ("REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT")) else "unknown"
        devices.append({"mac_address": mac, "ip_address": ip, "hostname": None, "status": state})
    return devices


def discover_neighbor_devices() -> tuple[list[dict[str, Any]], bool]:
    try:
        res = subprocess.run(["ip", "neigh", "show"], capture_output=True, text=True, timeout=5)
        if res.returncode != 0:
            return [], False
        return parse_ip_neigh(res.stdout), True
    except (OSError, subprocess.SubprocessError):
        return [], False


def detect_default_gateway() -> str | None:
    try:
        res = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True, timeout=5)
        for line in res.stdout.splitlines():
            parts = line.split()
            if "via" in parts:
                idx = parts.index("via")
                if idx + 1 < len(parts):
                    return parts[idx + 1]
    except (OSError, subprocess.SubprocessError):
        return None
    return None


def ping_gateway(gateway: str | None) -> tuple[bool | None, float | None]:
    if not gateway:
        return None, None
    try:
        res = subprocess.run(["ping", "-c", "1", "-W", "2", gateway], capture_output=True, text=True, timeout=5)
        if res.returncode != 0:
            return False, None
        m = _RTT_RE.search(res.stdout)
        return True, (float(m.group(1)) if m else None)
    except (OSError, subprocess.SubprocessError, ValueError):
        return None, None


def main() -> int:
    api_url = os.environ.get("SOCMIND_API_URL", "").strip()
    token = os.environ.get("SOCMIND_COLLECTOR_TOKEN", "").strip()
    asset_id = os.environ.get("SOCMIND_ASSET_ID", "").strip()
    interval = max(30, int(os.environ.get("SOCMIND_INTERVAL_SECONDS", "60")))
    buffer_path = Path(os.environ.get("SOCMIND_BUFFER_PATH", "/var/lib/socmind-collector/network_buffer.jsonl"))
    once = "--once" in sys.argv

    if not api_url or not token or not asset_id:
        print("ERROR: SOCMIND_API_URL, SOCMIND_COLLECTOR_TOKEN, and SOCMIND_ASSET_ID are required.", file=sys.stderr)
        return 2

    buf = OfflineBuffer(buffer_path, max_items=500)
    prev_net = collect_net_bytes()
    prev_ts = time.time()

    def send_or_buffer(endpoint: str, payload: dict[str, Any]) -> None:
        if not _post_with_retry(api_url, token, endpoint, payload):
            buf.append(endpoint, payload)

    while True:
        buf.flush(lambda ep, pl: _post_with_retry(api_url, token, ep, pl, retries=1))
        devices, neigh_ok = discover_neighbor_devices()
        gw = os.environ.get("SOCMIND_GATEWAY_IP", "").strip() or detect_default_gateway()
        gw_up, gw_ms = ping_gateway(gw)
        now_net = collect_net_bytes()
        now_ts = time.time()
        dl_kbps = ul_kbps = None
        if prev_net and now_net and now_ts > prev_ts:
            dt = now_ts - prev_ts
            dl_kbps = round(max(0.0, ((now_net[0] - prev_net[0]) * 8.0) / 1000.0 / dt), 2)
            ul_kbps = round(max(0.0, ((now_net[1] - prev_net[1]) * 8.0) / 1000.0 / dt), 2)
        prev_net, prev_ts = now_net, now_ts

        send_or_buffer(
            "/api/v1/infra/ingest/network",
            {
                "asset_id": asset_id,
                "recorded_at": utcnow_iso(),
                "gateway_up": gw_up,
                "gateway_latency_ms": gw_ms,
                "download_kbps": dl_kbps,
                "upload_kbps": ul_kbps,
                "capabilities": {
                    "neighbor_table": neigh_ok,
                    "gateway_ping": gw_up is not None,
                    "interface_bandwidth": dl_kbps is not None,
                    "snmpv3": False,
                },
                "devices": devices,
            },
        )
        if once:
            break
        time.sleep(interval)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
