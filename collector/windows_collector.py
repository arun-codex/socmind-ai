#!/usr/bin/env python3
"""SOCMind AI 4.0 — Phase 4.6 Windows Endpoint Collector.

Collects operational device metrics (CPU, RAM, disk, uptime) using PowerShell CIM
and optional Security Event Log logon summaries (IDs 4624/4625 only).
Never collects passwords, keystrokes, screenshots, personal files, or credentials.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from socmind_collector import OfflineBuffer, _post_with_retry, make_idempotency_key, utcnow_iso

COLLECTOR_VERSION = "4.0.0"


def _ps_json(script: str) -> Any:
    res = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True,
        text=True,
        timeout=15,
    )
    if res.returncode != 0 or not res.stdout.strip():
        return None
    return json.loads(res.stdout)


def collect_windows_metrics(asset_id: str, recorded_at: str) -> list[dict[str, Any]]:
    metrics: list[dict[str, Any]] = []

    def _add(name: str, value: float | None, unit: str) -> None:
        if value is None:
            return
        metrics.append(
            {
                "asset_id": asset_id,
                "metric_name": name,
                "metric_value": float(value),
                "unit": unit,
                "labels": {"platform": "windows"},
                "recorded_at": recorded_at,
                "idempotency_key": make_idempotency_key(asset_id, name, recorded_at),
            }
        )

    try:
        usage = shutil.disk_usage(os.environ.get("SystemDrive", "C:") + "\\")
        if usage.total > 0:
            _add("disk_percent", round((usage.used / usage.total) * 100.0, 2), "%")
    except OSError:
        pass

    data = _ps_json(
        "$cpu=(Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average;"
        "$os=Get-CimInstance Win32_OperatingSystem;"
        "$mem=if($os.TotalVisibleMemorySize -gt 0){[math]::Round((($os.TotalVisibleMemorySize-$os.FreePhysicalMemory)/$os.TotalVisibleMemorySize)*100,2)}else{$null};"
        "$up=[math]::Round(((Get-Date)-$os.LastBootUpTime).TotalSeconds,1);"
        "@{cpu=$cpu;mem=$mem;up=$up} | ConvertTo-Json -Compress"
    )
    if isinstance(data, dict):
        if data.get("cpu") is not None:
            _add("cpu_percent", round(float(data["cpu"]), 2), "%")
        if data.get("mem") is not None:
            _add("memory_percent", round(float(data["mem"]), 2), "%")
        if data.get("up") is not None:
            _add("uptime_seconds", round(float(data["up"]), 1), "s")
    return metrics


def collect_windows_logon_events(asset_id: str, lookback_minutes: int = 5) -> list[dict[str, Any]]:
    """Collect ONLY Windows Security Event Log IDs 4624 (logon) and 4625 (failed logon) summaries."""
    raw = _ps_json(
        f"$since=(Get-Date).AddMinutes(-{int(lookback_minutes)});"
        "Get-WinEvent -FilterHashtable @{LogName='Security';Id=@(4624,4625);StartTime=$since} -ErrorAction SilentlyContinue "
        "| Select-Object -First 50 Id,@{N='Time';E={$_.TimeCreated.ToUniversalTime().ToString('o')}},RecordId "
        "| ConvertTo-Json -Compress"
    )
    if not raw:
        return []
    rows = raw if isinstance(raw, list) else [raw]
    events: list[dict[str, Any]] = []
    for r in rows:
        ev_id = int(r.get("Id", 0))
        rec_id = str(r.get("RecordId", ""))
        ts = str(r.get("Time") or utcnow_iso())
        if ev_id == 4625:
            ev_type, sev, summary = "win_logon_failure", "medium", "Windows failed logon (Event 4625)"
        elif ev_id == 4624:
            ev_type, sev, summary = "win_logon_success", "info", "Windows logon (Event 4624)"
        else:
            continue
        events.append(
            {
                "event_type": ev_type,
                "severity": sev,
                "summary": summary,
                "source_ip": None,
                "username": None,
                "recorded_at": ts,
                "idempotency_key": make_idempotency_key(asset_id, ev_id, rec_id),
            }
        )
    return events


def main() -> int:
    api_url = os.environ.get("SOCMIND_API_URL", "").strip()
    token = os.environ.get("SOCMIND_COLLECTOR_TOKEN", "").strip()
    asset_id = os.environ.get("SOCMIND_ASSET_ID", "").strip()
    interval = max(30, int(os.environ.get("SOCMIND_INTERVAL_SECONDS", "60")))
    buffer_path = Path(os.environ.get("SOCMIND_BUFFER_PATH", str(Path.home() / ".socmind-collector" / "win_buffer.jsonl")))
    enable_sec_events = os.environ.get("SOCMIND_WINDOWS_SECURITY_EVENTS", "false").lower() == "true"
    once = "--once" in sys.argv

    if not api_url or not token or not asset_id:
        print("ERROR: SOCMIND_API_URL, SOCMIND_COLLECTOR_TOKEN, and SOCMIND_ASSET_ID are required.", file=sys.stderr)
        return 2

    buf = OfflineBuffer(buffer_path, max_items=500)

    def send_or_buffer(endpoint: str, payload: dict[str, Any]) -> None:
        if not _post_with_retry(api_url, token, endpoint, payload):
            buf.append(endpoint, payload)

    while True:
        buf.flush(lambda ep, pl: _post_with_retry(api_url, token, ep, pl, retries=1))
        recorded_at = utcnow_iso()
        send_or_buffer(
            "/api/v1/infra/collectors/heartbeat",
            {"version": COLLECTOR_VERSION, "capabilities": {"platform": "windows", "security_events": enable_sec_events}},
        )
        metrics = collect_windows_metrics(asset_id, recorded_at)
        if metrics:
            send_or_buffer("/api/v1/infra/ingest/metrics", {"metrics": metrics})
        if enable_sec_events:
            try:
                sec_events = collect_windows_logon_events(asset_id)
                if sec_events:
                    send_or_buffer(
                        "/api/v1/infra/ingest/endpoint-events",
                        {"asset_id": asset_id, "events": sec_events},
                    )
            except Exception as exc:
                print(f"WARN: windows security event collection failed: {exc}", file=sys.stderr)
        if once:
            break
        time.sleep(interval)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
