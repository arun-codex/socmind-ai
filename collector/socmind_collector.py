#!/usr/bin/env python3
"""SOCMind AI 4.0 — Lightweight VM & Docker Telemetry Collector.

Collects real operational metrics using only the Python standard library:
- CPU %, RAM %, Disk %, Uptime, Load Average (1m/5m/15m), Network Rx/Tx bytes
- Optional local Docker container status/health/CPU/memory/restarts via read-only
  Unix socket HTTP requests (/var/run/docker.sock — never exposed over TCP/API)
- Bounded offline JSONL buffer + retry with exponential backoff
- Per-collector token auth via X-Collector-Token (env SOCMIND_COLLECTOR_TOKEN)
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import shutil
import socket
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

COLLECTOR_VERSION = "4.0.0"


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def make_idempotency_key(*parts: Any) -> str:
    raw = "|".join(str(p) for p in parts)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:48]


def _read_cpu_times() -> tuple[int, int] | None:
    try:
        with open("/proc/stat", "r", encoding="utf-8") as f:
            line = f.readline()
        if not line.startswith("cpu "):
            return None
        nums = [int(x) for x in line.split()[1:]]
        idle = nums[3] + (nums[4] if len(nums) > 4 else 0)
        return sum(nums), idle
    except OSError:
        return None


def collect_cpu_percent(sample_seconds: float = 0.5) -> float | None:
    a = _read_cpu_times()
    if a is None:
        return None
    time.sleep(sample_seconds)
    b = _read_cpu_times()
    if b is None:
        return None
    total_delta = b[0] - a[0]
    idle_delta = b[1] - a[1]
    if total_delta <= 0:
        return 0.0
    return round(max(0.0, min(100.0, ((total_delta - idle_delta) / total_delta) * 100.0)), 2)


def collect_memory_percent() -> tuple[float | None, float | None]:
    try:
        info: dict[str, int] = {}
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2:
                    info[parts[0].rstrip(":")] = int(parts[1])
        total = info.get("MemTotal", 0)
        avail = info.get("MemAvailable", info.get("MemFree", 0))
        if total <= 0:
            return None, None
        used_mb = round((total - avail) / 1024.0, 2)
        pct = round(((total - avail) / total) * 100.0, 2)
        return pct, used_mb
    except OSError:
        return None, None


def collect_disk_percent(path: str = "/") -> float | None:
    try:
        usage = shutil.disk_usage(path)
        if usage.total <= 0:
            return None
        return round((usage.used / usage.total) * 100.0, 2)
    except OSError:
        return None


def collect_uptime_seconds() -> float | None:
    try:
        with open("/proc/uptime", "r", encoding="utf-8") as f:
            return round(float(f.read().split()[0]), 1)
    except (OSError, ValueError, IndexError):
        return None


def collect_load_avg() -> tuple[float | None, float | None, float | None]:
    try:
        l1, l5, l15 = os.getloadavg()
        return round(l1, 2), round(l5, 2), round(l15, 2)
    except OSError:
        return None, None, None


def collect_net_bytes() -> tuple[int, int] | None:
    try:
        rx = tx = 0
        with open("/proc/net/dev", "r", encoding="utf-8") as f:
            for line in f.readlines()[2:]:
                if ":" not in line:
                    continue
                iface, rest = line.split(":", 1)
                if iface.strip() == "lo":
                    continue
                cols = rest.split()
                if len(cols) >= 9:
                    rx += int(cols[0])
                    tx += int(cols[8])
        return rx, tx
    except (OSError, ValueError):
        return None


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float = 5.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


def _docker_get_json(socket_path: str, path: str) -> Any:
    conn = _UnixHTTPConnection(socket_path, timeout=5.0)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        body = resp.read()
        if resp.status != 200:
            raise RuntimeError(f"Docker API {path} returned HTTP {resp.status}")
        return json.loads(body.decode("utf-8"))
    finally:
        conn.close()


def collect_docker_snapshots(socket_path: str, recorded_at: str) -> list[dict[str, Any]]:
    if not Path(socket_path).exists():
        return []
    containers = _docker_get_json(socket_path, "/containers/json?all=1")
    out: list[dict[str, Any]] = []
    now_ts = time.time()
    for c in containers:
        cid = str(c.get("Id", ""))[:16]
        names = c.get("Names") or []
        name = (names[0].lstrip("/") if names else cid)[:160]
        state = str(c.get("State", "unknown"))[:32]
        status_str = str(c.get("Status", "")).lower()
        health = "none"
        if "(healthy)" in status_str:
            health = "healthy"
        elif "(unhealthy)" in status_str:
            health = "unhealthy"
        elif "health: starting" in status_str:
            health = "starting"

        restart_count = 0
        uptime_seconds: int | None = None
        cpu_pct: float | None = None
        mem_mb: float | None = None
        mem_limit_mb: float | None = None
        try:
            insp = _docker_get_json(socket_path, f"/containers/{cid}/json")
            restart_count = int(insp.get("RestartCount", 0) or 0)
            st = insp.get("State") or {}
            if isinstance(st.get("Health"), dict) and st["Health"].get("Status"):
                health = str(st["Health"]["Status"])[:32]
            started_at = st.get("StartedAt")
            if state == "running" and isinstance(started_at, str) and not started_at.startswith("0001-"):
                parsed = datetime.fromisoformat(started_at.replace("Z", "+00:00"))
                uptime_seconds = max(0, int(now_ts - parsed.timestamp()))
        except Exception:
            pass

        if state == "running":
            try:
                stats = _docker_get_json(socket_path, f"/containers/{cid}/stats?stream=false")
                mem = stats.get("memory_stats") or {}
                if "usage" in mem:
                    mem_mb = round(float(mem["usage"]) / (1024 * 1024), 2)
                if "limit" in mem and float(mem["limit"]) > 0:
                    mem_limit_mb = round(float(mem["limit"]) / (1024 * 1024), 2)
                cpu_s = stats.get("cpu_stats") or {}
                pre_s = stats.get("precpu_stats") or {}
                cpu_delta = (cpu_s.get("cpu_usage") or {}).get("total_usage", 0) - (
                    pre_s.get("cpu_usage") or {}
                ).get("total_usage", 0)
                sys_delta = cpu_s.get("system_cpu_usage", 0) - pre_s.get("system_cpu_usage", 0)
                cpus = cpu_s.get("online_cpus") or len((cpu_s.get("cpu_usage") or {}).get("percpu_usage") or [1])
                if sys_delta > 0 and cpu_delta >= 0:
                    cpu_pct = round((cpu_delta / sys_delta) * cpus * 100.0, 2)
            except Exception:
                pass

        out.append(
            {
                "container_id": cid,
                "container_name": name,
                "image": str(c.get("Image", ""))[:200],
                "state": state,
                "health_status": health,
                "cpu_percent": cpu_pct,
                "memory_mb": mem_mb,
                "memory_limit_mb": mem_limit_mb,
                "restart_count": restart_count,
                "uptime_seconds": uptime_seconds,
                "idempotency_key": make_idempotency_key("docker", cid, recorded_at),
            }
        )
    return out


class OfflineBuffer:
    """Bounded JSONL buffer for retrying payloads when the API is temporarily unreachable."""

    def __init__(self, path: Path, max_items: int = 500) -> None:
        self.path = path
        self.max_items = max_items

    def append(self, endpoint: str, payload: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        items = self.read_all()
        items.append({"endpoint": endpoint, "payload": payload})
        if len(items) > self.max_items:
            items = items[-self.max_items :]
        self._write_all(items)

    def read_all(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        rows: list[dict[str, Any]] = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        return rows

    def _write_all(self, items: list[dict[str, Any]]) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text("\n".join(json.dumps(i) for i in items) + ("\n" if items else ""), encoding="utf-8")
        tmp.replace(self.path)

    def flush(self, post_fn) -> None:
        items = self.read_all()
        if not items:
            return
        remaining: list[dict[str, Any]] = []
        for idx, item in enumerate(items):
            if not post_fn(item["endpoint"], item["payload"]):
                remaining = items[idx:]
                break
        self._write_all(remaining)


def build_vm_metrics(asset_id: str, recorded_at: str) -> list[dict[str, Any]]:
    metrics: list[dict[str, Any]] = []

    def _add(name: str, value: float | int | None, unit: str) -> None:
        if value is None:
            return
        metrics.append(
            {
                "asset_id": asset_id,
                "metric_name": name,
                "metric_value": float(value),
                "unit": unit,
                "labels": {},
                "recorded_at": recorded_at,
                "idempotency_key": make_idempotency_key(asset_id, name, recorded_at),
            }
        )

    _add("cpu_percent", collect_cpu_percent(), "%")
    mem_pct, mem_mb = collect_memory_percent()
    _add("memory_percent", mem_pct, "%")
    _add("memory_used_mb", mem_mb, "MB")
    _add("disk_percent", collect_disk_percent("/"), "%")
    _add("uptime_seconds", collect_uptime_seconds(), "s")
    l1, l5, l15 = collect_load_avg()
    _add("load_1m", l1, "")
    _add("load_5m", l5, "")
    _add("load_15m", l15, "")
    net = collect_net_bytes()
    if net is not None:
        _add("net_rx_bytes", net[0], "bytes")
        _add("net_tx_bytes", net[1], "bytes")
    return metrics


def _post_with_retry(base_url: str, token: str, endpoint: str, payload: dict[str, Any], retries: int = 3) -> bool:
    url = f"{base_url.rstrip('/')}{endpoint}"
    data = json.dumps(payload).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "X-Collector-Token": token,
        "User-Agent": f"SOCMind-Collector/{COLLECTOR_VERSION}",
    }
    for attempt in range(retries):
        req = urllib.request.Request(url, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                if 200 <= resp.status < 300:
                    return True
        except (urllib.error.URLError, TimeoutError, OSError):
            if attempt + 1 < retries:
                time.sleep(min(30, 2 ** attempt))
    return False


def main() -> int:
    api_url = os.environ.get("SOCMIND_API_URL", "").strip()
    token = os.environ.get("SOCMIND_COLLECTOR_TOKEN", "").strip()
    asset_id = os.environ.get("SOCMIND_ASSET_ID", "").strip()
    docker_sock = os.environ.get("SOCMIND_DOCKER_SOCKET", "/var/run/docker.sock").strip()
    enable_docker = os.environ.get("SOCMIND_ENABLE_DOCKER", "false").lower() == "true"
    auth_log_path = os.environ.get("SOCMIND_AUTH_LOG_PATH", "").strip()
    auth_ckpt_path = Path(os.environ.get("SOCMIND_AUTH_CHECKPOINT_PATH", "/var/lib/socmind-collector/auth_offset.json"))
    interval = max(15, int(os.environ.get("SOCMIND_INTERVAL_SECONDS", "60")))
    buffer_path = Path(os.environ.get("SOCMIND_BUFFER_PATH", "/var/lib/socmind-collector/buffer.jsonl"))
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
            {"version": COLLECTOR_VERSION, "capabilities": {"vm": True, "docker": enable_docker}},
        )
        metrics = build_vm_metrics(asset_id, recorded_at)
        if metrics:
            send_or_buffer("/api/v1/infra/ingest/metrics", {"metrics": metrics})
        if enable_docker:
            try:
                snaps = collect_docker_snapshots(docker_sock, recorded_at)
                if snaps:
                    send_or_buffer(
                        "/api/v1/infra/ingest/docker",
                        {"asset_id": asset_id, "recorded_at": recorded_at, "containers": snaps},
                    )
            except Exception as exc:
                print(f"WARN: docker collection failed: {exc}", file=sys.stderr)
        if auth_log_path and Path(auth_log_path).is_file():
            try:
                import linux_auth_events as lae

                p = Path(auth_log_path)
                st = p.stat()
                state = lae.load_checkpoint_state(auth_ckpt_path)
                offset = int(state["offset"] or 0)
                same_file = (
                    state["inode"] == st.st_ino
                    and state["dev"] == st.st_dev
                )
                if not same_file or st.st_size < offset:
                    offset = 0  # rotated, replaced (even if larger), or truncated

                events: list[dict[str, Any]] = []
                new_offset = offset
                with p.open("rb") as fh:
                    fh.seek(offset)
                    for raw_line in fh:
                        if not raw_line.endswith(b"\n"):
                            break  # leave partial trailing line for next iteration
                        new_offset += len(raw_line)
                        line = raw_line.decode("utf-8", errors="ignore")
                        ev = lae.parse_auth_line(asset_id, line, recorded_at=None)
                        if ev:
                            events.append(ev)

                if events:
                    for i in range(0, len(events), 100):
                        send_or_buffer(
                            "/api/v1/infra/ingest/endpoint-events",
                            {"asset_id": asset_id, "events": events[i : i + 100]},
                        )
                lae.save_checkpoint_state(auth_ckpt_path, new_offset, st.st_ino, st.st_dev)
            except Exception as exc:
                print(f"WARN: auth log collection failed: {exc}", file=sys.stderr)
        if once:
            break
        time.sleep(interval)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
