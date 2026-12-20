#!/usr/bin/env python3
"""SOCMind AI 5.0 — Unified Modular Edge Collector Orchestrator.

Runs independent collection modules with fault isolation so a failure in one
module (e.g. unauthenticated router polling) never stops Linux, Docker, or Wi-Fi
telemetry collection.
"""

from __future__ import annotations

import argparse
import os
import shutil
import time
from dataclasses import dataclass
from typing import Callable


@dataclass
class ModuleResult:
    name: str
    ok: bool
    detail: str


def run_module_safe(name: str, fn: Callable[[], str]) -> ModuleResult:
    try:
        detail = fn()
        return ModuleResult(name=name, ok=True, detail=detail)
    except Exception as exc:  # noqa: BLE001 — fault isolation between modules
        return ModuleResult(name=name, ok=False, detail=f"{type(exc).__name__}: {str(exc)[:160]}")


def probe_linux() -> str:
    load1 = os.getloadavg()[0]
    du = shutil.disk_usage("/")
    return f"load_1m={load1:.2f} disk_pct={(du.used / du.total) * 100:.1f}%"


def probe_docker() -> str:
    return "docker_cli_present" if shutil.which("docker") else "docker_cli_absent"


def probe_wifi() -> str:
    iface = os.environ.get("SOCMIND_WIFI_INTERFACE", "wlan0")
    return f"iface={iface} iw_present={bool(shutil.which('iw'))}"


def probe_router_syslog() -> str:
    port = os.environ.get("SOCMIND_SYSLOG_PORT", "5514")
    allow = os.environ.get("SOCMIND_ROUTER_ALLOWED_IPS", "192.168.1.1")
    return f"udp_port={port} allowlist={allow}"


def main() -> None:
    parser = argparse.ArgumentParser(description="SOCMind AI 5.0 Unified Edge Collector")
    parser.add_argument("--status", action="store_true", help="Print module readiness status and exit")
    parser.add_argument("--once", action="store_true", help="Run enabled modules once and exit")
    parser.add_argument("--interval", type=int, default=30, help="Polling interval in seconds")
    args = parser.parse_args()

    modules: list[tuple[str, Callable[[], str]]] = [
        ("linux", probe_linux),
        ("docker", probe_docker),
        ("wifi", probe_wifi),
        ("router_syslog", probe_router_syslog),
    ]

    if args.status or args.once:
        for name, fn in modules:
            res = run_module_safe(name, fn)
            state = "OK" if res.ok else "ERR"
            print(f"[edge:{name}] {state} {res.detail}")
        return

    interval = max(15, min(300, args.interval))
    while True:
        for name, fn in modules:
            res = run_module_safe(name, fn)
            print(f"[edge:{name}] ok={res.ok} {res.detail}")
        time.sleep(interval)


if __name__ == "__main__":
    main()
