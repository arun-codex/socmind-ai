#!/usr/bin/env python3
"""SOCMind AI 6.0 — Authenticated outbound Network Access Control (NAC) edge agent.

Security properties:
- Outbound HTTPS polling only (zero inbound ports exposed on Kali).
- Strict TLS verification (verify=True, trust_env=False, follow_redirects=False).
- Explicit --allowed-origin allowlisting (remote HTTP rejected).
- Router credentials stay strictly local on Kali (never transmitted to Azure).
- Live router writes are DISABLED by default (--allow-live-router-writes required).
- Never simulates success: unverified/unsupported router actions report 'unsupported'.
- No wireless deauth, ARP poisoning, credential bypass, or undocumented exploits.
"""
from __future__ import annotations

import argparse
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID

import httpx

from airtel_nac_adapter import AirtelAAP4221ZYPolicyAdapter


def validate_origin(origin: str, *, local_test: bool = False, allowed_origin: str | None = None) -> str:
    clean = origin.rstrip("/")
    u = urlsplit(clean)
    if not u.hostname or u.username or u.password or u.query or u.fragment or u.path not in ("", "/"):
        raise ValueError("Invalid API origin URL")
    if allowed_origin is not None and clean != allowed_origin.rstrip("/"):
        raise ValueError("Origin does not match explicit --allowed-origin")
    if u.scheme == "http":
        if local_test and u.hostname in ("127.0.0.1", "::1"):
            return clean
        raise ValueError("HTTP is allowed only on loopback with --local-test")
    if u.scheme == "https":
        if not allowed_origin:
            raise ValueError("Remote HTTPS requires explicit --allowed-origin allowlist")
        return clean
    raise ValueError("Unsupported URL scheme")


class AirtelAAP4221ZYDiscoveryAdapter(AirtelAAP4221ZYPolicyAdapter):
    """Backward-compatible default discovery adapter (no live transport)."""

    def __init__(self) -> None:
        super().__init__(transport=None)


def poll_once(client: httpx.Client, token: str, asset_id: str, adapter: AirtelAAP4221ZYDiscoveryAdapter, *, allow_live_writes: bool) -> dict:
    headers = {"X-Collector-Token": token}
    r = client.post("/api/v1/nac/edge/poll", headers=headers, json={"asset_id": asset_id}, timeout=10)
    if r.status_code in (401, 403):
        raise SystemExit(77)
    r.raise_for_status()
    cmd = r.json().get("command")
    if not cmd:
        return {"command": None}
    result = adapter.execute_and_verify(cmd, allow_live_writes=allow_live_writes)
    rep = client.post(
        "/api/v1/nac/edge/report",
        headers=headers,
        json={
            "asset_id": asset_id,
            "command_id": cmd["id"],
            "nonce": cmd["nonce"],
            "status": result.status,
            "verification_note": result.verification_note,
        },
        timeout=10,
    )
    return {"command_id": cmd["id"], "action": cmd["action"], "result": result.status, "report_http": rep.status_code}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--origin", required=True)
    p.add_argument("--allowed-origin", default=None)
    p.add_argument("--local-test", action="store_true")
    p.add_argument("--asset-id", required=True, type=UUID)
    p.add_argument("--token-file", required=True, type=Path)
    p.add_argument("--allow-live-router-writes", action="store_true")
    p.add_argument("--publish-capabilities", action="store_true")
    p.add_argument("--once", action="store_true")
    p.add_argument("--interval", type=int, default=30)
    a = p.parse_args()

    origin = validate_origin(a.origin, local_test=a.local_test, allowed_origin=a.allowed_origin)
    if a.token_file.is_symlink() or not a.token_file.is_file() or a.token_file.stat().st_mode & 0o077:
        raise SystemExit("Private scoped collector token file (chmod 600) required")
    token = a.token_file.read_text().strip()
    if not token.startswith("smc_"):
        raise SystemExit("Invalid collector token format")

    os.umask(0o077)
    adapter = AirtelAAP4221ZYDiscoveryAdapter()
    with httpx.Client(base_url=origin, verify=True, trust_env=False, follow_redirects=False) as client:
        if a.publish_capabilities:
            cr = client.post(
                "/api/v1/nac/edge/capabilities",
                headers={"X-Collector-Token": token},
                json={"asset_id": str(a.asset_id), "capabilities": adapter.discover_capabilities()},
                timeout=10,
            )
            print(json.dumps({"capabilities_http": cr.status_code}), flush=True)
        while True:
            out = poll_once(client, token, str(a.asset_id), adapter, allow_live_writes=a.allow_live_router_writes)
            print(json.dumps(out), flush=True)
            if a.once:
                return
            time.sleep(max(10, a.interval))


if __name__ == "__main__":
    main()
