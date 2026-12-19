#!/usr/bin/env python3
"""SOCMind AI 4.0 — Scheduled Website Availability & TLS Probe Runner.

Periodically probes configured public HTTPS URLs and submits results to
POST /api/v1/infra/ingest/website-check using X-Collector-Token.
"""

from __future__ import annotations

import os
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urlparse

from socmind_collector import _post_with_retry, make_idempotency_key, utcnow_iso


def inspect_tls(hostname: str, port: int = 443) -> tuple[str | None, int | None]:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=5.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                if not cert or "notAfter" not in cert:
                    return None, None
                exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days = int((exp - datetime.now(timezone.utc)).total_seconds() // 86400)
                return exp.isoformat(), days
    except Exception:
        return None, None


def probe_once(url: str) -> dict:
    started = time.perf_counter()
    is_up = False
    status_code = None
    error_message = None
    req = urllib.request.Request(url, headers={"User-Agent": "SOCMind-WebsiteProbe/4.0"}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            status_code = resp.status
            is_up = 200 <= resp.status < 400
    except urllib.error.HTTPError as exc:
        status_code = exc.code
        is_up = 200 <= exc.code < 400
    except Exception as exc:
        error_message = str(exc)[:280]
    elapsed_ms = int(round((time.perf_counter() - started) * 1000))
    parsed = urlparse(url)
    tls_exp, tls_days = inspect_tls(parsed.hostname, parsed.port or 443) if parsed.scheme == "https" and parsed.hostname else (None, None)
    return {
        "url": url,
        "is_up": is_up,
        "status_code": status_code,
        "response_time_ms": elapsed_ms,
        "tls_expiry_at": tls_exp,
        "tls_days_remaining": tls_days,
        "error_message": error_message,
    }


def main() -> int:
    api_url = os.environ.get("SOCMIND_API_URL", "").strip()
    token = os.environ.get("SOCMIND_COLLECTOR_TOKEN", "").strip()
    targets_raw = os.environ.get("SOCMIND_WEBSITE_TARGETS", "").strip()  # format: asset_id=url,asset_id2=url2
    interval = max(30, int(os.environ.get("SOCMIND_INTERVAL_SECONDS", "60")))
    once = "--once" in sys.argv
    if not api_url or not token or not targets_raw:
        print("ERROR: SOCMIND_API_URL, SOCMIND_COLLECTOR_TOKEN, and SOCMIND_WEBSITE_TARGETS are required.", file=sys.stderr)
        return 2
    targets = [tuple(p.split("=", 1)) for p in targets_raw.split(",") if "=" in p]
    while True:
        checked_at = utcnow_iso()
        for asset_id, url in targets:
            res = probe_once(url.strip())
            payload = {
                "asset_id": asset_id.strip(),
                "checked_at": checked_at,
                "idempotency_key": make_idempotency_key("web", asset_id.strip(), checked_at),
                **res,
            }
            _post_with_retry(api_url, token, "/api/v1/infra/ingest/website-check", payload)
        if once:
            break
        time.sleep(interval)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
