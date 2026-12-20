#!/usr/bin/env python3
"""Candidate owner-interactive Airtel WAN adapter; strict TLS, no cookie export."""
from __future__ import annotations

import argparse
import os
import signal
import sys
import ssl
import stat
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from airtel_aap4221zy import WanFrameError, parse_wan_fields
from router_collector import (
    OfflineQueue, RouterCollector, RouterSessionExpiredError, SnapshotError,
)

ORIGIN = "https://192.168.1.1"
ENTRY = ORIGIN + "/cgi-bin/indexmain.cgi"
WAN_PATH = "/cgi-bin/traffic_wan_frame2.cgi"
WAN_URL = ORIGIN + WAN_PATH
PREFIXES = ("Connect_Interface", "If_Conn_Uptime", "SendPackets_count",
            "SendErrs_count", "SendBytes_count", "RecvPackets_counts",
            "RecvErrs_counts", "RecvBytes_counts")
IDS = tuple(f"{p}_{i}" for p in PREFIXES for i in (0, 1))


def prove_protected(ca_bundle: Path, *, transport=None) -> None:
    """Credential-free negative control; do not infer auth from HTTP 200.

    Unknown responses (including login HTML or redirect) require firmware
    discovery before an adapter may accept them as denial evidence.
    """
    ssl_context = ssl.create_default_context(cafile=str(ca_bundle))
    with httpx.Client(verify=ssl_context, follow_redirects=False, trust_env=False,
                      timeout=10, transport=transport) as client:
        with client.stream("GET", WAN_URL) as response:
            if response.status_code not in (401, 403):
                raise SnapshotError(
                    f"Unauthenticated WAN access not proven denied (HTTP {response.status_code})"
                )


def private_profile(path: Path) -> Path:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink() or not path.is_dir() or stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise ValueError("Dedicated browser profile must be private (0700)")
    return path


def is_wan_frame(url: str) -> bool:
    u = urlsplit(url)
    return (u.scheme == "https" and u.netloc == "192.168.1.1"
            and u.path == WAN_PATH and not u.fragment)


class AirtelBrowserAdapter:
    def __init__(self, page, *, browser_error=(), expiry_seconds: int = 90):
        self.page = page
        self.browser_error = browser_error
        self.last = None
        self.last_fresh_at = None
        self.expiry_seconds = expiry_seconds

    def read_snapshot(self):
        try:
            frames = [f for f in self.page.frames if is_wan_frame(f.url)]
            if len(frames) != 1:
                self.last = None
                self.last_fresh_at = None
                raise RouterSessionExpiredError("Open authenticated WAN Traffic Status")
            fields = frames[0].evaluate(
                """ids => Object.fromEntries(ids.flatMap(id => {
                    const e = document.getElementById(id);
                    return e ? [[id, (e.textContent || '').trim().slice(0, 64)]] : [];
                }))""", list(IDS))
            sample = parse_wan_fields(fields)
        except WanFrameError:
            raise SnapshotError("WAN display not ready") from None
        except self.browser_error:
            raise RouterSessionExpiredError("Router browser unavailable") from None
        now = time.monotonic()
        if self.last is None:
            self.last = sample
            self.last_fresh_at = now
            # A persisted first frame could be old. Wait for a real change.
            raise SnapshotError("Awaiting fresh router refresh")
        if sample.connection_uptime_seconds == self.last.connection_uptime_seconds:
            if now - self.last_fresh_at >= self.expiry_seconds:
                raise RouterSessionExpiredError("WAN page no longer refreshing")
            raise SnapshotError("Duplicate WAN refresh")
        if sample.connection_uptime_seconds < self.last.connection_uptime_seconds:
            self.last = sample
            self.last_fresh_at = now
            raise SnapshotError("WAN connection restarted; establishing baseline")
        self.last = sample
        self.last_fresh_at = now
        return sample.canonical()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=("diagnose", "observe", "upload"))
    p.add_argument("--samples", type=int, default=5)
    args = p.parse_args()
    if not 1 <= args.samples <= 20:
        p.error("--samples must be between 1 and 20")
    if args.mode == "upload" and os.getenv("SOCMIND_AIRTEL_UPLOAD_APPROVED") != "true":
        print("Upload disabled; staging approval required", file=sys.stderr)
        raise SystemExit(78)
    try:
        ca = Path(os.environ["SOCMIND_ROUTER_CA_BUNDLE"])
        prove_protected(ca)
    except (KeyError, OSError, ValueError, httpx.HTTPError, SnapshotError) as exc:
        # Never print HTTP exception details, URLs with secrets, or page data.
        msg = str(exc) if isinstance(exc, SnapshotError) else type(exc).__name__
        print("Router preflight blocked: " + msg, file=sys.stderr)
        raise SystemExit(78) from None
    print("TLS and unauthenticated denial verified", flush=True)
    if args.mode == "diagnose":
        return
    from playwright.sync_api import sync_playwright, Error
    profile = private_profile(Path.home() / ".local/state/socmind-airtel-browser")
    interval = max(30, min(60, int(os.getenv("SOCMIND_POLL_INTERVAL_SECONDS", "30"))))
    with sync_playwright() as pw:
        # No insecure flags. Chromium must also trust the router's certificate.
        context = pw.chromium.launch_persistent_context(
            str(profile), executable_path="/usr/bin/chromium", headless=False, chromium_sandbox=True,
            ignore_https_errors=False, accept_downloads=False,
        )
        try:
            page = context.new_page()
            page.goto(ENTRY, wait_until="domcontentloaded", timeout=30000)
            print("Log in privately in the dedicated window; open System Monitor > Traffic Status > WAN.", flush=True)
            print("Keep normal WAN refresh active. No credentials are requested here.", flush=True)
            adapter = AirtelBrowserAdapter(page, browser_error=Error)
            if args.mode == "upload":
                collector = RouterCollector(
                    api_url=os.environ["SOCMIND_API_URL"],
                    collector_token=os.environ["SOCMIND_COLLECTOR_TOKEN"],
                    asset_id=os.environ["SOCMIND_ROUTER_ASSET_ID"], adapter=adapter,
                    queue=OfflineQueue(Path.home() / ".local/state/socmind-airtel-polling/queue.json"),
                    poll_interval=interval,
                )
                signal.signal(signal.SIGTERM, lambda *_: collector.stop())
                signal.signal(signal.SIGINT, lambda *_: collector.stop())
                collector.run_forever()
            else:
                count = 0
                # Bounded 15-minute observation. Never sends data to an API.
                deadline = time.monotonic() + 900
                while count < args.samples and time.monotonic() < deadline:
                    try:
                        adapter.read_snapshot()
                        count += 1
                        print(f"Fresh WAN observation {count}/{args.samples}", flush=True)
                    except (SnapshotError, RouterSessionExpiredError):
                        print("Awaiting authenticated, refreshing WAN frame", flush=True)
                    if count < args.samples:
                        time.sleep(interval)
                if count < args.samples:
                    raise SystemExit("Requested observations not completed")
        finally:
            context.close()


if __name__ == "__main__":
    main()
