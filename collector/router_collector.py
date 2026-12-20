#!/usr/bin/env python3
"""Read-only polling core. Vendor-specific authentication requires a verified adapter.

The normalized JSON adapter is optional and is NOT a verified Airtel adapter.
No endpoint or authentication method is selected automatically.
"""
from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import signal
import ssl
import stat
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

import httpx


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def compute_delta_kbps(prev_bytes: int | None, cur_bytes: int | None, dt_seconds: float) -> float | None:
    if prev_bytes is None or cur_bytes is None or dt_seconds <= 0 or cur_bytes < prev_bytes:
        return None
    return round((cur_bytes - prev_bytes) * 8 / 1000 / dt_seconds, 2)


class RouterSessionExpiredError(RuntimeError):
    pass


class SnapshotError(RuntimeError):
    pass


class RouterAdapter(Protocol):
    def read_snapshot(self) -> dict[str, Any]:
        """Return only after a verified authenticated read; otherwise raise."""
        ...


def _text(value: Any, size: int) -> str | None:
    # Restrict exported strings to ordinary status/identity labels, not arbitrary HTML.
    if isinstance(value, str) and 0 < len(value) <= size and not any(ord(c) < 32 for c in value):
        return value
    return None


def _number(value: Any, low: float, high: float, integer: bool = False) -> int | float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not low <= value <= high or not math.isfinite(value) or (integer and not isinstance(value, int)):
        return None
    return value


def normalize_snapshot(raw: dict[str, Any]) -> dict[str, Any]:
    """Explicit allowlist; credentials, raw pages, cookies and unknown fields never leave the LAN."""
    snapshot: dict[str, Any] = {}
    for name in ("model", "firmware"):
        value = _text(raw.get(name), 120)
        if value is not None:
            snapshot[name] = value
    for name, high, integer in (
        ("cpu_percent", 100, False), ("memory_percent", 100, False),
        ("uptime_seconds", 2**63 - 1, True), ("wan_rx_bytes", 2**63 - 1, True),
        ("wan_tx_bytes", 2**63 - 1, True),
    ):
        value = _number(raw.get(name), 0, high, integer)
        if value is not None:
            snapshot[name] = value
    if isinstance(raw.get("wan_up"), bool):
        snapshot["wan_up"] = raw["wan_up"]
    radios = {}
    radio_input = raw.get("radios")
    if isinstance(radio_input, dict):
        for band in ("2g", "5g"):
            incoming = radio_input.get(band)
            if not isinstance(incoming, dict):
                continue
            radio: dict[str, Any] = {}
            for key in ("ssid", "security"):
                value = _text(incoming.get(key), 64)
                if value is not None:
                    radio[key] = value
            for key, low, high in (("channel", 1, 233), ("frequency_mhz", 2000, 7500),
                                   ("channel_width_mhz", 1, 320), ("clients", 0, 512),
                                   ("signal_dbm", -150, 0)):
                value = _number(incoming.get(key), low, high)
                if value is not None:
                    radio[key] = value
            if isinstance(incoming.get("enabled"), bool):
                radio["enabled"] = incoming["enabled"]
            if radio:
                radios[band] = radio
    if radios:
        snapshot["radios"] = radios
    cellular = {}
    incoming = raw.get("cellular")
    if isinstance(incoming, dict):
        for key in ("network_type", "band"):
            value = _text(incoming.get(key), 32)
            if value is not None:
                cellular[key] = value
        for key, low, high in (("rsrp_dbm", -160, 0), ("rssi_dbm", -160, 0),
                               ("rsrq_db", -50, 0), ("sinr_db", -50, 100)):
            value = _number(incoming.get(key), low, high)
            if value is not None:
                cellular[key] = value
    if cellular:
        snapshot["cellular"] = cellular
    devices = []
    if isinstance(raw.get("devices"), list):
        for d in raw["devices"][:512]:
            if not isinstance(d, dict):
                continue
            mac = d.get("mac_address")
            if not isinstance(mac, str) or not re.fullmatch(r"[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}", mac):
                continue
            dev = {"mac_address": mac.lower()}
            for key in ("hostname", "vendor"):
                value = _text(d.get(key), 120)
                if value is not None:
                    dev[key] = value
            try:
                dev["ip_address"] = str(ipaddress.ip_address(d.get("ip_address")))
            except ValueError:
                pass
            if isinstance(d.get("ipv6_addresses"), list):
                addresses = []
                for address in d["ipv6_addresses"][:8]:
                    try:
                        addresses.append(str(ipaddress.IPv6Address(address)))
                    except (ValueError, TypeError):
                        pass
                if addresses:
                    dev["ipv6_addresses"] = addresses
            dev["connection_type"] = d.get("connection_type") if d.get("connection_type") in ("wifi_2g", "wifi_5g", "ethernet") else "unknown"
            dev["status"] = d.get("status") if d.get("status") in ("online", "offline", "stale", "unreachable") else "unknown"
            devices.append(dev)
    if devices:
        snapshot["devices"] = devices
    if not snapshot:
        raise SnapshotError("No supported authenticated measurements")
    snapshot["capabilities"] = {
        "router_auth_session": True,
        "cpu_memory": any(k in snapshot for k in ("cpu_percent", "memory_percent")),
        "wan_counters": any(k in snapshot for k in ("wan_rx_bytes", "wan_tx_bytes")),
        "client_inventory": "devices" in snapshot,
        "radios_2g_5g": "radios" in snapshot,
        "cellular_5g": "cellular" in snapshot,
    }
    return snapshot


def validate_https(url: str) -> None:
    u = urlsplit(url)
    if u.scheme != "https" or not u.hostname or u.username or u.password or u.fragment:
        raise ValueError("Explicit HTTPS URL without embedded credentials required")


class VerifiedJsonAdapter:
    """Only for owner-confirmed protected JSON status endpoints using HTTP Basic/Digest.

    The selected endpoint must return the canonical fields and an operator-verified
    authentication marker. Do not use this adapter for form-based login or raw HTML.
    """
    def __init__(self, url: str, ca_bundle: str, auth: httpx.Auth,
                 marker_key: str, marker_value: str, *, transport=None):
        validate_https(url)
        if not ca_bundle or not Path(ca_bundle).is_file() or not marker_key or not marker_value:
            raise ValueError("Trusted router CA and verified response marker required")
        self.url, self.marker_key, self.marker_value = url, marker_key, marker_value
        self.client = httpx.Client(verify=ssl.create_default_context(cafile=ca_bundle),
                                   auth=auth, follow_redirects=False, trust_env=False,
                                   timeout=10, transport=transport)

    def read_snapshot(self) -> dict[str, Any]:
        with self.client.stream("GET", self.url) as response:
            if response.status_code in (401, 403) or 300 <= response.status_code < 400:
                raise RouterSessionExpiredError("Router requires authentication")
            if response.status_code != 200 or "application/json" not in response.headers.get("content-type", "").lower():
                raise SnapshotError("Unexpected router response")
            body = bytearray()
            for chunk in response.iter_bytes():
                body.extend(chunk)
                if len(body) > 1024 * 1024:
                    raise SnapshotError("Router response exceeded limit")
        try:
            raw = json.loads(body)
        except (ValueError, UnicodeError) as exc:
            raise SnapshotError("Invalid router JSON") from exc
        if not isinstance(raw, dict) or raw.get(self.marker_key) != self.marker_value:
            raise RouterSessionExpiredError("Verified authenticated marker absent")
        return raw

    def close(self) -> None:
        self.client.close()


class OfflineQueue:
    """Atomic bounded on-disk queue, for a single collector process."""
    def __init__(self, path: Path, limit: int = 200):
        self.path, self.limit = path, max(1, min(500, limit))
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not path.parent.is_dir() or path.parent.is_symlink() or stat.S_IMODE(path.parent.stat().st_mode) & 0o077:
            raise ValueError("Queue directory must be private (0700)")
        self.items: list[dict[str, Any]] = []
        if path.exists():
            if path.is_symlink() or not path.is_file() or stat.S_IMODE(path.stat().st_mode) & 0o077:
                raise ValueError("Queue file must be private (0600)")
            if path.stat().st_size > 32 * 1024 * 1024:
                raise ValueError("Queue exceeds size limit")
            items = json.loads(path.read_text())
            if not isinstance(items, list) or not all(isinstance(x, dict) for x in items):
                raise ValueError("Invalid queue")
            self.items = items[-self.limit:]

    def _save(self) -> None:
        fd, tmp = tempfile.mkstemp(dir=self.path.parent)
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(self.items, f, allow_nan=False, separators=(",", ":"))
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def append(self, payload: dict[str, Any]) -> None:
        self.items.append(payload)
        if len(self.items) > self.limit:
            self.items.pop(0)
            print("[router-collector] queue full; oldest snapshot dropped", flush=True)
        self._save()

    def acknowledge(self) -> None:
        self.items.pop(0)
        self._save()


class RouterCollector:
    def __init__(self, *, api_url: str, collector_token: str, asset_id: str,
                 adapter: RouterAdapter, queue: OfflineQueue, poll_interval: int = 30,
                 transport=None):
        validate_https(api_url)
        if not collector_token.startswith("smc_") or not asset_id:
            raise ValueError("Scoped collector token and asset are required")
        self.api_url = api_url.rstrip("/")
        self.asset_id, self.adapter, self.queue = asset_id, adapter, queue
        self.poll_interval = max(30, min(300, poll_interval))
        self._stop = threading.Event()
        self.client = httpx.Client(headers={"X-Collector-Token": collector_token},
                                   verify=True, trust_env=False, follow_redirects=False,
                                   timeout=10, transport=transport)

    def stop(self) -> None:
        self._stop.set()

    def flush(self) -> bool:
        while self.queue.items and not self._stop.is_set():
            try:
                response = self.client.post(self.api_url + "/api/v1/infra/ingest/router",
                                            json=self.queue.items[0])
            except httpx.HTTPError:
                print("[router-collector] upload unavailable; queued", flush=True)
                return False
            if response.status_code in (200, 201):
                self.queue.acknowledge()
            elif response.status_code in (400, 422):
                print("[router-collector] invalid/expired snapshot dropped", flush=True)
                self.queue.acknowledge()
            else:
                print(f"[router-collector] upload blocked (HTTP {response.status_code}); queued", flush=True)
                return False
        return True

    def poll_once(self) -> bool:
        snapshot = normalize_snapshot(self.adapter.read_snapshot())
        self.queue.append({**snapshot, "asset_id": self.asset_id, "recorded_at": utcnow_iso(),
                           "source": "router_collector"})
        return self.flush()

    def run_forever(self) -> None:
        delay = self.poll_interval
        try:
            while not self._stop.is_set():
                try:
                    success = self.poll_once()
                except (RouterSessionExpiredError, SnapshotError, httpx.HTTPError, OSError):
                    print("[router-collector] router read unavailable; check authentication, TLS and adapter", flush=True)
                    success = False
                delay = self.poll_interval if success else min(300, max(self.poll_interval, delay * 2))
                self._stop.wait(delay)
        finally:
            self.client.close()


def main() -> None:
    # Fail closed until an owner verifies the endpoint and authentication method.
    if os.getenv("SOCMIND_ROUTER_ADAPTER") != "verified_json":
        raise SystemExit("No verified router adapter configured. Airtel discovery required.")
    method = os.environ.get("SOCMIND_ROUTER_AUTH_METHOD")
    if method not in ("basic", "digest"):
        raise SystemExit("Configured endpoint must have verified Basic/Digest authentication")
    try:
        username = os.environ["SOCMIND_ROUTER_USERNAME"]
        password = os.environ["SOCMIND_ROUTER_PASSWORD"]
        if not username or not password:
            raise ValueError("Empty credentials")
        auth = httpx.BasicAuth(username, password) if method == "basic" else httpx.DigestAuth(username, password)
        adapter = VerifiedJsonAdapter(
            os.environ["SOCMIND_ROUTER_STATUS_URL"], os.environ["SOCMIND_ROUTER_CA_BUNDLE"],
            auth, os.environ["SOCMIND_ROUTER_AUTH_MARKER_KEY"], os.environ["SOCMIND_ROUTER_AUTH_MARKER_VALUE"],
        )
        collector = RouterCollector(api_url=os.environ["SOCMIND_API_URL"],
            collector_token=os.environ["SOCMIND_COLLECTOR_TOKEN"],
            asset_id=os.environ["SOCMIND_ROUTER_ASSET_ID"], adapter=adapter,
            queue=OfflineQueue(Path(os.getenv("SOCMIND_ROUTER_QUEUE", str(Path.home() / ".local/state/socmind-router/queue.json")))),
            poll_interval=int(os.getenv("SOCMIND_POLL_INTERVAL_SECONDS", "30")))
    except (KeyError, ValueError, OSError):
        raise SystemExit("Router collector configuration incomplete; check local private configuration") from None
    signal.signal(signal.SIGINT, lambda *_: collector.stop())
    signal.signal(signal.SIGTERM, lambda *_: collector.stop())
    try:
        collector.run_forever()
    finally:
        adapter.close()


if __name__ == "__main__":
    main()
