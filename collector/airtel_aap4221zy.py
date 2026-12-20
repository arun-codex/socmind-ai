"""Airtel AAP4221ZY_R_1.11: observed WAN DOM field normalization.

Input is a map of *rendered* cell IDs/text from an authorized read-only
session. This parser never logs in, fetches pages, or attests authentication.
The exact field IDs were observed in traffic_wan_frame2.cgi. A blank
refresh frame is not a measurement.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Mapping

_MAX_COUNTER = (1 << 63) - 1
_ID = re.compile(r"Connect_Interface_(\d+)$")
_UPTIME = re.compile(r"\s*(\d+):\s*(\d+):\s*(\d+):\s*(\d+)\s*")


class WanFrameError(ValueError):
    """Missing, malformed, ambiguous, or transitional WAN sample."""


def _uint(value: str | None) -> int:
    if not isinstance(value, str) or not re.fullmatch(r"\d{1,19}", value.strip()):
        raise WanFrameError("Missing or invalid counter")
    n = int(value)
    if n > _MAX_COUNTER:
        raise WanFrameError("Counter outside supported range")
    return n


def _uptime(value: str | None) -> int:
    match = _UPTIME.fullmatch(value or "")
    if not match:
        raise WanFrameError("Missing or invalid interface uptime")
    d, h, m, s = (int(x) for x in match.groups())
    if h >= 24 or m >= 60 or s >= 60:
        raise WanFrameError("Invalid interface uptime components")
    return d * 86400 + h * 3600 + m * 60 + s


@dataclass(frozen=True)
class WanCounters:
    interface: str
    connection_uptime_seconds: int
    tx_bytes: int
    rx_bytes: int
    tx_packets: int
    rx_packets: int
    tx_errors: int
    rx_errors: int

    def canonical(self) -> dict[str, int]:
        # PPPoE connection uptime is NOT router system uptime. Do not infer
        # WAN link state from counters or mix management IPoE into internet WAN.
        return {"wan_rx_bytes": self.rx_bytes, "wan_tx_bytes": self.tx_bytes}


def parse_wan_fields(fields: Mapping[str, str], interface: str = "PPPoE") -> WanCounters:
    if interface not in ("PPPoE", "IPoE"):
        raise WanFrameError("Unsupported interface")
    indices = [m.group(1) for key, value in fields.items()
               if (m := _ID.fullmatch(key)) and value.strip() == interface]
    if len(indices) != 1:
        raise WanFrameError("Interface not uniquely present")
    i = indices[0]
    return WanCounters(
        interface=interface,
        connection_uptime_seconds=_uptime(fields.get(f"If_Conn_Uptime_{i}")),
        tx_bytes=_uint(fields.get(f"SendBytes_count_{i}")),
        rx_bytes=_uint(fields.get(f"RecvBytes_counts_{i}")),
        tx_packets=_uint(fields.get(f"SendPackets_count_{i}")),
        rx_packets=_uint(fields.get(f"RecvPackets_counts_{i}")),
        tx_errors=_uint(fields.get(f"SendErrs_count_{i}")),
        rx_errors=_uint(fields.get(f"RecvErrs_counts_{i}")),
    )


def bandwidth_kbps(previous: WanCounters, current: WanCounters,
                   previous_at: datetime, current_at: datetime) -> tuple[float, float] | None:
    """Average download/upload over observation interval, not instantaneous line rate."""
    if any(x.tzinfo is None for x in (previous_at, current_at)):
        raise WanFrameError("Timezone-aware observation times required")
    dt = (current_at - previous_at).total_seconds()
    if (dt <= 0 or previous.interface != current.interface
            or current.connection_uptime_seconds < previous.connection_uptime_seconds
            or current.rx_bytes < previous.rx_bytes or current.tx_bytes < previous.tx_bytes):
        return None
    if current.connection_uptime_seconds == previous.connection_uptime_seconds:
        # Same router refresh frame, not a fresh measurement.
        return None
    return (round((current.rx_bytes - previous.rx_bytes) * 8 / 1000 / dt, 2),
            round((current.tx_bytes - previous.tx_bytes) * 8 / 1000 / dt, 2))

