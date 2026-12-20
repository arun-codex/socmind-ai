#!/usr/bin/env python3
"""Read-only per-interface diagnostic. No API calls, no active discovery."""
import argparse
import hmac
import json
import os
import re
import subprocess
import time
from pathlib import Path


def command(*args, allowed=(0,)):
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=6, env={**os.environ,"LC_ALL":"C"})
        return r.stdout if r.returncode in allowed else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def neighbor_states(rows, interface):
    seen = {}
    order = {"REACHABLE": 3, "PERMANENT": 3, "DELAY": 2, "PROBE": 2, "STALE": 1}
    for row in rows:
        if row.get("dev", interface) != interface:
            continue
        mac = row.get("lladdr", "").lower()
        if not re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", mac):
            continue
        if int(mac[:2],16) & 1:  # exclude multicast/broadcast
            continue
        state = row.get("state", [])
        if isinstance(state, str):
            state = [state]
        rank = max((order.get(s, 0) for s in state), default=0)
        if rank:
            seen[mac] = max(seen.get(mac, 0),rank)
    return seen


def neighbor_counts(rows, interface):
    seen = neighbor_states(rows, interface)
    return {"observed_devices": len(seen), "reachable": sum(v==3 for v in seen.values()),
            "probing": sum(v==2 for v in seen.values()), "stale": sum(v==1 for v in seen.values())}


def rate(a,b,dt):
    return round((b-a)*8/1000/dt,2) if dt>0 and b>=a else None


def counters(interface):
    path = Path("/sys/class/net") / interface / "statistics"
    return [int((path/k).read_text()) for k in ("rx_bytes","tx_bytes")]


def wifi_metrics(text):
    if "Connected to " not in text:
        return {}
    result = {}
    for key, pattern in (("signal_dbm",r"signal:\s*(-?\d+)\s*dBm"),
                         ("frequency_mhz",r"freq:\s*(\d+)"),
                         ("rx_bitrate_mbps",r"rx bitrate:\s*([\d.]+)\s*MBit/s"),
                         ("tx_bitrate_mbps",r"tx bitrate:\s*([\d.]+)\s*MBit/s")):
        m = re.search(pattern,text)
        if m:
            result[key] = float(m[1])
    return result


def snapshot(interface, seconds=2, *, device_key=None):
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,15}",interface):
        raise ValueError("Invalid interface")
    start = time.monotonic()
    a = counters(interface)
    time.sleep(seconds)
    b = counters(interface)
    dt = time.monotonic()-start
    neigh = command("ip","-j","neigh","show","dev",interface)
    rows = json.loads(neigh) if neigh else None
    counts = neighbor_counts(rows,interface) if rows is not None else None
    route = command("ip","-j","route","show","default","dev",interface)
    gateways = json.loads(route) if route else []
    gw = next((r["gateway"] for r in gateways if "gateway" in r),None)
    ping = command("ping","-I",interface,"-c","3","-W","1",gw,allowed=(0,1)) if gw else ""
    rtt = re.search(r"= [\d.]+/([\d.]+)/[\d.]+/[\d.]+ ms",ping)
    loss = re.search(r"([\d.]+)% packet loss",ping)
    result = {"scope":"local_interface_only","interface":interface,
            "download_kbps":rate(a[0],b[0],dt),"upload_kbps":rate(a[1],b[1],dt),
            "gateway_latency_ms":float(rtt[1]) if rtt else None,
            "gateway_packet_loss_pct":float(loss[1]) if loss else None,
            "neighbors":counts,"wifi":wifi_metrics(command("iw","dev",interface,"link"))}
    if device_key is not None:
        result["device_ids"] = (sorted(
            hmac.digest(device_key, ("neighbor|" + mac).encode(), "sha256").hex()
            for mac in neighbor_states(rows, interface)
        )[:512] if rows is not None else None)
    return result


if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--interface",default="wlan0")
    print(json.dumps(snapshot(p.parse_args().interface),indent=2))
