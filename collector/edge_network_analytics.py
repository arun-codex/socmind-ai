#!/usr/bin/env python3
"""Bounded local observation summary. No upload, no packet capture."""
from __future__ import annotations

import argparse
import json
import sqlite3
from pathlib import Path
from collections import Counter
from math import ceil, isfinite
from statistics import median
from datetime import datetime, timezone
from edge_network_observe import snapshot


def summarize_series(values):
    clean = sorted(v for v in values if isinstance(v,(int,float)) and not isinstance(v,bool) and isfinite(v))
    if not clean:
        return {"valid":0,"missing":len(values),"median":None,"p95":None,"min":None,"max":None}
    return {"valid":len(clean),"missing":len(values)-len(clean),"median":round(median(clean),3),
            "p95":round(clean[ceil(.95*len(clean))-1],3),"min":clean[0],"max":clean[-1]}


def summarize(samples):
    fields = ("download_kbps","upload_kbps","gateway_latency_ms","gateway_packet_loss_pct")
    stats = {key:summarize_series([s.get(key) for s in samples]) for key in fields}
    stats["signal_dbm"] = summarize_series([(s.get("wifi") or {}).get("signal_dbm") for s in samples])
    stats["observed_devices"] = summarize_series([(s.get("neighbors") or {}).get("observed_devices") for s in samples])
    warnings=[]
    if stats["gateway_packet_loss_pct"]["max"] is not None and stats["gateway_packet_loss_pct"]["max"]>0:
        warnings.append("Gateway packet loss observed; investigate if persistent.")
    if stats["signal_dbm"]["median"] is not None and stats["signal_dbm"]["median"]<-75:
        warnings.append("Weak local radio signal observed; heuristic, not a security incident.")
    if stats["gateway_latency_ms"]["valid"]<len(samples):
        warnings.append("Some gateway latency observations are unavailable.")
    return {"scope":"local_interface_only","samples":len(samples),"series":stats,"observations":warnings}


def pending_summary(path):
    if not path.is_file() or path.is_symlink():
        return {"available":False,"scope":"pending_queue_only"}
    with sqlite3.connect(path.as_uri()+"?mode=ro",uri=True) as db:
        rows = [json.loads(row[0]) for row in db.execute("SELECT event FROM pending")]
    return {"available":True,"scope":"pending_queue_only","pending":len(rows),
            "categories":dict(Counter(r["category"] for r in rows)),
            "severities":dict(Counter(r["severity"] for r in rows)),
            "first_at":min((r["timestamp"] for r in rows),default=None),
            "last_at":max((r["timestamp"] for r in rows),default=None)}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--interface", default="wlan0")
    p.add_argument("--samples",type=int,default=3,choices=range(1,13))
    p.add_argument("--window",type=float,default=2)
    p.add_argument("--pending-syslog",action="store_true")
    a=p.parse_args()
    if a.pending_syslog:
        print(json.dumps(pending_summary(Path.home()/".local/state/socmind-secure-edge/queue.sqlite3"),indent=2))
        return
    if not 1<=a.window<=60:
        p.error("window must be 1–60 seconds")
    samples=[]
    for i in range(a.samples):
        s=snapshot(a.interface,a.window)
        s["observed_at"]=datetime.now(timezone.utc).isoformat()
        samples.append(s)
    print(json.dumps({"interface":a.interface,**summarize(samples),"readings":samples},indent=2))


if __name__=="__main__":
    main()
