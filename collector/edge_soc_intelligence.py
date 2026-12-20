#!/usr/bin/env python3
"""Local-only SOC intelligence. No uploads, packet capture, or device actions."""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import secrets
import signal
import sqlite3
import stat
import threading
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from statistics import median

from edge_network_observe import snapshot

METRICS = {
    # direction, hard threshold (optional), minimum baseline deviation
    "download_kbps": (1, None, 5000),
    "upload_kbps": (1, None, 3000),
    "gateway_latency_ms": (1, 50, 15),
    "gateway_packet_loss_pct": (1, 30, 20),
    "signal_dbm": (-1, -80, 10),
}
CATEGORIES = frozenset(("dhcp_server", "wan_dhcp", "wlan", "remote_mgmt",
                        "firewall", "nat", "ntp", "ddns", "maintenance", "router_system"))
SEVERITIES = frozenset(("info", "low", "medium", "high", "critical"))
KEY = re.compile(r"[0-9a-f]{32,64}\Z")
MIN_BASELINE = 12
WINDOW = 300
RETENTION = 7 * 86400
MAX_GAP = 180


def numeric(value, field):
    if not isinstance(value, (int, float)) or isinstance(value, bool) or not math.isfinite(value):
        return None
    if field == "signal_dbm":
        return float(value) if -130 <= value <= 0 else None
    if value < 0 or (field == "gateway_packet_loss_pct" and value > 100):
        return None
    return float(value)


def metric_values(sample):
    return {k: numeric((sample.get("wifi") or {}).get(k) if k == "signal_dbm"
                       else sample.get(k), k) for k in METRICS}


def anomaly(field, value, history):
    """Robust median/MAD; absolute threshold for severe performance degradation."""
    if value is None:
        return None
    direction, hard, floor = METRICS[field]
    absolute = hard is not None and direction * (value - hard) >= 0
    if len(history) < MIN_BASELINE:
        return ("absolute_threshold" if absolute else None) if absolute else "warming_up"
    center = median(history)
    mad = median(abs(x - center) for x in history)
    if absolute:
        return "absolute_threshold"
    if direction * (value - center) > max(floor, 6 * 1.4826 * mad):
        return "baseline_deviation"
    return "normal"


def private_state(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink() or not path.is_dir() or stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise ValueError("Private state directory required")
    for name in ("intelligence.sqlite3", "device.key"):
        p = path / name
        if p.is_symlink() or (p.exists() and
                              (not p.is_file() or stat.S_IMODE(p.stat().st_mode) & 0o077)):
            raise ValueError("Unsafe state file")
    key = path / "device.key"
    if not key.exists():
        with os.fdopen(os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(secrets.token_bytes(32))
    value = key.read_bytes()
    if len(value) != 32:
        raise ValueError("Invalid device key")
    db = path / "intelligence.sqlite3"
    if not db.exists():
        os.close(os.open(db, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    return db, value


class Intelligence:
    def __init__(self, directory, interface="wlan0"):
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,15}", interface):
            raise ValueError("Invalid interface")
        path, self.device_key = private_state(Path(directory))
        self.interface = interface
        self.db = sqlite3.connect(path, timeout=10)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY,v TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS baseline(metric TEXT,t REAL,value REAL,PRIMARY KEY(metric,t));
            CREATE TABLE IF NOT EXISTS samples(t REAL PRIMARY KEY,metrics TEXT);
            CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY,first REAL,last REAL,hits INTEGER,review INTEGER);
            CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY,t REAL,category TEXT,severity TEXT);
            CREATE TABLE IF NOT EXISTS findings(rule TEXT PRIMARY KEY,kind TEXT,priority TEXT,
                active INTEGER,bad INTEGER,good INTEGER,last_valid REAL,opened REAL,updated REAL,evidence TEXT);
            CREATE TABLE IF NOT EXISTS transitions(t REAL,rule TEXT,state TEXT,priority TEXT);
        """)
        with self.db:
            self.db.execute("INSERT OR IGNORE INTO meta VALUES ('interface',?)", (interface,))
            if self.db.execute("SELECT v FROM meta WHERE k='interface'").fetchone()[0] != interface:
                raise ValueError("State belongs to another interface")

    def close(self):
        self.db.close()

    def get_meta(self, key, default=0):
        row = self.db.execute("SELECT v FROM meta WHERE k=?", (key,)).fetchone()
        return float(row[0]) if row else default

    def set_meta(self, key, value):
        self.db.execute("INSERT OR REPLACE INTO meta VALUES (?,?)", (key, str(value)))

    def observe_rule(self, rule, kind, priority, condition, evidence, now, *, trigger=3, recover=2):
        """Missing evidence is neither positive nor recovery. Gap resets consecutive streaks."""
        if condition is None:
            self.db.execute("UPDATE findings SET bad=0,good=0 WHERE rule=?", (rule,))
            return
        row = self.db.execute("SELECT * FROM findings WHERE rule=?", (rule,)).fetchone()
        active = bool(row and row["active"])
        bad = row["bad"] if row and now - row["last_valid"] <= MAX_GAP else 0
        good = row["good"] if row and now - row["last_valid"] <= MAX_GAP else 0
        bad, good = (bad + 1, 0) if condition else (0, good + 1)
        opened = row["opened"] if row else None
        state = None
        if not active and bad >= trigger:
            active, opened, state = True, now, "opened"
        elif active and good >= recover:
            active, state = False, "recovered" if kind == "performance" else "review_window_ended"
        if state:
            self.db.execute("INSERT INTO transitions VALUES (?,?,?,?)", (now, rule, state, priority))
        # A pending recovery must not erase the evidence of the active finding.
        detail = row["evidence"] if active and not condition and row else json.dumps(evidence)
        self.db.execute("INSERT OR REPLACE INTO findings VALUES (?,?,?,?,?,?,?,?,?,?)",
                        (rule, kind, priority, int(active), bad, good, now, opened, now, detail))

    def collect_devices(self, ids, now):
        if ids is None or not isinstance(ids, list):
            self.db.execute("UPDATE devices SET hits=0")
            self.observe_rule("newly_observed_devices","device_review","low",None,{},now)
            return
        ids = sorted({i for i in ids if isinstance(i, str) and KEY.fullmatch(i) and len(i)==64})[:512]
        # An empty neighbor cache isn't proof of an empty network.
        if not ids:
            self.db.execute("UPDATE devices SET hits=0")
            self.observe_rule("newly_observed_devices","device_review","low",None,{},now)
            return
        previous = self.get_meta("last_inventory")
        rounds = int(self.get_meta("inventory_rounds"))
        if previous and now - previous > MAX_GAP:
            previous = 0
        for identity in ids:
            row = self.db.execute("SELECT * FROM devices WHERE id=?", (identity,)).fetchone()
            if row is None:
                self.db.execute("INSERT INTO devices VALUES (?,?,?,?,?)",
                                (identity, now, now, 1, int(rounds >= 3)))
            else:
                hits = row["hits"] + 1 if previous and row["last"] == previous else 1
                self.db.execute("UPDATE devices SET last=?,hits=? WHERE id=?", (now, min(hits, 3), identity))
        self.set_meta("inventory_available", 1)
        self.set_meta("inventory_rounds", rounds + 1)
        self.set_meta("last_inventory", now)
        confirmed = self.db.execute("SELECT count(*) FROM devices WHERE last=? AND review=1 AND hits>=2 AND first>=?",
                                    (now,now-RETENTION)).fetchone()[0]
        self.observe_rule("newly_observed_devices","device_review","low",confirmed>0,
                          {"repeated_new_observations":confirmed,"scope":"local_neighbor_cache"},now,trigger=1)

    def import_events(self, events, now):
        for event in events:
            if not isinstance(event, dict):
                continue
            key, cat, sev = (event.get(k) for k in ("event_key", "category", "severity"))
            if not isinstance(key, str) or not KEY.fullmatch(key) or not isinstance(cat, str) or not isinstance(sev, str):
                continue
            if cat not in CATEGORIES or sev not in SEVERITIES:
                continue
            try:
                dt = datetime.fromisoformat(event["timestamp"])
                if dt.tzinfo is None:
                    continue
                t = dt.timestamp()
            except (KeyError, TypeError, ValueError, OverflowError):
                continue
            if not now - RETENTION <= t <= now:
                continue
            self.db.execute("INSERT OR IGNORE INTO events VALUES (?,?,?,?)", (key, t, cat, sev))

    def cycle(self, sample, events, now):
        if not math.isfinite(now):
            raise ValueError("Invalid observation time")
        if sample.get("interface") != self.interface or sample.get("scope") != "local_interface_only":
            raise ValueError("Observation scope mismatch")
        values = metric_values(sample)
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if now <= self.get_meta("last_sample"):
                raise ValueError("Non-increasing observation time")
            for field, value in values.items():
                history = [r[0] for r in self.db.execute(
                    "SELECT value FROM baseline WHERE metric=? AND t>=? ORDER BY t DESC LIMIT 120",
                    (field, now - RETENTION))]
                reason = anomaly(field, value, history)
                condition = None if reason in (None, "warming_up") else reason != "normal"
                self.observe_rule(field, "performance", "medium" if field.startswith("gateway") else "low",
                                  condition, {"metric": field, "value": value, "reason": reason,
                                              "baseline_samples": len(history)}, now)
                if reason in ("normal", "warming_up"):
                    self.db.execute("INSERT INTO baseline VALUES (?,?,?)", (field, now, value))
            self.set_meta("inventory_available",0)
            self.collect_devices(sample.get("device_ids"), now)
            if events is not None:
                self.import_events(events, now)
                self.set_meta("last_queue_read", now)
            self.set_meta("queue_available", int(events is not None))
            recent = list(self.db.execute("SELECT category,severity FROM events WHERE t>? AND t<=?",
                                          (now-WINDOW, now)))
            security = Counter(r["category"] for r in recent if
                               r["category"] in ("firewall", "remote_mgmt") and r["severity"] in ("medium", "high", "critical"))
            elevated = sum(security.values())
            # Distinct message fingerprints, not packet counts or confirmed attacks.
            if events is not None:
                self.observe_rule("security_activity", "security_review", "medium",
                                  elevated >= 3, {"distinct_events": elevated,"window_seconds": WINDOW,
                                                   "categories": dict(security)}, now, trigger=1)
                self.observe_rule("correlated_security_activity", "security_review", "high",
                                  security["firewall"] >= 2 and security["remote_mgmt"] >= 2,
                                  {"distinct_events": elevated,"window_seconds": WINDOW,
                                   "categories": dict(security)}, now, trigger=1)
                gateway = self.db.execute("SELECT count(*) FROM findings WHERE rule IN "
                    "('gateway_latency_ms','gateway_packet_loss_pct') AND active=1 AND last_valid>=? AND bad>0",
                    (now-MAX_GAP,)).fetchone()[0]
                operational = sum(r["category"] in ("wan_dhcp","maintenance") for r in recent)
                current_gateway = any(values[k] is not None for k in ("gateway_latency_ms","gateway_packet_loss_pct"))
                self.observe_rule("wan_gateway_context","performance_context","medium",
                                  bool(gateway and operational) if current_gateway else None,
                                  {"gateway_findings":gateway,"router_operational_events":operational,
                                   "window_seconds":WINDOW,"attribution":"temporal overlap only"},now,trigger=1)
            else:
                for rule in ("security_activity","correlated_security_activity","wan_gateway_context"):
                    self.observe_rule(rule,"security_review","medium",None,{},now)
            self.db.execute("INSERT INTO samples VALUES (?,?)", (now, json.dumps(values)))
            self.set_meta("last_sample", now)
            for table in ("samples", "events", "baseline", "transitions"):
                self.db.execute(f"DELETE FROM {table} WHERE t<?", (now-RETENTION,))
            self.db.execute("DELETE FROM devices WHERE last<?", (now-RETENTION,))
            for table, column, limit in (("samples","t",10000),("events","t",10000),
                                         ("devices","last",512),("transitions","t",2000)):
                self.db.execute(f"DELETE FROM {table} WHERE rowid NOT IN "
                                f"(SELECT rowid FROM {table} ORDER BY {column} DESC,rowid DESC LIMIT ?)", (limit,))
            for field in METRICS:
                self.db.execute("DELETE FROM baseline WHERE metric=? AND t NOT IN "
                                "(SELECT t FROM baseline WHERE metric=? ORDER BY t DESC LIMIT 120)", (field, field))
        return self.report(now)

    def report(self, now=None):
        now = time.time() if now is None else now
        last = self.get_meta("last_sample")
        findings = []
        for row in self.db.execute("SELECT * FROM findings WHERE active=1"):
            stale = now - row["last_valid"] > MAX_GAP
            findings.append({"rule": row["rule"], "kind": row["kind"], "priority": row["priority"],
                             "status": "stale_evidence" if stale else "open", "opened_at":row["opened"],
                             "evidence": json.loads(row["evidence"])})
        priority_order = {"high":0,"medium":1,"low":2}
        findings.sort(key=lambda f:(f["status"]!="open", priority_order[f["priority"]], f["rule"]))
        inventory = self.get_meta("last_inventory")
        devices = list(self.db.execute("SELECT * FROM devices WHERE last>=?", (now-RETENTION,)))
        inventory_fresh = bool(self.get_meta("inventory_available") and inventory and now-inventory<=MAX_GAP)
        recent_devices = [d for d in devices if d["last"] == inventory and inventory_fresh]
        # Local pseudonyms never leave local state. Show aggregate counts only.
        queue_read = self.get_meta("last_queue_read")
        latest = self.db.execute("SELECT metrics FROM samples ORDER BY t DESC LIMIT 1").fetchone()
        return {"scope":"local_interface_only","interface":self.interface,
                "last_sample_at":last or None, "sample_status":"fresh" if last and now-last<=MAX_GAP else "stale_or_unavailable",
                "latest_reading":json.loads(latest[0]) if latest else None,
                "baseline_samples":{k:self.db.execute("SELECT count(*) FROM baseline WHERE metric=? AND t>=?",
                                                      (k,now-RETENTION)).fetchone()[0] for k in METRICS},
                "devices":{"inventory_status":"observed" if inventory_fresh else "stale_or_unavailable",
                           "observed":len(recent_devices) if inventory_fresh else None,
                           "newly_observed_review":sum(d["review"] and d["hits"]>=2 for d in recent_devices),
                           "known_last_7_days":len(devices)},
                "syslog":{"scope":"locally_observed_pending_queue_only",
                          "queue_status":"recent_read" if self.get_meta("queue_available") and queue_read and now-queue_read<=MAX_GAP else "stale_or_unavailable",
                          "distinct_events_last_5min":self.db.execute("SELECT count(*) FROM events WHERE t>? AND t<=?",(now-WINDOW,now)).fetchone()[0]},
                "findings":findings, "recent_transitions":[dict(r) for r in self.db.execute(
                    "SELECT t,rule,state,priority FROM transitions ORDER BY rowid DESC LIMIT 20")], "history_samples":self.db.execute("SELECT count(*) FROM samples").fetchone()[0],
                "disclaimer":"Review candidates, not confirmed attacks; local neighbor cache is not router inventory."}


def pending_events(path):
    path = Path(path)
    if not path.is_file() or path.is_symlink():
        return None
    try:
        with sqlite3.connect(path.resolve().as_uri()+"?mode=ro", uri=True, timeout=2) as db:
            return [json.loads(row[0]) for row in db.execute("SELECT event FROM pending ORDER BY id DESC LIMIT 5000")]
    except (sqlite3.Error, ValueError, TypeError):
        return None


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=("once", "observe", "status"))
    p.add_argument("--interface", default="wlan0")
    p.add_argument("--interval", type=int, default=60, choices=range(30,121), metavar="30-120")
    p.add_argument("--state", type=Path, default=Path.home()/".local/state/socmind-edge-intelligence")
    p.add_argument("--queue", type=Path, default=Path.home()/".local/state/socmind-secure-edge/queue.sqlite3")
    a = p.parse_args()
    os.umask(0o077)
    engine = Intelligence(a.state,a.interface)
    stop = threading.Event()
    for sig in (signal.SIGTERM,signal.SIGINT):
        signal.signal(sig, lambda *_:stop.set())
    try:
        if a.mode == "status":
            print(json.dumps(engine.report(), indent=2))
            return
        while not stop.is_set():
            try:
                sample = snapshot(a.interface, device_key=engine.device_key)
                report = engine.cycle(sample, pending_events(a.queue), time.time())
                print(json.dumps(report),flush=True)
            except (OSError, ValueError, sqlite3.Error) as exc:
                print(json.dumps({"event":"observation_unavailable","error_type":type(exc).__name__}),flush=True)
                if a.mode == "once":
                    raise SystemExit(1)
            if a.mode == "once":
                break
            stop.wait(a.interval)
    finally:
        engine.close()


if __name__ == "__main__":
    main()
