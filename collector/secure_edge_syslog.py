#!/usr/bin/env python3
"""LAN-only Syslog relay. Default is local observation; no raw log storage."""
from __future__ import annotations

import argparse
import hmac
import ipaddress
import json
import os
import secrets
import signal
import socket
import sqlite3
import stat
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID

import httpx
from router_syslog import PerSourceRateLimiter, parse_syslog_datagram


def utcnow():
    return datetime.now(timezone.utc).isoformat()


def private_dir(path: Path) -> None:
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink() or not path.is_dir() or stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise ValueError("Private state directory required")


class Queue:
    def __init__(self, directory: Path, limit=500):
        private_dir(directory)
        self.limit = max(1, min(5000, limit))
        key = directory / "fingerprint.key"
        db = directory / "queue.sqlite3"
        for p in (key, db):
            if p.is_symlink() or (p.exists() and (not p.is_file() or stat.S_IMODE(p.stat().st_mode) & 0o077)):
                raise ValueError("Unsafe state file")
        if not key.exists():
            with os.fdopen(os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
                f.write(secrets.token_bytes(32))
        self.key = key.read_bytes()
        if len(self.key) != 32:
            raise ValueError("Invalid local fingerprint key")
        if not db.exists():
            os.close(os.open(db, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        self.db = sqlite3.connect(db)
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS pending(id INTEGER PRIMARY KEY, k TEXT UNIQUE, event TEXT);
            CREATE TABLE IF NOT EXISTS seen(id INTEGER PRIMARY KEY, k TEXT UNIQUE);
        """)

    def put(self, event):
        with self.db:
            if not self.db.execute("INSERT OR IGNORE INTO seen(k) VALUES (?)", (event["event_key"],)).rowcount:
                return False, 0
            self.db.execute("INSERT INTO pending(k,event) VALUES (?,?)", (event["event_key"], json.dumps(event)))
            dropped = self.db.execute("DELETE FROM pending WHERE id NOT IN (SELECT id FROM pending ORDER BY id DESC LIMIT ?)", (self.limit,)).rowcount
            self.db.execute("DELETE FROM seen WHERE id NOT IN (SELECT id FROM seen ORDER BY id DESC LIMIT ?)", (self.limit * 4,))
        return True, dropped

    def batch(self, size=10):
        return [(i, json.loads(e)) for i,e in self.db.execute("SELECT id,event FROM pending ORDER BY id LIMIT ?", (size,))]

    def ack(self, ids):
        with self.db:
            self.db.executemany("DELETE FROM pending WHERE id=?", [(i,) for i in ids])

    def count(self):
        return self.db.execute("SELECT count(*) FROM pending").fetchone()[0]

    def close(self):
        self.db.close()


def safe_event(raw, source, key, *, received_at=None):
    now = received_at or datetime.now(timezone.utc)
    parsed = parse_syslog_datagram(raw, source, received_at=now)
    if not parsed:
        return None
    # Do not persist arbitrary text, IPs, MACs, credentials or vendor tokens.
    # HMAC is local-keyed, so this is not a cross-collector deduplication key.
    fingerprint = hmac.digest(key, (now.strftime("%Y-%m-%dT%H:%M") + "|" + parsed["event_key"]).encode(), "sha256").hex()[:48]
    category = parsed["category"]
    return {"timestamp": now.isoformat(), "severity": parsed["severity"], "category": category,
            "summary": "LAN router Syslog: " + category + " (message content withheld)",
            "event_key": fingerprint}


def endpoint(url):
    u = urlsplit(url)
    if u.scheme != "https" or not u.hostname or u.username or u.password or u.query or u.fragment or u.path not in ("", "/"):
        raise ValueError("Approved HTTPS API origin required")
    return url.rstrip("/") + "/api/v1/infra/ingest/router"


def flush(queue, client, url, asset, token):
    rows = queue.batch()
    if not rows:
        return True
    body = {"asset_id": asset, "recorded_at": utcnow(), "source": "router_syslog",
            "capabilities": {"syslog_udp": True}, "security_events": [ev for _,ev in rows]}
    try:
        r = client.post(endpoint(url), json=body, headers={"X-Collector-Token": token}, timeout=10)
    except httpx.HTTPError:
        return False
    if r.status_code not in (200, 201):
        print(json.dumps({"event": "upload_blocked", "status": r.status_code, "pending": queue.count()}), flush=True)
        return False
    queue.ack([i for i,_ in rows])
    return True


def receive(sock, queue, allowed, limiter):
    try:
        raw, addr = sock.recvfrom(8193)
    except socket.timeout:
        return "idle", 0
    if addr[0] not in allowed or len(raw) > 8192 or not limiter.allow(addr[0]):
        return "rejected", 0
    event = safe_event(raw, addr[0], queue.key)
    if event is None:
        return "rejected", 0
    accepted, dropped = queue.put(event)
    return ("accepted" if accepted else "duplicate"), dropped


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=["observe", "upload", "status"])
    args = p.parse_args()
    os.umask(0o077)
    q = Queue(Path.home() / ".local/state/socmind-secure-edge")
    if args.mode == "status":
        print(json.dumps({"pending": q.count()}))
        q.close()
        return
    url, asset, token = "", "", ""
    if args.mode == "upload":
        if os.getenv("SOCMIND_EDGE_UPLOAD_APPROVED") != "true":
            raise SystemExit("Upload disabled: staging/production approval required")
        url, asset, token = (os.environ[k] for k in ("SOCMIND_API_URL", "SOCMIND_ROUTER_ASSET_ID", "SOCMIND_COLLECTOR_TOKEN"))
        endpoint(url)
        UUID(asset)
        if not token.startswith("smc_"):
            raise SystemExit("Scoped token required")
    bind = os.getenv("SOCMIND_EDGE_BIND", "192.168.1.8")
    router = os.getenv("SOCMIND_EDGE_ROUTER", "192.168.1.1")
    lan = ipaddress.IPv4Network("192.168.1.0/24")
    if any(ipaddress.IPv4Address(v) not in lan or v in ("192.168.1.0","192.168.1.255") for v in (bind,router)) or bind == router:
        raise SystemExit("Expected distinct LAN addresses, not public or wildcard binds")
    stop = False
    def shutdown(*_):
        nonlocal stop
        stop = True
    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)
    counts = {k: 0 for k in ("accepted","duplicate","rejected","dropped")}
    limiter = PerSourceRateLimiter(20)
    delay, next_try, report = 2, 0.0, 0.0
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock, httpx.Client(verify=True, trust_env=False, follow_redirects=False) as client:
            sock.bind((bind, 5514))
            sock.settimeout(0.5)
            print(json.dumps({"event":"listening","mode":args.mode,"bind":bind,"port":5514}), flush=True)
            while not stop:
                result, dropped = receive(sock, q, {router}, limiter)
                if result != "idle":
                    counts[result] += 1
                counts["dropped"] += dropped
                now = time.monotonic()
                if args.mode == "upload" and now >= next_try:
                    ok = flush(q, client, url, asset, token)
                    delay = 2 if ok else min(300, delay * 2)
                    next_try = now + delay
                if now >= report:
                    print(json.dumps({"event":"stats",**counts,"pending":q.count()}), flush=True)
                    report = now + 30
    finally:
        q.close()


if __name__ == "__main__":
    main()
